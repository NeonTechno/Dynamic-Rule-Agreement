# DRA v3 Protocol Specification

Status: experimental specification of the protocol implemented in `src/protocol/`.
DRA v3 is **not wire-compatible** with v1 or v2. The protocol version carried
in every capability exchange and challenge is `3`.

## 1. Cryptographic suite (v3)

| purpose                | construction                                   |
|------------------------|------------------------------------------------|
| signatures             | Ed25519 (ed25519-dalek, `verify_strict` ready)  |
| transcript/commitment  | SHA-256 with domain separation                  |
| randomness             | OS CSPRNG via the crate OsRng adapter            |
| field                  | F_p, p = 2⁶¹ − 1 (61-bit Mersenne prime)        |

There is no algorithm agility beyond what negotiation advertises; unknown
algorithms are rejected, never silently downgraded.

## 2. Handshake overview

Roles: **Initiator** (client) and **Responder** (server). Both know each
other's long-term Ed25519 verification key (pinning in v3; PKI is future
work).

```
Initiator                                    Responder
    │  1. ClientHello                             │
    ├────────────────────────────────────────────▶│  negotiate (policy ∩ registry ∩ caps)
    │  2. ServerHello                             │
    │◀────────────────────────────────────────────┤
    │  3. Challenge (nonce, rule instance,        │
    │     commitment, expiry)                     │
    │◀────────────────────────────────────────────┤
    │  4. Response (witness, Ed25519 sig)         │
    ├────────────────────────────────────────────▶│  verify + consume nonce
    │  5. Finish (Ed25519 sig over transcript)    │
    │◀────────────────────────────────────────────┤
    │  session established (mutually authent.)    │
```

### Transcript binding

Both peers maintain the same running hash `T`:

```
T  = SHA-256("DRA/v3/handshake")
T += L("client_hello",   ClientHello.encode())
T += L("server_hello",   ServerHello.encode())
T += L("initiator_key",  initiator_vk_bytes)
T += L("responder_key",  responder_vk_bytes)
T += L("challenge",      Challenge.encode())
T += L("response",       Response.encode())
T += L("finish",         Finish.encode())
```

where `L(label, bytes)` length-prefixes both label and payload. Signature
inputs:

```
Response.signature = Sign_initiator( "DRA/v3/response" || T₄ || witness_be )
Finish.signature   = Sign_responder( "DRA/v3/finish"   || T₅ )
```

`T₄` is the transcript after the challenge; `T₅` after the response (which
includes the response signature). Because both identity keys are inside the
transcript, an impostor responder computes a different `T` and cannot verify
the initiator's response at all.

### Phase 1 — ClientHello

```
tag=1 || len || versions(u8 count, u16 each, strictly ascending)
       || rules(u8 count, (u16 id, u16 version) each, strictly ascending, unique)
       || sig_algs(u8 count, u8 each, ascending, unique)
       || client_nonce[32]
```

The initiator advertises only rules present in its registry **and** permitted
by its policy. A peer with no permitted rules fails closed at construction.

### Phase 2 — ServerHello (negotiated agreement)

```
tag=2 || len || selected_version(u16) || rule_id(u16) || rule_version(u16)
       || sig_alg(u8) || server_nonce[32]
```

The responder runs `negotiate()` (see ARCHITECTURE.md): version and algorithm
intersection, then CSPRNG selection over the canonically sorted candidate
list. The initiator re-validates the selection against its own advertisement
and policy; any deviation is `RuleSubstitution`, `UnknownRule`,
`UnsupportedVersion`, `UnsupportedAlgorithm`, or `PolicyViolation` — all
terminal `Incompatible` states.

### Phase 3 — Challenge

```
tag=3 || len || protocol_version(u16) || nonce[32]
       || issued_at(u64) || expires_at(u64)
       || rule_id(u16) || rule_version(u16) || mode(u8)
       || input_flag(u8) [|| input(u64) when flag=1]
       || params(u16 len + bytes) || target(u16 len + bytes)
       || commitment[32]
```

- `mode` ∈ {1 = Solve, 2 = Evaluate}; `input_flag` must be consistent with it.
- `params`/`target` are the canonical encodings of `RuleParams`/`Target` for
  the negotiated rule id.
- Validity window: `issued_at − skew ≤ now ≤ expires_at`, skew = 5 s.
- Commitment:

```
commitment = H("DRA/v3/challenge",
               version, issued_at, expires_at, nonce,
               rule_id, rule_version, mode, input?, params, target)
```

with `H` = domain-separated SHA-256 (`hash_domain`), every part
length-prefixed. The commitment makes any post-hoc challenge mutation
detectable even before signature verification.

### Phase 4 — Response

```
tag=4 || len || witness(u64) || signature[64]
```

The initiator computes `witness`:
- Solve mode: `witness = family.invert(params, target)`;
- Evaluate mode: `witness = public_input` (after checking
  `evaluate(witness) == target`).

The responder re-checks freshness, replay, commitment, and
`evaluate(witness) == target` before verifying the signature.

### Phase 5 — Finish

```
tag=5 || len || signature[64]
```

Only after the Finish signature verifies is the session `Accepted` on both
sides, with `session_id = T₅` (final transcript hash) and the negotiated
agreement attached. Both sessions are equal on success.

## 3. State machine

| state            | meaning                                   | terminal |
|------------------|-------------------------------------------|----------|
| `Initialized`    | created, nothing exchanged                |          |
| `HelloSent`      | initiator sent ClientHello                |          |
| `HelloReceived`  | responder accepted ClientHello            |          |
| `Negotiated`     | initiator validated ServerHello           |          |
| `ChallengeSent`  | responder issued challenge                |          |
| `Responded`      | initiator produced signed response        |          |
| `Verified`       | responder verified response               |          |
| `Accepted`       | all checks passed, session established    | ✔        |
| `Rejected`       | framing/crypto/policy failure             | ✔        |
| `Expired`        | challenge window violated                 | ✔        |
| `Incompatible`   | no shared version/rule/algorithm          | ✔        |

Any message that does not match the current state is
`InvalidStateTransition`. Failed verifications move the session to the
matching terminal state (`SessionState::terminal_for`). Nonces are consumed
only after complete verification.

## 4. Replay protection

- Each challenge carries a 32-byte CSPRNG nonce.
- Consumed nonces are recorded in a pluggable `ReplayStore`. A nonce is
  consumed only after full response verification: an early non-binding
  `check` may reject obvious duplicates cheaply, but the atomic `claim` —
  which decides admission — runs only after the commitment, rule, and
  signature checks succeed. Forged responses can therefore never poison the
  store.
- Transcript signatures additionally bind both hello nonces, so a recorded
  handshake cannot be replayed against a fresh session on the same peer.

**v3 limitation, addressed in v3.1:** v3's replay cache was in-memory and
process-local. v3.1 introduces the `ReplayStore` trait with two backends:

- `MemoryReplayStore` (default): identical behavior to v3, suitable for a
  single process.
- `SqliteReplayStore` (feature `sqlite`): durable, atomic claims over a
  shared database file (WAL, `synchronous=FULL`, 5 s busy timeout). Claims
  are atomic across threads *and* processes, survive restarts, and are
  shared by every verifier instance pointing at the same file. Expired
  entries are forgettable (`purge_expired`); live ones are not. All backend
  failures fail closed (`ReplayStoreUnavailable`).

Multi-instance deployments must configure a durable backend or replay
protection does not survive restarts.

## 5. Transport framing (recommendation, not enforced)

DRA messages are opaque frames. The reference transport tests use:

```
u16 length (big-endian) || HandshakeMessage.encode()
```

The protocol core is transport-agnostic; TCP, QUIC datagrams, or pipes work
without changes to the verification engine.

## 6. Error taxonomy

All failures surface as `DraError` (see `src/error.rs`). Version, algorithm,
rule, and policy mismatches map to `Incompatible`; time-window failures to
`Expired`; everything else to `Rejected`. Nothing is retried or downgraded
silently. v3.1 adds `ReplayStoreUnavailable` (fail-closed storage),
`KeyNotValid`, `KeyRevoked` (key lifecycle), and `RateLimited` (DoS budgets);
all three new classes map to `Rejected`.

## 7. v3.1 hardening extensions (wire-format compatible)

The v3.1 hardening milestone deliberately leaves the wire format and
`PROTOCOL_VERSION = 3` untouched. All extensions are peer-local policy and
state, so v3.1 peers interoperate with unmodified v3 peers:

- **Replay stores** (above) are verifier-side infrastructure; the wire does
  not change.
- **Key lifecycle** (`src/keys.rs`): a `KeyRing` associates each peer key
  with a validity window `[not_before, not_after]` and a revocation instant.
  Windows and revocation are evaluated against the handshake's own
  authenticated time before any negotiation or rule work. Key identifiers
  are operational metadata, not wire fields. Rotation and revocation can be
  published as signed `KeyTransition` records
  (`DRA/v3/key-transition` domain); receiving peers verify the signature
  with the issuer key they already trust and apply the transition locally.
  A single-key ring reproduces v3 pinned-key behavior exactly.
- **Per-peer budgets** (`src/limits.rs`): the limiter keys on the peer's
  Ed25519 public key (unforgeable, already available) and enforces
  fixed-window handshake and challenge budgets plus a tracked-peer memory
  cap. Checks run before negotiation (handshakes) and before challenge
  construction (challenges). Transport adapters may add per-IP admission on
  top; the protocol core does not require it.

Anything that would change the wire — a ZK `Prove` mode, new signature
algorithms, key identifiers on the wire — requires an explicit protocol
version or policy decision and is documented as proposed only (see
ZERO_KNOWLEDGE.md).
