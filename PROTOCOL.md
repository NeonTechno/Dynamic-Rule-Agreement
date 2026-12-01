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
- The responder holds a process-local set of consumed nonces; a nonce is
  consumed only after full response verification.
- Transcript signatures additionally bind both hello nonces, so a recorded
  handshake cannot be replayed against a fresh session on the same peer.

**Limitation (documented, not fixed in v3):** the replay cache is in-memory
and process-local. Across verifier restarts or multiple verifier instances,
durable, atomic nonce storage (or sequence-number tickets) is required.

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
silently.
