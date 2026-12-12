# Architecture

## Layering

DRA is strictly layered. Each layer depends only on the layer below and on
`error.rs`.

```
┌─────────────────────────────────────────────────────────────────┐
│ src/main.rs            demo binary                              │
│ tests/                 integration, property, transport, fuzz   │
├─────────────────────────────────────────────────────────────────┤
│ src/protocol/          DRA v3 handshake                         │
│   mod.rs               Initiator / Responder state machines     │
│   messages.rs          canonical wire frames (encode/decode)    │
│   state.rs             explicit SessionState transitions        │
│   transcript.rs        domain-separated running transcript hash │
│ src/replay/            durable replay protection (v3.1)         │
│   mod.rs               ReplayStore trait + MemoryReplayStore    │
│   sqlite.rs            atomic durable store (feature "sqlite")  │
│ src/keys.rs            key lifecycle: windows/rotation/revoke   │
│ src/limits.rs          per-peer DoS budgets                     │
├─────────────────────────────────────────────────────────────────┤
│ src/rules/             dynamic rule engine                      │
│   registry.rs          versioned family registry                │
│   families.rs          RuleFamily trait + 6 implementations     │
│   parameters.rs        RuleParams / Target canonical encodings  │
│   selection.rs         policy + capability negotiation          │
│   validation.rs        field/time/list constraint checks        │
│   encoding.rs          canonical byte codec + domain hashing    │
├─────────────────────────────────────────────────────────────────┤
│ src/error.rs           single DraError taxonomy                 │
└─────────────────────────────────────────────────────────────────┘
```

The protocol core never touches sockets. `tests/transport.rs` proves the same
handshake driver runs unchanged over Tokio in-memory duplex and TCP loopback;
any transport that can carry length-framed bytes can carry DRA.

## Hardening modules (v3.1)

Three peer-side modules harden v3 without touching the wire format or the
handshake architecture; each is opt-in via builder methods on `Responder`/
`Initiator`, and each degrades to exactly the v3 behavior when absent:

- **`replay/` — pluggable replay protection.** The `ReplayStore` trait has two
  atomic operations: an advisory `check` (cheap duplicate probe, never
  consumes) and a binding `claim` (runs only after full verification). The
  default `MemoryReplayStore` formalizes v3's in-process set; the optional
  `SqliteReplayStore` makes claims durable and atomic across threads,
  processes, and verifier instances sharing one database file. Backends fail
  closed: a storage outage rejects the handshake (`ReplayStoreUnavailable`)
  rather than skipping the check.
- **`keys.rs` — key lifecycle.** `KeyRing` holds the local signing key plus
  peer `KeyRecord`s with validity windows and revocation instants. Validation
  runs against the handshake's authenticated `now_unix` before any expensive
  work, and signed `KeyTransition` records (rotation/revocation, domain
  `DRA/v3/key-transition`) let deployments distribute lifecycle changes as
  authenticated artifacts. Single-key rings reproduce v3 pinning.
- **`limits.rs` — DoS budgets.** `ChallengeLimiter` is a fixed-window,
  thread-safe per-peer counter keyed by the peer's Ed25519 key (unforgeable),
  with handshake and challenge budgets and a tracked-peer memory cap
  (least-recently-active eviction). Checks execute before negotiation and
  before challenge construction, so budget exhaustion costs the responder
  almost nothing.

Backward-compatibility decisions are explicit: wire format unchanged,
`PROTOCOL_VERSION` unchanged, default behavior identical to v3, and every
extension is additive state the operator chooses to enable.

## The rule engine

### Registry (`rules/registry.rs`)

`RuleRegistry` maps rule identifiers (u16) to `Arc<dyn RuleFamily>` with an
exact version per identifier. It is the sole source of truth for what a peer
understands; nothing outside the registry can introduce a rule into a
handshake. Registration of duplicate identifiers is rejected.

### Families (`rules/families.rs`)

The `RuleFamily` trait fixes the contract every family must satisfy:

- `descriptor()` — static metadata: id, name, version, mode, deprecation.
- `evaluate(params, x)` — compute the relation output.
- `invert(params, target)` — recover x (only for `Solve`-mode families).
- `generate_challenge(params, rng)` — sample an input, derive the target.

Challenge modes:

- **Solve** — the challenge input is withheld; the responder must invert the
  relation. The target still determines the input (the relation is injective),
  so Solve mode varies responder work; it never provides input secrecy.
- **Evaluate** — the input travels in the challenge; the responder recomputes
  the output and both sides compare.

Families must be deterministic: verification recomputes them exactly. Only
 randomness from `dra::OsRng` (crate-provided OS CSPRNG adapter) touches generation, never evaluation.

### Parameters (`rules/parameters.rs`)

`RuleParams` and `Target` are canonically encoded enums. Decode enforces
structural bounds (field range, list sizes, iteration counts) before family
code runs; semantic constraints (nonzero multipliers) are enforced by
`validate()`. Unknown rule identifiers are rejected before any bytes are
interpreted.

### Selection (`rules/selection.rs`)

`negotiate(registry, policy, peer_capabilities, rng)` computes:

1. protocol version — highest mutually supported, in local preference order;
2. signature algorithm — first local policy entry the peer also offers;
3. rule — candidates = peer advertisement ∩ registry ∩ policy, deduplicated
   and canonically sorted, with the index chosen by CSPRNG rejection sampling.

Candidate ordering is canonical, so the random choice is the only degree of
freedom — and it is bound into the signed transcript immediately afterwards.
Unknown peer identifiers are ignored during selection but can never be
selected; the protocol layer separately rejects a peer selecting anything it
did not advertise.

### Validation (`rules/validation.rs`)

Shared constraint checks: field-element ranges, nonzero checks, canonical
challenge time windows with bounded clock skew, and length-bounded blobs.

### Encoding (`rules/encoding.rs`)

Big-endian, length-prefixed, strict-bounds codec. `hash_domain` performs
domain-separated SHA-256 with per-part length prefixes, making field
concatenation injective. The decoder rejects trailing bytes, short buffers,
zero-length lists, and oversize frames.

## The protocol layer

### Transcript (`protocol/transcript.rs`)

A running SHA-256 over domain `"DRA/v3/handshake"` plus length-prefixed,
labeled records: each message's canonical encoding and both peers' long-term
verification keys. Signatures cover transcript snapshots, so any reordering,
substitution, or cross-session replay breaks them.

### Messages (`protocol/messages.rs`)

Frame = `tag(u8) || payload_len(u16) || payload`, max 64 KiB. Five message
types (ClientHello, ServerHello, Challenge, Response, Finish). Decoding is
strict: canonical ordering of capability lists, no duplicates, no trailing
bytes, mode/input consistency in challenges.

### State machine (`protocol/state.rs`, `protocol/mod.rs`)

```
Initiator:  HelloSent ──ServerHello──▶ Negotiated ──Challenge──▶ Responded
                │                        │                        │
                ▼                        ▼                        ▼
           Incompatible             Rejected/Expired          Accepted ◀──Finish
           Rejected/Expired

Responder:  Initialized ──ClientHello──▶ HelloReceived ──issue_challenge──▶
            ChallengeSent ──Response──▶ Verified ──Finish──▶ Accepted
```

Terminals are exactly `Accepted`, `Rejected`, `Expired`, `Incompatible`.
There is no fallback path: any check failure moves the session to the
terminal state matching the error class and returns the error. Nonces are
consumed only after full verification, so failed forgeries cannot poison the
replay cache.

### Trust and key distribution

Both peers are pinned: the initiator holds the responder's `VerifyingKey` and
vice versa. Both keys are absorbed into the transcript, so an impostor
responder cannot verify (let alone sign) anything. Production deployments
need a PKI or certificate layer — see ROADMAP.md.

## Engineering invariants

- No `unsafe` anywhere in the crate.
- Deterministic canonical encoding; encode∘decode is the identity.
- Explicit `Result` everywhere; no panics on untrusted input (fuzz-enforced).
- Minimal dependency surface: `ed25519-dalek`, `sha2`, `rand_core`,
  `thiserror`, `hex` (demo). `tokio` and `proptest` are dev-only.
- The registry, not the wire, defines what a rule is.
