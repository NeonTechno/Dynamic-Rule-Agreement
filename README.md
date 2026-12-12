# Dynamic Rule Agreement (DRA)

**Status: experimental research prototype — not production-ready.**

DRA is a protocol research project exploring one question:

> Can communicating systems dynamically agree upon and verify changing
> mathematical rule structures as part of a secure, authenticated protocol
> handshake?

DRA v3 answers the mechanics of that question: peers advertise capabilities,
negotiate a versioned mathematical rule family under an explicit security
policy, exchange a commitment-bound expiring challenge for a concrete rule
instance, and authenticate the entire negotiation transcript with Ed25519.
The rule engine, selection policy, state machine, and wire format are all
modular and versioned.

## What is and is not security

- **Authentication comes exclusively from Ed25519 signatures over the
  handshake transcript.** Every negotiated value — protocol version, rule
  identifier and version, parameters, targets, both identity keys — is bound
  into that transcript. Rule substitution and downgrade attempts therefore
  fail signature verification even if framing checks pass.
- **The mathematical relations are consistency checks, not proofs.** Solving
  or evaluating a rule demonstrates transcript awareness, not knowledge of a
  secret. Nothing in the rule layer is zero-knowledge, post-quantum, or a
  cryptographic primitive. See [SECURITY.md](SECURITY.md) and
  [THREAT_MODEL.md](THREAT_MODEL.md).

## Implemented (v3.1) vs. proposed

**Implemented and tested in this release** — protocol hardening on top of v3,
with the wire format and `PROTOCOL_VERSION` unchanged (v3 peers interoperate):

- Pluggable replay protection: `ReplayStore` trait; in-memory default; an
  atomic, durable SQLite backend (`feature = "sqlite"`) for restarts and
  multi-instance verifiers; store failures fail closed.
- Key lifecycle: `KeyRing` with validity windows, revocation, rotation, and
  signed `KeyTransition` records (`DRA/v3/key-transition`).
- Denial-of-service budgets: per-peer fixed-window handshake and challenge
  limits enforced before negotiation and challenge construction.
- Expanded fuzzing: a `state_machine` libFuzzer target, mutation sweeps over
  all five message types, a state-machine invariant property test, and
  bounded continuous libFuzzer runs in CI.

**Proposed only — not implemented:** zero-knowledge rule families (design in
[ZERO_KNOWLEDGE.md](ZERO_KNOWLEDGE.md)), post-quantum signatures, session
keys. DRA provides **no zero knowledge and no post-quantum security today**.

## Architecture at a glance

```
┌────────────────────────────────────────────────────────────┐
│ application (transport choice: TCP, QUIC, in-memory, …)    │
├────────────────────────────────────────────────────────────┤
│ protocol/   handshake state machine · canonical messages   │
│             transcript hashing · Ed25519 authentication    │
├────────────────────────────────────────────────────────────┤
│ rules/      registry · families · parameters · selection   │
│             validation · canonical encoding                │
└────────────────────────────────────────────────────────────┘
```

- [ARCHITECTURE.md](ARCHITECTURE.md) — module layout and invariants.
- [PROTOCOL.md](PROTOCOL.md) — handshake phases, wire format, state machine.
- [SECURITY.md](SECURITY.md) — security policy and reporting.
- [THREAT_MODEL.md](THREAT_MODEL.md) — attacker model, guarantees, gaps.
- [MATHEMATICAL_FOUNDATIONS.md](MATHEMATICAL_FOUNDATIONS.md) — every rule
  family: definition, generation, verification, complexity, limitations.
- [ROADMAP.md](ROADMAP.md) — prioritized next stages.

## Quick start

```sh
cargo test --all-targets          # full test suite
cargo run                         # one complete in-process handshake demo
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
```

A handshake in code:

```rust
use std::sync::Arc;
use dynamic_rule_agreement::*;
use dynamic_rule_agreement::protocol::{HandshakeMessage, Initiator, Responder};

let registry = Arc::new(RuleRegistry::standard());
let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
let client = ed25519_dalek::SigningKey::generate(&mut OsRng);
let server = ed25519_dalek::SigningKey::generate(&mut OsRng);

let (mut initiator, client_hello) = Initiator::new(
    client, server.verifying_key(), registry.clone(), policy.clone(), &mut OsRng,
)?;
let mut responder = Responder::new(
    server, client.verifying_key(), registry, policy, &mut OsRng,
);
// phase 1+2: capabilities, negotiation
let server_hello = responder
    .receive(&HandshakeMessage::ClientHello(client_hello), now, &mut OsRng)?
    .unwrap();
initiator.receive(&server_hello, now)?;
// phase 3: challenge
let challenge = responder.issue_challenge(now, &mut OsRng)?;
// phase 4: response (evaluate or invert the negotiated rule, sign transcript)
let response = initiator.receive(&HandshakeMessage::Challenge(challenge), now)?.unwrap();
// phase 5: finish — mutual Ed25519 authentication, session established
let finish = responder.receive(&response, now, &mut OsRng)?.unwrap();
initiator.receive(&finish, now)?;
```

Runnable versions of this flow, including over TCP loopback, are in
`tests/transport.rs`.

### Optional hardening knobs

All v3.1 hardening is opt-in and backward compatible:

```rust
use std::sync::Arc;
use dynamic_rule_agreement::{ChallengeLimiter, KeyRing, PeerLimits, SqliteReplayStore};

let store = Arc::new(SqliteReplayStore::open("replay.db")?);   // durable replay
let limiter = Arc::new(ChallengeLimiter::new(PeerLimits::default_limits()));
let ring = Arc::new(KeyRing::single(server_key.clone(), client_vk));

let responder = pair.responder(policy)
    .with_replay_store(store)      // atomic, multi-instance nonce claims
    .with_limiter(limiter)         // per-peer handshake/challenge budgets
    .with_key_ring(ring);          // validity windows + revocation
```

Without these builders, a `Responder` behaves exactly like v3 (in-memory
replay set, pinned key, unlimited budgets).

## Rule families (v3 registry)

| id | family         | mode     | relation                                   |
|----|----------------|----------|--------------------------------------------|
| 1  | Affine         | Solve    | y = (a·x + b) mod p                         |
| 2  | ScaledOffset   | Solve    | y = a·(x + b) mod p                         |
| 3  | Polynomial     | Evaluate | y = Σ cᵢ·xⁱ mod p, deg ≤ 4                  |
| 4  | Complex        | Solve    | (re,im) = (ar+ai·i)·x + (br+bi·i), F_p²     |
| 5  | Recurrence     | Evaluate | xₙ₊₁ = a·xₙ + b mod p, 1..16 steps          |
| 6  | HashChallenge  | Evaluate | iterated SHA-256 fold into F_p              |

All families operate over the 61-bit Mersenne prime field F_p, p = 2⁶¹ − 1.
None of them is a security primitive; they demonstrate dynamic selection,
instantiation, and verification of independently versioned mathematical rule
systems.

## Research claims, stated carefully

1. Dynamic rule agreement as a **protocol structure** works: selection can be
   policy-constrained, randomized by a CSPRNG, and cryptographically bound to
   the transcript, making unauthorized rule substitution detectable.
2. The rules themselves add **no cryptographic hardness** and no
   authentication strength. They are an extensible substrate for future
   families with real proofs (see ROADMAP.md).

Licensed under Apache-2.0. See [LICENSE](LICENSE).
