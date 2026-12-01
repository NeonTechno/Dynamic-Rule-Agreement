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
let client = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
let server = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);

let (mut initiator, client_hello) = Initiator::new(
    client, server.verifying_key(), registry.clone(), policy.clone(), &mut rand_core::OsRng,
)?;
let mut responder = Responder::new(
    server, client.verifying_key(), registry, policy, &mut rand_core::OsRng,
);
// phase 1+2: capabilities, negotiation
let server_hello = responder
    .receive(&HandshakeMessage::ClientHello(client_hello), now, &mut rand_core::OsRng)?
    .unwrap();
initiator.receive(&server_hello, now)?;
// phase 3: challenge
let challenge = responder.issue_challenge(now, &mut rand_core::OsRng)?;
// phase 4: response (evaluate or invert the negotiated rule, sign transcript)
let response = initiator.receive(&HandshakeMessage::Challenge(challenge), now)?.unwrap();
// phase 5: finish — mutual Ed25519 authentication, session established
let finish = responder.receive(&response, now, &mut rand_core::OsRng)?.unwrap();
initiator.receive(&finish, now)?;
```

Runnable versions of this flow, including over TCP loopback, are in
`tests/transport.rs`.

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
