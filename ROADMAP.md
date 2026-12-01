# Roadmap

Prioritized, staged plan. Each stage keeps `main` shippable and the test
suite green.

## Stage 1 — harden the v3 core (next)

1. **Durable replay protection.** Replace the process-local nonce `HashSet`
   with a pluggable store trait; provide a SQLite/file-backed atomic
   implementation with expiry. Required before any multi-instance deployment.
2. **Key lifecycle.** Key rotation messages bound into the transcript;
   expiration metadata for long-term keys; document key-compromise handling.
3. **Rate limiting and DoS budgets.** Per-peer challenge issuance quotas,
   proof-of-work-free cheap checks first (connection caps, per-IP tokens).
4. **Continuous fuzzing.** Run the `fuzz/` libFuzzer targets in CI (nightly
   job, fixed corpus + onboarding seeds from `tests/fuzz_smoke.rs`).
5. **Property-test expansion.** Structured generation of full message corpora
   (arbitrary valid/invalid handshakes) as proptest strategies.

## Stage 2 — cryptographic upgrades

1. **Hybrid authentication.** Add `SigAlgorithm::MlDsa65` (or Dilithium
   equivalent) behind the existing `SigAlgorithm` abstraction; negotiate
   classical, PQ, or hybrid (both signatures over the same transcript).
   Only reviewed implementations (e.g. RustCrypto/FIPS-203 crates) — no
   custom lattice code.
2. **Session keys.** HKDF-SHA-256 over the final transcript to derive
   initiator/responder secrets, making DRA a full channel-establishment
   primitive. Requires a clear usage contract before release.
3. **Zero-knowledge rule families.** Add a Schnorr-style family over a
   standard curve (or ristretto255) proving knowledge of a discrete-log
   witness; the DRA transcript structure already provides the required
   challenge binding. This is the first family where "solving the rule"
   actually authenticates.
4. **Constant-time review** of any family that ever handles secrets.

## Stage 3 — protocol evolution

1. **Interoperable v3.x.** Frozen test vectors (JSON/CBOR) for every message
   type; cross-implementation test suite; version-negotiation matrix tests.
2. **Bi-directional negotiation.** Allow the initiator to propose a preferred
   rule subset with weights; keep the current CSPRNG-over-canonical-order
   selection as the default policy.
3. **Multi-rule challenges.** A single challenge instantiating k independent
   rule instances, all bound by one commitment — useful once ZK families
   exist.
4. **Certificate-based trust.** Replace pinning with an X.509 or TXRX-style
   profile; revocation semantics; TOFU mode for opportunistic peers.

## Stage 4 — transports and operations

1. **QUIC integration** — datagram-framed handshake in 0-RTT-compatible
   layout; keep the core unchanged.
2. **Session resumption** — resumption tickets derived from the transcript
   secret, with replay-safe single-use semantics.
3. **Observability** — structured handshake outcome events, metrics for
   rejection/expiry/incompatible classes.
4. **Formal verification** — state-machine model checking (TLA+) of the
   SessionState transition system; property proofs of the no-fallback
   invariant.

## Explicitly out of scope (anti-goals)

- Claiming the current rule families provide cryptographic hardness or
  zero-knowledge.
- Quantum-flavored branding without post-quantum cryptography.
- Custom signature schemes, custom hash constructions, or unreviewed
  lattice/proof implementations.
- A distributed network layer before the handshake has independent
  cryptographic review.
