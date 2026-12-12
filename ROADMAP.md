# Roadmap

Prioritized, staged plan. Each stage keeps `main` shippable and the test
suite green. Implemented items are marked; everything else is proposed.

## Stage 1 — harden the v3 core — DELIVERED in v3.1

1. **Durable replay protection. ✅** Process-local nonce set replaced by a
   pluggable `ReplayStore` trait; atomic, durable SQLite backend with expiry
   (`feature = "sqlite"`), concurrency, restart, and multi-instance tests.
   The in-memory backend remains the wire-compatible default.
2. **Key lifecycle. ✅** `KeyRing` with validity windows, revocation, and
   rotation; signed `KeyTransition` records under
   `DRA/v3/key-transition`; old-key/invalid-key/revoked-key tests. PKI and
   transition-distribution channels remain out of scope (documented).
3. **Rate limiting and DoS budgets. ✅** Protocol-level per-peer
   fixed-window handshake/challenge budgets with a tracked-peer memory cap;
   budget checks precede negotiation and challenge construction.
   Proof-of-work-free; transport-level per-IP admission stays with the
   adapter.
4. **Continuous fuzzing. ✅** `libfuzzer` CI job running all four targets
   (including the new `state_machine` target) with bounded time per target;
   structured mutation sweeps in `tests/fuzz_smoke.rs` on every commit.
5. **Property-test expansion. ✅** State-machine invariant proptest (terminal
   states irrevocable, typed errors only) alongside the existing numeric
   properties.

## Stage 1.5 — zero-knowledge preparation — DESIGN DELIVERED in v3.1

- **ZK rule family design document. ✅** `ZERO_KNOWLEDGE.md` specifies a
  Schnorr-over-ristretto255 family (completeness, special soundness, HVZK,
  Fiat–Shamir transcript binding, registry interaction, malleability tests,
  classical-vs-PQ distinction). **Not implemented**; DRA provides no zero
  knowledge today.

## Stage 2 — cryptographic upgrades

1. **Hybrid authentication.** Add `SigAlgorithm::MlDsa65` (or Dilithium
   equivalent) behind the existing `SigAlgorithm` abstraction; negotiate
   classical, PQ, or hybrid (both signatures over the same transcript).
   Only reviewed implementations (e.g. RustCrypto/FIPS-203 crates) — no
   custom lattice code.
2. **Session keys.** HKDF-SHA-256 over the final transcript to derive
   initiator/responder secrets, making DRA a full channel-establishment
   primitive. Requires a clear usage contract before release.
3. **Zero-knowledge rule families.** Implement the design in
   ZERO_KNOWLEDGE.md: a Schnorr-style family over ristretto255 proving
   knowledge of a discrete-log witness; the DRA transcript structure already
   provides the required challenge binding. This is the first family where
   "solving the rule" actually authenticates without revealing the witness.
   Requires independent review before entering `permissive()` policy.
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
