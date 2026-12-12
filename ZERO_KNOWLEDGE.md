# Zero-Knowledge Rule Families — Technical Design Document (Proposed, Not Implemented)

**Status: PROPOSED — nothing in this document is implemented in DRA v3.1.**

DRA v3.1 does **not** provide zero knowledge. The six shipped rule families are
consistency checks over 𝔽ₚ: the initiator either inverts an affine-style
relation or re-evaluates a public function, and the witness is sent in the
clear. Anyone observing the `Response` message learns the witness. This
document specifies how a future rule family could turn the same "prove you
satisfy the negotiated rule" interaction into a zero-knowledge proof, so the
design can be reviewed independently of any implementation.

Nothing here should be quoted as a property of the current system.

---

## 1. Goal within DRA

Today (v3.1), Phase 4 proves: *the initiator computed (or inverted) the
negotiated rule correctly for the responder's committed challenge.* The witness
is public.

A ZK rule family `id = 7` (proposed) would prove the same statement without
revealing the witness:

> "I know `w ∈ 𝔽ₚ` such that `evaluate(params, w) = target`, where `params`
> and `target` are bound to the handshake transcript."

The responder learns one bit: the proof verifies or it does not.

## 2. Candidate construction: Schnorr identification over ristretto255

### 2.1 Why Schnorr

* **Reviewed primitive.** Schnorr identification is a canonical Sigma
  protocol; ristretto255 is an even-prime encoding of Curve25519 implemented
  and reviewed in `curve25519-dalek` (a dependency DRA already uses via
  `ed25519-dalek`). No custom cryptography is required beyond standard
  scalar/point arithmetic.
* **Structural fit.** A Schnorr proof is three messages — commitment, challenge,
  response — which maps naturally onto DRA Phase 3 (Challenge) and Phase 4
  (Response). The responder's challenge already carries a fresh nonce and is
  commitment-bound; the same freshness source drives the Schnorr challenge.

### 2.2 The protocol (per instance)

Setup (rule family parameters, public): a basepoint `B` (the ristretto255
generator) and a public point `Y = w·B` derived from the challenge params.

1. **Commit (initiator):** sample `r ←$ 𝔽_q` (secret, never leaves the
   initiator); send `R = r·B`.
2. **Challenge (responder):** `c = H("DRA/v3/zk-challenge" ‖ transcript-so-far ‖
   R ‖ Y ‖ server_nonce)` — computed by the responder, bound to the transcript
   (see §4), and delivered inside the existing Challenge message.
3. **Response (initiator):** `s = r + c·w mod q`; send `(s)` — note the
   witness `w` itself is never sent.
4. **Verify (responder):** check `s·B = R + c·Y`.

### 2.3 Security properties

* **Completeness.** If the initiator knows `w`, then `s·B = (r + c·w)·B =
  r·B + c·(w·B) = R + c·Y`; an honest prover always passes.
* **Special soundness.** Two accepting transcripts with the same commitment
  `R` but distinct challenges `c ≠ c′` yield `w = (s − s′)/(c − c′)`: a
  prover that can answer two challenges for one commitment must know `w`.
  (Extractor requires the ability to rewind; in DRA the responder does not
  need to extract — soundness of the *verification* is what matters.)
* **Honest-verifier zero knowledge.** For a random `c`, the transcript
  `(R, c, s)` is simulatable: pick `s ←$ 𝔽_q`, `c ←$ 𝔽_q`, set
  `R = s·B − c·Y`. The challenge is drawn by the verifier (honest-verifier
  model), and DRA's challenge freshness mechanism (§4) is what prevents a
  malicious verifier from grinding challenges to extract information beyond
  the proved statement.
* **What it does not give.** HVZK is not full ZK against arbitrarily malicious
  verifiers; the Fiat–Shamir variant (§3) restores non-interactivity but
  security then rests on the random-oracle model for SHA-256.

### 2.4 Complexity and sizes

| Item | Cost |
|---|---|
| Prover | 2 scalar mults (one precomputable), 1 scalar add |
| Verifier | 2 scalar mults (or 1 mult + 1 SHA hash via Strauss) |
| Commitment `R` | 32 bytes (ristretto255 encoding) |
| Response `s` | 32 bytes (canonical scalar) |
| Public key `Y` | 32 bytes, rides in rule params |

Compare: current affine Solve mode reveals a 64-bit witness in the clear.

## 3. Fiat–Shamir and transcript binding

The interactive flow above costs a round trip DRA already pays (Phase 3 →
Phase 4). Two integration options:

* **Interactive (recommended for v3.x compatibility).** The Schnorr challenge
  is produced by the responder inside the existing `Challenge` message (a new
  mode on the same wire structures, or family-specific params). Challenge
  freshness is inherited from DRA's existing mechanisms: server nonce,
  commitment binding, expiry window, and replay store. **No wire-format change
  is required** if the challenge payload already carries a free-form scalar
  field — otherwise a versioned extension field would be needed, which must go
  through an explicit protocol-version bump, never a silent change.
* **Non-interactive (Fiat–Shamir).** `c = H(domain ‖ transcript ‖ R ‖ Y)`; the
  prover sends `(R, s)` unsolicited. This removes the responder from challenge
  generation, so freshness must then come from the transcript alone. The
  transcript must therefore include: both hello nonces, both identity keys,
  the negotiated rule, the rule params, and `R` — all of which DRA's running
  transcript already absorbs by the time Phase 4 opens. **Danger to avoid:** a
  weak Fiat–Shamir that hashes only `R` would allow replaying proofs across
  sessions; the full transcript snapshot is mandatory.

In both options the DRA transcript snapshot that the initiator signs must cover
the proof messages, so a proof cannot be transplanted between sessions — the
same property that protects the current witness.

## 4. Challenge freshness and replay for a ZK family

The existing v3.1 replay machinery applies unchanged:

* The proof `(R, s)` is absorbed into the transcript before the response
  signature; a replayed proof fails the signature check even before the
  nonce/replay store is consulted.
* The challenge nonce is still consumed atomically after full verification;
  a ZK proof does not weaken or bypass the ReplayStore contract.
* Expiry semantics are identical; ZK proofs gain nothing from replay because
  a proof for a consumed nonce is worthless and one for a fresh nonce must be
  freshly computed.

## 5. Interaction with the dynamic rule registry

The ZK family would be registered exactly like the existing six:

* `RuleFamily::descriptor()` → id 7, version 1, mode `Prove` (a **new** mode
  enum variant; adding one is a backward-compatible *registry* change but a
  wire-visible one, so it must ship with a protocol-version policy note).
* `RuleParams` gains a `Schnorr { y: [u8; 32] }` variant carrying the encoded
  public point; validation rejects non-canonical ristretto255 encodings.
* Selection is unchanged: the family participates in the three-way
  intersection and CSPRNG pick like any other family. Peers that do not list
  id 7 simply never negotiate it — no fallback, no downgrade.
* The existing property/fuzz/attack test matrix extends naturally: proof
  verification must reject non-canonical scalars/points (malleability!), and
  the state-machine fuzzers must treat `Prove`-mode challenges like any other
  message.

Malleability note: `(s, R)` and `(s + q, R)` can both verify if scalars are
not canonical; verification **must** require `s < q` and canonical point
encodings. This is exactly the class of bug found in historical ECDSA/Ed25519
malleability incidents and must be a named test case before any implementation
merges.

## 6. Classical vs. post-quantum

* Schnorr over ristretto255 is **classically secure only**. A large-scale
  quantum computer running Shor's algorithm breaks the discrete-log
  assumption and therefore both the ZK property of the proof *and* (separately)
  Ed25519 authentication itself. A DRA deployment using Schnorr-ZK would be
  exactly as post-quantum-insecure as v3.1 already is — no worse, but no better.
* Post-quantum ZK (lattice-based Sigma protocols over MLWE/Module-LWE
  relations, e.g. Lyubashevsky-style Schnorr-with-rejections) is a
  **different construction with different sizes, different soundness analysis
  (relaxed/special-negligible soundness), and different malleability traps**.
  It is roadmap-only and would arrive as a separate family after an
  implemented and reviewed construction exists — consistent with DRA's rule
  that post-quantum claims require an implemented, reviewed construction.
* Until then, the honest statement is: DRA offers classical ZK *as a proposed
  design*, classical authentication today, and no post-quantum guarantees of
  any kind.

## 7. Implementation plan (future milestone)

1. Land a reviewed ristretto255 feature decision (`curve25519-dalek`
   `ristretto` feature) and pin exact versions.
2. Add `Prove` mode + family id 7 behind a compile-time feature flag.
3. Property tests: completeness, special soundness (extractor on crafted
   transcripts), HVZK simulator statistical test, canonical-encoding
   rejection, malleability rejection.
4. Fuzz targets for the new decoders; state-machine targets extended.
5. Protocol version policy: decide whether `Prove` mode rides v3 (additive,
   negotiable family) or v4; document either way in PROTOCOL.md.
6. Independent review before defaulting the family into `permissive()`.

## 8. Explicit non-claims

* DRA v3.1 provides **no** zero knowledge of any kind.
* This document describes a *design*; until implemented, tested, and reviewed,
  it must not be cited as a capability.
* No post-quantum security is claimed anywhere in DRA.
