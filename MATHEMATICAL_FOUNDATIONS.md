# Mathematical Foundations

All rule families operate over the prime field **F_p** with the 61-bit
Mersenne prime p = 2⁶¹ − 1. Arithmetic uses u128 intermediates, so
multiplication never overflows. Field elements are canonical residues in
[0, p).

**Standing disclaimer.** None of these relations is a cryptographic
primitive. They are consistency-check structures whose purpose is to make
rule *selection, instantiation, and verification* dynamic, versioned, and
authenticatable. Authentication strength comes exclusively from the Ed25519
signatures over the transcript. Complexity statements below describe the
honest cost of generation/verification, not security levels.

Common notation: `a, b, x, y ∈ F_p`; `inv(a)` is the extended-Euclidean
inverse (exists iff a ≢ 0).

---

## 1. Affine — id 1, version 1, mode Solve

- **Definition.** y = (a·x + b) mod p, with a ≠ 0.
- **Generation.** a sampled nonzero, b uniform, via rejection sampling
  (`sample_nonzero_field`, bias-corrected against the 2⁶⁴ mod p = 7 residue
  surplus); x uniform and withheld; y = f(x).
- **Verification.** Verifier recomputes f(witness) and compares to y.
- **Inversion (responder work).** x = inv(a)·(y − b) mod p.
- **Complexity.** Generation O(1); verification O(1) (one mul, one add);
  inversion O(log p) word operations (extended Euclid).
- **Security properties.** None beyond correctness. The relation is linear;
  y determines x uniquely and publicly.
- **Limitations / attack surface.** Trivially invertible; an attacker who
  sees (params, y) learns x. Used as the canonical minimal family.

## 2. ScaledOffset — id 2, version 1, mode Solve

- **Definition.** y = a·(x + b) mod p, a ≠ 0.
- **Generation / verification.** As above; x = inv(a)·y − b mod p.
- **Complexity.** O(1) evaluate, O(log p) invert.
- **Security properties.** None. Algebraically conjugate to Affine:
  a·(x+b) ≡ (a·x) + (a·b).
- **Limitations.** Redundant with Affine mathematically; retained because the
  parameter semantics differ (offset inside vs outside the scaling), which
  exercises per-family validation logic.

## 3. Polynomial — id 3, version 1, mode Evaluate

- **Definition.** P(x) = Σ_{i=0..d} cᵢ·xⁱ mod p, 1 ≤ d ≤ 4, c_d ≠ 0.
- **Generation.** Coefficients uniform; leading coefficient nonzero; input x
  uniform and **public**; y = P(x) by Horner's rule.
- **Verification.** Horner evaluation: d multiplications + d additions mod p.
- **Complexity.** O(d) ≤ O(4) field ops — constant.
- **Security properties.** None. Note P(x) − y = 0 has ≤ d roots, so a
  Solve-mode variant *could* be defined, but root-finding mod p (e.g. Cantor–
  Zassenhaus, O(d² log³ p) or better) is deliberately **not implemented**;
  the family ships Evaluate-only.
- **Limitations / attack surface.** Low-degree polynomials over known fields
  are fully invertible by anyone willing to run a root-finding algorithm;
  claiming hardness here would be false. This family exists to exercise
  list-valued parameters and non-invertible families.

## 4. Complex — id 4, version 1, mode Solve

- **Definition.** Identify F_p² = F_p[i] with i² = −1. For multiplier
  m = ar + ai·i (ar ≠ 0) and offset c = br + bi·i, and a *real* input x ∈ F_p:
  (re, im) = m·x + c.
- **Generation.** All four parameters uniform with ar ≠ 0; x uniform; output
  pair computed in F_p².
- **Verification.** Two F_p multiplications + two additions.
- **Inversion.** From re: x = inv(ar)·(re − br); the verifier-side responder
  checks im = ai·x + bi for consistency (a mismatch means the target is not
  in the image of the map — rejected as `InvalidRuleProof`).
- **Complexity.** O(1) evaluate, O(log p) invert.
- **Security properties.** None. Note p ≡ 3 (mod 4), so −1 is a non-residue
  and F_p[i] is the field F_{p²}; the map x ↦ m·x + c is affine over
  F_p ↪ F_{p²} and injective.
- **Limitations.** The image is a 1-dimensional F_p-affine subspace of
  F_{p²}; the imaginary check is redundant for honestly generated targets.
  Included as the first non-prime-field-output family (pair-valued targets)
  to exercise target-type polymorphism.

## 5. Recurrence — id 5, version 1, mode Evaluate

- **Definition.** x₀ = input; xₙ₊₁ = a·xₙ + b mod p (a ≠ 0); y = x_steps,
  1 ≤ steps ≤ 16.
- **Generation / verification.** Iterate `steps` times; O(steps) field ops.
- **Complexity.** O(steps) — bounded constant (≤ 16).
- **Security properties.** None, and importantly the iteration is
  **algebraically reducible**:
  xₙ = aⁿ·x₀ + b·(aⁿ − 1)/(a − 1) (mod p), i.e. a single Affine relation
  with A = aⁿ, B = b·(aⁿ−1)/(a−1). Anyone can collapse it; we verify by
  iteration anyway for clarity and to demonstrate iterative families.
- **Limitations / attack surface.** Provides no structure beyond Affine.
  Kept as the canonical *iterative* family; future recurrence families (e.g.
  stateful or two-term recurrences over extension fields) should be separate
  versioned families, not silently changed here.

## 6. HashChallenge — id 6, version 1, mode Evaluate

- **Definition.** t₀ = input; tₙ₊₁ = lo₆₄(SHA-256("DRA/rule/hash/v1" || salt₈
  || tₙ₈)) mod p; y = t_rounds, 1 ≤ rounds ≤ 8.
- **Generation / verification.** `rounds` SHA-256 invocations; O(rounds).
- **Complexity.** O(rounds) hash computations — trivial for the given bound.
- **Security properties.** The map is one-way in the everyday sense (SHA-256
  preimage resistance), so this is the one family the responder genuinely
  **cannot invert**. It is *not* a proof of knowledge: the input is public
  and the responder only recomputes a public function.
- **Limitations / attack surface.** The mod-p reduction of a 64-bit slice
  introduces negligible bias irrelevant here. A preimage-search "Solve"
  variant would give the responder O(2⁶¹) work — pointless as a proof of
  work (GPUs/ASICs) and unproven as authentication; deliberately not
  implemented. SHA-256 is standard and reviewed; the *composition* here is
  not a standard construction and must not be repurposed as one.

---

## What would make a family a real security primitive?

A rule family could carry cryptographic weight only if the responder's work
constitutes a proof of a **hard-to-fake statement** without revealing a
secret. Established routes (roadmap, not implemented):

1. **Sigma protocols / Schnorr** — prove knowledge of a discrete log with a
   Fiat–Shamir transcript; well-studied, easy to encode as a DRA family.
2. **Polynomial commitments (KZG, Bulletproofs)** — verify evaluations of
   committed polynomials; heavier machinery, standardized implementations
   exist.
3. **Post-quantum identification** (e.g. ML-DSA-based authentication, or
   lattice-based Sigma variants) — ties into the hybrid-authentication
   roadmap item.

Until such a family exists, every rule in the registry must be understood as
a dynamic, authenticated consistency check — nothing more.

## Verification-cost summary

| family        | generation      | responder work        | verifier work |
|---------------|-----------------|-----------------------|---------------|
| Affine        | O(1)            | O(log p) inverse      | O(1)          |
| ScaledOffset  | O(1)            | O(log p) inverse      | O(1)          |
| Polynomial    | O(1)            | O(1) (public input)   | O(d) ≤ O(4)   |
| Complex       | O(1)            | O(log p) inverse      | O(1)          |
| Recurrence    | O(1)            | O(1) (public input)   | O(steps) ≤ 16 |
| HashChallenge | O(1)            | O(1) (public input)   | O(rounds) ≤ 8 |
