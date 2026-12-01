# Threat Model

## Assets

1. **Peer identity** — the binding between an Ed25519 long-term key and a
   protocol peer.
2. **Negotiation integrity** — the guarantee that both parties executed the
   same, unmodified rule agreement.
3. **Session uniqueness** — one handshake transcript = one session; recorded
   sessions cannot be re-established.

## Adversary

An active network attacker ("Mallory") who can read, modify, drop, reorder,
delay, and replay all traffic, and can initiate any number of connections.
Mallory does not control endpoint clocks beyond network delay, does not
compromise endpoint memory, and cannot break Ed25519 or SHA-256.

Out of scope: malware on endpoints, side channels, traffic analysis, quantum
adversaries, and adversaries who obtain long-term keys (no forward secrecy is
claimed; key compromise impersonation is out of scope for the v3 pinned
trust model).

## Attack surface

1. Canonical message decoders (`protocol/messages.rs`,
   `rules/parameters.rs`) — untrusted bytes; strict framing, bounds checks,
   fuzz targets (`fuzz/`, `tests/fuzz_smoke.rs`).
2. Selection and validation logic — untrusted capability advertisements;
   unknown identifiers can never be selected, malformed lists are rejected.
3. Challenge/response verification — untrusted witnesses and signatures.
4. Replay cache — attacker-influenced insertions only after full
   verification.

## Attack analyses

| attack                          | defense in v3                                                              | status |
|---------------------------------|-----------------------------------------------------------------------------|--------|
| Rule substitution              | selection bound into transcript; initiator re-validates against its own advertisement and policy; `RuleSubstitution` is terminal | covered (`tests/protocol.rs`) |
| Downgrade (older version/alg)  | version + algorithm inside transcript; must match advertisement and policy; no fallback path | covered |
| Challenge tampering           | SHA-256 commitment over every challenge field, checked first               | covered |
| Witness forgery               | `evaluate(witness) == target` recomputed by verifier                       | covered |
| Signature substitution        | transcript-bound Ed25519; wrong keys verify to `InvalidSignature`          | covered |
| Replay within a process       | nonce consumed after full verification                                      | covered |
| Replay across sessions        | hello nonces + identity keys inside transcript; fresh session ⇒ different transcript ⇒ signature failure | covered |
| Replay across restarts/instances | **not covered in v3** — requires durable atomic nonce storage             | open   |
| Impostor responder            | responder's key inside transcript; impostor cannot verify response          | covered |
| Reflection attacks            | distinct labels (`DRA/v3/response` vs `DRA/v3/finish`) and per-role transcript absorb order | covered |
| Malformed input DoS           | strict bounds (64 KiB frames, list limits, blob limits); decode never panics (fuzz-enforced) | covered |
| Resource-exhaustion DoS       | **not covered in v3** — no rate limiting or work proving                    | open   |
| Clock manipulation            | bounded skew; expiry enforced at both peers                                 | partial |
| Key compromise                | out of scope; no forward secrecy in v3                                      | open   |

## Residual risks and honest caveats

- **Authentication strength is exactly Ed25519.** The mathematical rule layer
  contributes no security. It is an authenticated consistency check.
- **No confidentiality.** Handshake fields are public; there are no session
  keys. DRA must be composed with a channel-security protocol for privacy.
- **Pinned keys** mean the trust model is deployment-managed; there is no
  revocation.
- The replay cache grows monotonically in a long-lived responder.
- Timing side channels in rule evaluation are unexamined (and irrelevant to
  security because the relation is public).

## Quantum considerations

Honest statement: v3 offers **no post-quantum guarantees**. "Quantum-inspired
mathematics" is not used anywhere in this codebase. If post-quantum
authentication is desired, the roadmap item is a reviewed ML-DSA
implementation or a hybrid Ed25519+ML-DSA signature mode inside the same
transcript structure — a contained change because signatures are abstracted
behind `SigAlgorithm`.
