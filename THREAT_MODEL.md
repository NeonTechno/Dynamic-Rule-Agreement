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
| Replay across restarts/instances | durable atomic `ReplayStore` (`SqliteReplayStore`); **open when the default in-memory store is used** | covered (opt-in) |
| Impostor responder            | responder's key inside transcript; impostor cannot verify response          | covered |
| Reflection attacks            | distinct labels (`DRA/v3/response` vs `DRA/v3/finish`) and per-role transcript absorb order | covered |
| Malformed input DoS           | strict bounds (64 KiB frames, list limits, blob limits); decode never panics (fuzz-enforced) | covered |
| Handshake/challenge flooding  | per-peer fixed-window budgets on handshakes and challenges, enforced before negotiation and challenge construction (`RateLimited`) | covered (protocol level; transport-level per-IP admission remains with the adapter) |
| Key compromise / stale keys   | local validity windows + revocation via `KeyRing`; signed `KeyTransition` records; **no PKI, no forward secrecy** | partial |
| Clock manipulation            | bounded skew; expiry enforced at both peers                                 | partial |

## Residual risks and honest caveats

- **Authentication strength is exactly Ed25519.** The mathematical rule layer
  contributes no security. It is an authenticated consistency check.
- **No confidentiality.** Handshake fields are public; there are no session
  keys. DRA must be composed with a channel-security protocol for privacy.
- **Pinned keys** mean the trust model is deployment-managed. v3.1 adds
  local validity windows, revocation, and signed transition records, but the
  distribution channel for those records is the deployment's responsibility;
  there is still no PKI and no forward secrecy.
- **Durable replay protection is opt-in.** With the default in-memory store,
  restarts and multiple verifier instances still lose replay state — the
  same gap v3 had. Deployments running more than one verifier MUST share a
  durable `ReplayStore`.
- **Protocol-level budgets do not stop connection floods.** An adversary
  that never sends a valid ClientHello is the transport adapter's problem.
- **SQLite contention** under very many verifier instances serializes nonce
  claims (single-writer); latency, not correctness. Sharded or network
  stores are future work.
- Timing side channels in rule evaluation are unexamined (and irrelevant to
  security because the relation is public).

## Quantum considerations

Honest statement: v3 offers **no post-quantum guarantees**. "Quantum-inspired
mathematics" is not used anywhere in this codebase. If post-quantum
authentication is desired, the roadmap item is a reviewed ML-DSA
implementation or a hybrid Ed25519+ML-DSA signature mode inside the same
transcript structure — a contained change because signatures are abstracted
behind `SigAlgorithm`.
