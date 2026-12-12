# Security Policy

**DRA is an experimental research prototype and is not suitable for
production use.**

## Reporting a vulnerability

Please avoid publishing exploitable details before maintainers have had a
chance to assess them. Use GitHub private vulnerability reporting if enabled,
or contact the maintainer through a verified private channel.

## Security properties claimed in v3 (all validated by tests)

- **Transcript-bound authentication.** Both peers sign a single
  domain-separated transcript containing every handshake message, both
  long-term keys, the negotiated version/rule, and all challenge fields.
  Substitution, reordering, or replay across sessions fails signature
  verification (see `tests/protocol.rs`).
- **Downgrade resistance.** The negotiated protocol version, rule, and
  algorithm are inside the transcript and must match each peer's advertised
  capabilities and local policy. Unknown algorithms and versions are
  rejected, never silently accepted.
- **Tamper evidence for challenges.** Every challenge field is covered by a
  SHA-256 commitment checked before any other work.
- **Freshness.** Challenges carry issue/expiry timestamps with bounded clock
  skew (5 s) and 32-byte CSPRNG nonces.
- **Replay resistance within a verifier process.** Nonces are consumed only
  after full verification, so forgeries cannot poison the cache.
- **Fail-closed negotiation.** No compatible version, rule, or algorithm is a
  terminal `Incompatible` state; there is no fallback path anywhere in the
  code.

## Security properties added in v3.1 (all validated by tests)

- **Pluggable, optionally durable replay protection.** Nonce consumption is
  an atomic claim on a `ReplayStore` (`MemoryReplayStore` default;
  `SqliteReplayStore` for durable, multi-instance deployments). The claim is
  still made only after full verification: a fast-path `check` can reject
  early but never consumes the nonce, so forged responses cannot poison the
  store (`tests/hardening.rs`). Store failures fail closed
  (`ReplayStoreUnavailable`), and concurrent claims of one nonce admit
  exactly one verifier (thread- and process-level, via SQLite file locking).
- **Key lifecycle.** `KeyRing` supports validity windows, revocation, and
  rotation. Peer keys are validated against the handshake's own time
  (`now_unix`) before any negotiation or rule work; revoked and
  out-of-window keys fail with `KeyRevoked`/`KeyNotValid`.
  Rotation/revocation can be published as signed `KeyTransition` records
  (domain `DRA/v3/key-transition`); forged or future-dated transitions are
  rejected. A single-key ring is wire-compatible with v3 pinning.
- **Per-peer DoS budgets.** `ChallengeLimiter` enforces fixed-window
  handshake and challenge budgets per unforgeable peer identity (the peer's
  Ed25519 key), with a tracked-peer memory cap. Budget checks run before
  negotiation and before challenge construction. Static budgets (64 KiB
  frames, 512 B parameter blobs, 64-entry lists, strict canonical decoding)
  still reject malformed input before any rule evaluation or signature
  verification.
- **Deeper automated testing.** A new `state_machine` libFuzzer target and a
  proptest invariant assert that terminal states are irrevocable and every
  failure is a typed error; mutation sweeps cover all five message types;
  continuous libFuzzer runs in CI (bounded per target).

## Security boundaries — what DRA v3.1 does NOT provide

- **No zero-knowledge.** Rule witnesses are public. Solving or evaluating a
  rule proves nothing beyond transcript awareness. Authentication is Ed25519
  only.
- **No post-quantum security.** Ed25519 is classical. ML-DSA or a hybrid
  mode is roadmap work, not implemented.
- **No session keys.** v3 establishes an authenticated session id (the final
  transcript hash) but derives no encryption/MAC keys. DRA must be layered
  over (or integrated with) a channel-security mechanism for confidentiality.
- **Replay protection is opt-in for durability.** The default store is still
  in-memory and process-local. Multi-instance deployments MUST configure
  `SqliteReplayStore` (or an equivalent backend) or replay protection is lost
  across restarts and between instances.
- **Pinned trust model.** Peer verification keys are configured out of band.
  v3.1 adds local validity windows and revocation, but there is no PKI and no
  defined distribution channel for `KeyTransition` records; deployments must
  transport them over an authenticated channel they control.
- **No transport-layer DoS controls.** Budgets are protocol-level (per peer
  key). Connection admission, per-IP limiting, and memory caps for concurrent
  sessions remain the transport adapter's responsibility.
- **The rule families are not cryptographic primitives.** See
  MATHEMATICAL_FOUNDATIONS.md for the per-family analysis.

Do not use this prototype to protect production systems, funds, or sensitive
data.

## Internal cryptographic audit (v3.1)

A line-by-line review of the transcript, commitment, signature, nonce, and
replay paths was performed for this milestone. Findings:

| # | Area | Finding | Disposition |
|---|---|---|---|
| A1 | Transcript | All absorbed fields are length-prefixed (label and payload, u64), domain `DRA/v3/handshake`; no concatenation ambiguity is possible. | Confirmed sound |
| A2 | Domain separation | Distinct labels for response (`DRA/v3/response`), finish (`DRA/v3/finish`), challenge commitment (`DRA/v3/challenge`), key transitions (`DRA/v3/key-transition`). Signature messages cannot be confused across stages. | Confirmed sound |
| A3 | Challenge commitment | Binds version, issue/expiry times, nonce, rule id+version, mode, public input, params, and target. Checked by the initiator before rule work. | Confirmed sound |
| A4 | Signature verification | Response signs snapshot-after-challenge plus witness; finish signs snapshot-after-response. Replay of either message across sessions fails. | Confirmed sound |
| A5 | Nonce generation | 32 bytes from the OS CSPRNG (`getrandom::fill`); failures abort rather than degrade. | Confirmed sound |
| A6 | Identity binding | Both long-term keys are absorbed into the transcript before any rule exchange; each peer verifies the other's signature against its pinned key. | Confirmed sound |
| A7 | Downgrade resistance | Initiator validates the ServerHello against its own advertised lists; responder selection uses local policy preference order; no silent fallback exists. Guidance: do not enable legacy protocol versions in production policies, because the responder's preference order governs when several versions are mutually advertised. | Confirmed; guidance added |
| A8 | Replay ordering | The binding claim runs only after full verification (time window, commitment, rule evaluation, signature). The early `check` is advisory. Concurrent duplicate handshakes both perform verification work — bounded by the DoS limiter, and only one can win the claim. | Confirmed; regression test in `tests/hardening.rs` |
| A9 | Replay durability (v3 gap, fixed in v3.1) | The v3 nonce set was process-local: restarts and multi-instance deployments silently lost replay protection. | Fixed: pluggable durable store; default remains in-memory (see boundaries) |
| A10 | Time | `unix_time_now()` trusts the system clock; no authenticated time. The 5 s skew window and saturating expiry arithmetic are safe against malformed inputs, not against clock manipulation. | Accepted assumption, documented |
| A11 | SQLite backend | Expiry timestamps stored as i64 (unix seconds; no practical overflow). WAL + `synchronous=FULL`; claim atomicity relies on SQLite file locking with a 5 s busy timeout — contention under many instances serializes briefly on a single small insert. | Accepted, documented in THREAT_MODEL.md |
| A12 | State machine | Every error maps to exactly one terminal state; terminal states are irrevocable (now enforced by fuzz + property invariants). | Confirmed sound |

**Assumptions NOT guaranteed by the implementation** (each requires an
operational control): loosely synchronized clocks (A10); authenticated
out-of-band key distribution (see boundaries above); durable replay-store
configuration in multi-instance deployments; transport-layer connection
admission.

## Known limitations (engineering)

- The default replay store is in-memory; unbounded growth across a long-lived
  process is prevented by expiry pruning, but durability requires the SQLite
  backend.
- Clock skew handling assumes loosely synchronized clocks.
- The `Hex` crate is used only by the demo binary.

## Disclosure policy

Security-relevant changes will be documented in this file, THREAT_MODEL.md,
and the changelog of the release notes. Because this is a research prototype,
we recommend treating every release as unvetted until independent review.
