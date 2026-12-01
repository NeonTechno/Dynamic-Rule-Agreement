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

## Security boundaries — what DRA v3 does NOT provide

- **No zero-knowledge.** Rule witnesses are public. Solving or evaluating a
  rule proves nothing beyond transcript awareness. Authentication is Ed25519
  only.
- **No post-quantum security.** Ed25519 is classical. ML-DSA or a hybrid
  mode is roadmap work, not implemented.
- **No session keys.** v3 establishes an authenticated session id (the final
  transcript hash) but derives no encryption/MAC keys. DRA must be layered
  over (or integrated with) a channel-security mechanism for confidentiality.
- **Process-local replay protection.** Not durable, not multi-instance safe.
- **Pinned trust model.** Both verification keys are configured out of band;
  there is no PKI, certificate, or revocation layer.
- **No rate limiting, DoS hardening, or fuzzing in CI.** The wire decoders
  are strict and fuzz-targeted, but continuous fuzzing infrastructure is not
  deployed.
- **The rule families are not cryptographic primitives.** See
  MATHEMATICAL_FOUNDATIONS.md for the per-family analysis.

Do not use this prototype to protect production systems, funds, or sensitive
data.

## Known limitations (engineering)

- `Responder` replay cache is a `HashSet` in memory (unbounded growth across
  a long-lived process is possible; instance-per-handshake usage avoids it).
- Clock skew handling assumes loosely synchronized clocks.
- The `Hex` crate is used only by the demo binary.

## Disclosure policy

Security-relevant changes will be documented in this file, THREAT_MODEL.md,
and the changelog of the release notes. Because this is a research prototype,
we recommend treating every release as unvetted until independent review.
