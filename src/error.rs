//! Shared error type for the DRA protocol, rule engine, and encoding layers.

use thiserror::Error;

/// Every failure mode of the DRA handshake and rule engine.
///
/// Errors are deliberately explicit: the protocol layer maps each variant to a
/// terminal session state (rejected, expired, or incompatible) and never falls
/// back to a weaker algorithm silently.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DraError {
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("unsupported signature algorithm")]
    UnsupportedAlgorithm,
    #[error("unsupported rule mode for this family")]
    UnsupportedRuleMode,
    #[error("unknown or unsupported rule identifier or version")]
    UnknownRule,
    #[error("negotiated rule was not offered by the peer (possible substitution)")]
    RuleSubstitution,
    #[error("selected rule violates the local security policy")]
    PolicyViolation,
    #[error("peers have no compatible protocol version, rule family, or algorithm")]
    IncompatiblePeer,
    #[error("handshake message is malformed or violates canonical encoding")]
    MalformedMessage,
    #[error("handshake message exceeds the size limit")]
    MessageTooLarge,
    #[error("invalid state transition for the current session state")]
    InvalidStateTransition,
    #[error("challenge has expired or its issue time is invalid")]
    ExpiredChallenge,
    #[error("challenge commitment does not match its contents")]
    InvalidCommitment,
    #[error("mathematical relation is not satisfied by the witness")]
    InvalidRuleProof,
    #[error("signature is invalid")]
    InvalidSignature,
    #[error("challenge nonce has already been consumed")]
    Replay,
    #[error("invalid rule parameters")]
    InvalidRule,
    #[error("registry already contains this rule identifier")]
    DuplicateRule,
    #[error("system clock is not available")]
    ClockUnavailable,
    #[error("replay store backend failed; failing closed")]
    ReplayStoreUnavailable,
    #[error("peer key is outside its validity window")]
    KeyNotValid,
    #[error("peer key has been revoked")]
    KeyRevoked,
    #[error("peer exceeded a configured rate or resource limit")]
    RateLimited,
}
