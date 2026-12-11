//! Dynamic Rule Agreement (DRA) — an experimental protocol in which peers
//! dynamically negotiate, instantiate, and verify versioned mathematical rule
//! systems as part of an authenticated handshake.
//!
//! Layering:
//! - [`rules`]: versioned rule families, registry, canonical parameters, and
//!   policy-driven selection. Purely mathematical; no protocol logic.
//! - [`protocol`]: the DRA v3 handshake state machine, canonical wire
//!   messages, and transcript-bound Ed25519 authentication. Transport-free.
//!
//! Security boundary: authentication comes exclusively from Ed25519 signatures
//! over the handshake transcript. The mathematical relations are consistency
//! checks, not proofs of knowledge; see SECURITY.md and THREAT_MODEL.md.

pub mod error;
pub mod keys;
pub mod limits;
pub mod protocol;
pub mod replay;
pub mod rng;
pub mod rules;

pub use error::DraError;
pub use keys::{KeyAction, KeyRecord, KeyRing, KeyTransition};
pub use limits::{ChallengeLimiter, LimitError, PeerLimits};
pub use protocol::{
    challenge_commitment, unix_time_now, Initiator, Responder, Session, SessionState,
    PROTOCOL_VERSION,
};
#[cfg(feature = "sqlite")]
pub use replay::sqlite::SqliteReplayStore;
pub use replay::{MemoryReplayStore, ReplayStore, ReplayStoreError};
pub use rng::OsRng;
pub use rules::{
    negotiate, Agreement, PeerCapabilities, RuleCapability, RuleDescriptor, RuleFamily, RuleMode,
    RuleParams, RuleRegistry, SelectionPolicy, SigAlgorithm, Target, MODULUS,
};
