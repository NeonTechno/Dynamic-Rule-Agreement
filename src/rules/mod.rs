//! Dynamic rule engine: versioned families, registry, canonical parameters,
//! and policy-driven selection.
//!
//! Design invariants:
//! - Every rule family is independently defined, versioned, and validated.
//! - Unknown rule identifiers are rejected before parameters are interpreted.
//! - Parameters and targets have canonical encodings with structural bounds.
//! - Selection is policy-constrained and randomized only by a CSPRNG, then
//!   authenticated through the handshake transcript.
//! - No family is claimed to provide cryptographic hardness or zero-knowledge.

pub mod encoding;
pub mod families;
pub mod parameters;
pub mod registry;
pub mod selection;
pub mod validation;

pub use crate::error::DraError;
pub use encoding::MAX_MESSAGE_BYTES;
pub use families::{RuleDescriptor, RuleFamily, RuleMode};
pub use parameters::{RuleParams, Target, MODULUS};
pub use registry::{RuleCapability, RuleRegistry};
pub use selection::{negotiate, Agreement, PeerCapabilities, SelectionPolicy, SigAlgorithm};
