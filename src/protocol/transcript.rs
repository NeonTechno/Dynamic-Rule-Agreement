//! Domain-separated handshake transcript.
//!
//! Every handshake message, both long-term identity keys, and all negotiated
//! values are absorbed into a single running SHA-256 state with explicit
//! length-prefixed labels. All signatures in the protocol cover a transcript
//! prefix, which makes replay across sessions and message reordering fail
//! signature verification even before replay-cache checks run.

use sha2::{Digest, Sha256};

/// Running, domain-separated transcript hash.
#[derive(Clone)]
pub struct Transcript {
    hasher: Sha256,
}

impl Transcript {
    pub fn new(domain: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update((domain.len() as u64).to_be_bytes());
        hasher.update(domain.as_bytes());
        Self { hasher }
    }

    /// Absorb a labeled field. Both label and payload are length-prefixed.
    pub fn absorb(&mut self, label: &str, bytes: &[u8]) {
        self.hasher.update((label.len() as u64).to_be_bytes());
        self.hasher.update(label.as_bytes());
        self.hasher.update((bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    /// Snapshot of the transcript hash up to this point.
    pub fn snapshot(&self) -> [u8; 32] {
        let hasher = self.hasher.clone();
        hasher.finalize().into()
    }
}

/// Signature context labels, one per signed stage of the handshake.
pub const DOMAIN_HANDSHAKE: &str = "DRA/v3/handshake";
pub const LABEL_RESPONSE_SIGNATURE: &str = "DRA/v3/response";
pub const LABEL_FINISH_SIGNATURE: &str = "DRA/v3/finish";
pub const LABEL_CHALLENGE_COMMITMENT: &str = "DRA/v3/challenge";
