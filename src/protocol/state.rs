//! Explicit handshake state machine states and legal transitions.
//!
//! There is no implicit fallback path: a session ends in exactly one terminal
//! state (`Accepted`, `Rejected`, `Expired`, or `Incompatible`) and every
//! other transition is a named error.

use crate::error::DraError;

/// States of a DRA v3 handshake session, seen from either peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No message exchanged yet.
    Initialized,
    /// This peer sent its hello and awaits the peer hello.
    HelloSent,
    /// Peer hello accepted; rule negotiation complete for the responder.
    HelloReceived,
    /// The initiator has validated the negotiated agreement.
    Negotiated,
    /// This peer sent (responder) or received (initiator) a challenge.
    ChallengeSent,
    /// This peer produced (initiator) or received (responder) a response.
    Responded,
    /// The initiator's response verified; finish pending or received.
    Verified,
    /// Terminal: every check succeeded; the session is established.
    Accepted,
    /// Terminal: a cryptographic or framing check failed.
    Rejected,
    /// Terminal: the challenge window was violated.
    Expired,
    /// Terminal: no compatible version, rule, or algorithm exists.
    Incompatible,
}

impl SessionState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            SessionState::Accepted
                | SessionState::Rejected
                | SessionState::Expired
                | SessionState::Incompatible
        )
    }

    /// Map a verification failure to the matching terminal state.
    pub fn terminal_for(error: &DraError) -> SessionState {
        match error {
            DraError::IncompatiblePeer
            | DraError::UnknownRule
            | DraError::RuleSubstitution
            | DraError::PolicyViolation
            | DraError::UnsupportedVersion
            | DraError::UnsupportedAlgorithm => SessionState::Incompatible,
            DraError::ExpiredChallenge => SessionState::Expired,
            _ => SessionState::Rejected,
        }
    }
}
