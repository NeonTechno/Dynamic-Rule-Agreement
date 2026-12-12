//! Authenticated negotiation protocol, DRA v3.
//!
//! Five phases, each bound into a single domain-separated transcript that both
//! long-term identity keys sign:
//!
//! 1. `ClientHello`   — initiator capability advertisement.
//! 2. `ServerHello`   — responder's policy-driven rule selection.
//! 3. `Challenge`     — expiring, commitment-bound challenge instance.
//! 4. `Response`      — witness plus initiator signature over the transcript.
//! 5. `Finish`        — responder signature over the full transcript.
//!
//! The core is transport-independent: every phase exchanges opaque
//! `HandshakeMessage` frames that can be carried by TCP, QUIC, or an in-memory
//! channel without touching the verification engine.

pub mod messages;
pub mod state;
pub mod transcript;

pub use messages::{Challenge, ClientHello, Finish, HandshakeMessage, Response, ServerHello};
pub use state::SessionState;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier as _, VerifyingKey};
use rand_core::Rng;

use crate::error::DraError;
use crate::keys::KeyRing;
use crate::limits::{ChallengeLimiter, LimitError};
use crate::protocol::transcript::{
    Transcript, DOMAIN_HANDSHAKE, LABEL_CHALLENGE_COMMITMENT, LABEL_FINISH_SIGNATURE,
    LABEL_RESPONSE_SIGNATURE,
};
use crate::replay::{MemoryReplayStore, ReplayStore};
use crate::rules::encoding::hash_domain;
use crate::rules::families::RuleMode;
use crate::rules::parameters::{RuleParams, Target, MODULUS};
use crate::rules::registry::RuleRegistry;
use crate::rules::selection::{negotiate, PeerCapabilities, SelectionPolicy, SigAlgorithm};

/// Current wire protocol version. Not compatible with DRA v1 or v2.
pub const PROTOCOL_VERSION: u16 = 3;

/// Allowed clock skew when validating challenge time windows.
pub const CLOCK_SKEW_SECONDS: u64 = 5;

/// Successful end state of a handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub protocol_version: u16,
    pub rule: crate::rules::registry::RuleCapability,
    pub sig_algorithm: SigAlgorithm,
    /// Final transcript hash; uniquely identifies the authenticated session.
    pub session_id: [u8; 32],
}

fn fail(state: &mut SessionState, error: DraError) -> DraError {
    if !state.is_terminal() {
        *state = SessionState::terminal_for(&error);
    }
    error
}

fn absorb_keys(transcript: &mut Transcript, initiator: &VerifyingKey, responder: &VerifyingKey) {
    transcript.absorb("initiator_key", &initiator.to_bytes());
    transcript.absorb("responder_key", &responder.to_bytes());
}

/// Unforgeable per-peer identifier: the peer's long-term public key.
fn peer_identifier(key: &VerifyingKey) -> [u8; 32] {
    key.to_bytes()
}

fn limit_error(error: LimitError) -> DraError {
    match error {
        LimitError::RateLimited => DraError::RateLimited,
        LimitError::Unavailable => DraError::ReplayStoreUnavailable,
    }
}

fn response_signature_message(snapshot: &[u8; 32], witness: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(LABEL_RESPONSE_SIGNATURE.len() + 40);
    message.extend_from_slice(LABEL_RESPONSE_SIGNATURE.as_bytes());
    message.extend_from_slice(snapshot);
    message.extend_from_slice(&witness.to_be_bytes());
    message
}

fn finish_signature_message(snapshot: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(LABEL_FINISH_SIGNATURE.len() + 32);
    message.extend_from_slice(LABEL_FINISH_SIGNATURE.as_bytes());
    message.extend_from_slice(snapshot);
    message
}

/// Commitment binding every challenge field, including the negotiated rule.
pub fn challenge_commitment(challenge: &Challenge) -> [u8; 32] {
    let public_input: &[u8] = match challenge.public_input {
        Some(x) => &x.to_be_bytes(),
        None => &[],
    };
    hash_domain(
        LABEL_CHALLENGE_COMMITMENT.as_bytes(),
        &[
            &challenge.protocol_version.to_be_bytes(),
            &challenge.issued_at_unix.to_be_bytes(),
            &challenge.expires_at_unix.to_be_bytes(),
            &challenge.nonce,
            &challenge.rule.id.to_be_bytes(),
            &challenge.rule.version.to_be_bytes(),
            &[challenge.mode.as_u8()],
            public_input,
            &challenge.params,
            &challenge.target,
        ],
    )
}

/// Time source helper for applications that use the system clock.
pub fn unix_time_now() -> Result<u64, DraError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DraError::ClockUnavailable)?
        .as_secs())
}

// ---------------------------------------------------------------------------
// Initiator (client side)
// ---------------------------------------------------------------------------

/// Drives the initiator side of a DRA v3 handshake.
pub struct Initiator {
    state: SessionState,
    signing_key: SigningKey,
    peer_key: VerifyingKey,
    registry: Arc<RuleRegistry>,
    policy: SelectionPolicy,
    transcript: Transcript,
    client_hello: ClientHello,
    agreement: Option<crate::rules::selection::Agreement>,
    key_ring: Option<Arc<KeyRing>>,
}

impl Initiator {
    /// Create an initiator and its first handshake message.
    ///
    /// `peer_key` is the pinned long-term key of the responder; production
    /// deployments would replace pinning with a PKI or certificate layer.
    pub fn new(
        signing_key: SigningKey,
        peer_key: VerifyingKey,
        registry: Arc<RuleRegistry>,
        policy: SelectionPolicy,
        rng: &mut impl Rng,
    ) -> Result<(Self, ClientHello), DraError> {
        let mut nonce = [0_u8; 32];
        rng.fill_bytes(&mut nonce);
        let advertised_rules: Vec<_> = registry
            .capabilities()
            .into_iter()
            .filter(|cap| {
                policy.allowed_rules.contains(&cap.id)
                    && registry
                        .descriptor(cap.id)
                        .map(|d| policy.allow_deprecated || !d.deprecated)
                        .unwrap_or(false)
            })
            .collect();
        if advertised_rules.is_empty() {
            return Err(DraError::PolicyViolation);
        }
        let client_hello = ClientHello {
            capabilities: PeerCapabilities {
                protocol_versions: policy.protocol_versions.clone(),
                rules: advertised_rules,
                sig_algorithms: policy.sig_algorithms.clone(),
            },
            nonce,
        };
        let mut transcript = Transcript::new(DOMAIN_HANDSHAKE);
        transcript.absorb("client_hello", &client_hello.encode());
        let initiator = Self {
            client_hello: client_hello.clone(),
            state: SessionState::HelloSent,
            signing_key,
            peer_key,
            registry,
            policy,
            transcript,
            agreement: None,
            key_ring: None,
        };
        Ok((initiator, client_hello))
    }

    /// Enforce peer key validity windows and revocation at handshake time.
    pub fn with_key_ring(mut self, ring: Arc<KeyRing>) -> Self {
        self.key_ring = Some(ring);
        self
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    /// Session summary; only available after `Accepted`.
    pub fn session(&self) -> Result<Session, DraError> {
        if self.state != SessionState::Accepted {
            return Err(DraError::InvalidStateTransition);
        }
        let agreement = self.agreement.as_ref().expect("agreement set after accept");
        Ok(Session {
            protocol_version: agreement.protocol_version,
            rule: agreement.rule,
            sig_algorithm: agreement.sig_algorithm,
            session_id: self.transcript.snapshot(),
        })
    }

    /// Feed one peer message; returns the next message to send, if any.
    pub fn receive(
        &mut self,
        message: &HandshakeMessage,
        now_unix: u64,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        if self.state.is_terminal() {
            return Err(fail(&mut self.state, DraError::InvalidStateTransition));
        }
        match (self.state, message) {
            (SessionState::HelloSent, HandshakeMessage::ServerHello(hello)) => {
                self.handle_server_hello(hello, now_unix)
            }
            (SessionState::Negotiated, HandshakeMessage::Challenge(challenge)) => {
                self.handle_challenge(challenge, now_unix)
            }
            (SessionState::Responded, HandshakeMessage::Finish(finish)) => {
                self.handle_finish(finish)
            }
            _ => Err(fail(&mut self.state, DraError::InvalidStateTransition)),
        }
    }

    fn handle_server_hello(
        &mut self,
        hello: &ServerHello,
        now_unix: u64,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        // Peer key lifecycle check happens before agreement validation.
        if let Some(ring) = &self.key_ring {
            if let Err(error) = ring.valid_peer_key(&self.peer_key, now_unix) {
                return Err(fail(&mut self.state, error));
            }
        }
        let result = self.validate_server_hello(hello);
        if let Err(error) = result {
            return Err(fail(&mut self.state, error));
        }
        let agreement = result.expect("checked above");
        self.transcript.absorb("server_hello", &hello.encode());
        absorb_keys(
            &mut self.transcript,
            &self.signing_key.verifying_key(),
            &self.peer_key,
        );
        self.agreement = Some(agreement);
        self.state = SessionState::Negotiated;
        Ok(None)
    }

    fn validate_server_hello(
        &self,
        hello: &ServerHello,
    ) -> Result<crate::rules::selection::Agreement, DraError> {
        let caps = &self.client_hello.capabilities;
        if !caps.protocol_versions.contains(&hello.protocol_version) {
            return Err(DraError::UnsupportedVersion);
        }
        if !caps.sig_algorithms.contains(&hello.sig_algorithm) {
            return Err(DraError::UnsupportedAlgorithm);
        }
        if !self.policy.allowed_rules.contains(&hello.rule.id) {
            return Err(DraError::PolicyViolation);
        }
        let descriptor = self.registry.descriptor(hello.rule.id)?;
        if descriptor.version != hello.rule.version {
            return Err(DraError::UnknownRule);
        }
        if descriptor.deprecated && !self.policy.allow_deprecated {
            return Err(DraError::PolicyViolation);
        }
        if !caps.rules.contains(&hello.rule) {
            return Err(DraError::RuleSubstitution);
        }
        Ok(crate::rules::selection::Agreement {
            protocol_version: hello.protocol_version,
            rule: hello.rule,
            sig_algorithm: hello.sig_algorithm,
        })
    }

    fn handle_challenge(
        &mut self,
        challenge: &Challenge,
        now_unix: u64,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        let result = self.verify_challenge(challenge, now_unix);
        if let Err(error) = result {
            return Err(fail(&mut self.state, error));
        }
        let witness = result.expect("checked above");
        let snapshot = self.transcript.snapshot();
        let signature = self
            .signing_key
            .sign(&response_signature_message(&snapshot, witness))
            .to_bytes();
        let response = Response { witness, signature };
        self.transcript.absorb("response", &response.encode());
        self.state = SessionState::Responded;
        Ok(Some(HandshakeMessage::Response(response)))
    }

    fn verify_challenge(&mut self, challenge: &Challenge, now_unix: u64) -> Result<u64, DraError> {
        let agreement = self
            .agreement
            .as_ref()
            .ok_or(DraError::InvalidStateTransition)?;
        if challenge.protocol_version != agreement.protocol_version {
            return Err(DraError::UnsupportedVersion);
        }
        if challenge.rule != agreement.rule {
            return Err(DraError::RuleSubstitution);
        }
        crate::rules::validation::check_time_window(
            now_unix,
            challenge.issued_at_unix,
            challenge.expires_at_unix,
            CLOCK_SKEW_SECONDS,
        )?;
        let family = self
            .registry
            .family(challenge.rule.id)
            .ok_or(DraError::UnknownRule)?;
        if family.descriptor().mode != challenge.mode {
            return Err(DraError::MalformedMessage);
        }
        let params = RuleParams::decode(challenge.rule.id, &challenge.params)?;
        params.validate()?;
        let target = Target::decode(challenge.rule.id, &challenge.target)?;
        if challenge_commitment(challenge) != challenge.commitment {
            return Err(DraError::InvalidCommitment);
        }
        let witness = match challenge.mode {
            RuleMode::Solve => family.invert(&params, &target)?,
            RuleMode::Evaluate => {
                let x = challenge.public_input.ok_or(DraError::MalformedMessage)?;
                if family.evaluate(&params, x)? != target {
                    return Err(DraError::InvalidRuleProof);
                }
                x
            }
        };
        if witness >= MODULUS {
            return Err(DraError::InvalidRuleProof);
        }
        self.transcript.absorb("challenge", &challenge.encode());
        Ok(witness)
    }

    fn handle_finish(&mut self, finish: &Finish) -> Result<Option<HandshakeMessage>, DraError> {
        let snapshot = self.transcript.snapshot();
        let signature = Signature::from_bytes(&finish.signature);
        if self
            .peer_key
            .verify(&finish_signature_message(&snapshot), &signature)
            .is_err()
        {
            return Err(fail(&mut self.state, DraError::InvalidSignature));
        }
        self.transcript.absorb("finish", &finish.encode());
        self.state = SessionState::Accepted;
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Responder (server side)
// ---------------------------------------------------------------------------

/// Drives the responder side of a DRA v3 handshake.
///
/// Replay protection: consumed challenge nonces are recorded in a pluggable
/// [`ReplayStore`] (in-memory by default, SQLite for durable multi-instance
/// deployments) and are only claimed after full verification, so failed
/// forgeries cannot poison the cache.
///
/// Optional hardening, enabled through the builder methods and otherwise
/// inert (v3 behavior):
///
/// * [`Responder::with_replay_store`] — durable replay backend.
/// * [`Responder::with_key_ring`] — peer key validity windows and revocation,
///   enforced against the handshake's own authenticated time.
/// * [`Responder::with_limiter`] — per-peer handshake/challenge budgets,
///   enforced before rule evaluation or signature verification.
pub struct Responder {
    state: SessionState,
    signing_key: SigningKey,
    peer_key: VerifyingKey,
    registry: Arc<RuleRegistry>,
    policy: SelectionPolicy,
    transcript: Transcript,
    server_nonce: [u8; 32],
    agreement: Option<crate::rules::selection::Agreement>,
    challenge: Option<Challenge>,
    challenge_snapshot: Option<[u8; 32]>,
    replay_store: Arc<dyn ReplayStore>,
    key_ring: Option<Arc<KeyRing>>,
    limiter: Option<Arc<ChallengeLimiter>>,
}

impl Responder {
    pub fn new(
        signing_key: SigningKey,
        peer_key: VerifyingKey,
        registry: Arc<RuleRegistry>,
        policy: SelectionPolicy,
        rng: &mut impl Rng,
    ) -> Self {
        let mut server_nonce = [0_u8; 32];
        rng.fill_bytes(&mut server_nonce);
        Self {
            state: SessionState::Initialized,
            signing_key,
            peer_key,
            registry,
            policy,
            transcript: Transcript::new(DOMAIN_HANDSHAKE),
            server_nonce,
            agreement: None,
            challenge: None,
            challenge_snapshot: None,
            replay_store: Arc::new(MemoryReplayStore::new()),
            key_ring: None,
            limiter: None,
        }
    }

    /// Use a specific (for example durable, shared) replay store.
    pub fn with_replay_store(mut self, store: Arc<dyn ReplayStore>) -> Self {
        self.replay_store = store;
        self
    }

    /// Enforce peer key validity windows and revocation at handshake time.
    pub fn with_key_ring(mut self, ring: Arc<KeyRing>) -> Self {
        self.key_ring = Some(ring);
        self
    }

    /// Enforce per-peer handshake and challenge budgets.
    pub fn with_limiter(mut self, limiter: Arc<ChallengeLimiter>) -> Self {
        self.limiter = Some(limiter);
        self
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn session(&self) -> Result<Session, DraError> {
        if self.state != SessionState::Accepted {
            return Err(DraError::InvalidStateTransition);
        }
        let agreement = self.agreement.as_ref().expect("agreement set after accept");
        Ok(Session {
            protocol_version: agreement.protocol_version,
            rule: agreement.rule,
            sig_algorithm: agreement.sig_algorithm,
            session_id: self.transcript.snapshot(),
        })
    }

    /// Feed one peer message; returns the next message to send, if any.
    pub fn receive(
        &mut self,
        message: &HandshakeMessage,
        now_unix: u64,
        rng: &mut impl Rng,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        if self.state.is_terminal() {
            return Err(fail(&mut self.state, DraError::InvalidStateTransition));
        }
        match (self.state, message) {
            (SessionState::Initialized, HandshakeMessage::ClientHello(hello)) => {
                self.handle_client_hello(hello, now_unix, rng)
            }
            (SessionState::ChallengeSent, HandshakeMessage::Response(response)) => {
                self.handle_response(response, now_unix)
            }
            _ => Err(fail(&mut self.state, DraError::InvalidStateTransition)),
        }
    }

    /// Issue the Phase 3 challenge after the agreement has been sent.
    pub fn issue_challenge(
        &mut self,
        now_unix: u64,
        rng: &mut impl Rng,
    ) -> Result<Challenge, DraError> {
        if self.state != SessionState::HelloReceived {
            return Err(fail(&mut self.state, DraError::InvalidStateTransition));
        }
        if let Some(limiter) = &self.limiter {
            let peer_id = peer_identifier(&self.peer_key);
            let result = limiter
                .allow_challenge(&peer_id, now_unix)
                .map_err(limit_error);
            if let Err(error) = result {
                return Err(fail(&mut self.state, error));
            }
        }
        let result = self.build_challenge(now_unix, rng);
        match result {
            Ok(challenge) => {
                self.transcript.absorb("challenge", &challenge.encode());
                self.challenge_snapshot = Some(self.transcript.snapshot());
                self.challenge = Some(challenge.clone());
                self.state = SessionState::ChallengeSent;
                Ok(challenge)
            }
            Err(error) => Err(fail(&mut self.state, error)),
        }
    }

    fn build_challenge(
        &mut self,
        now_unix: u64,
        rng: &mut impl Rng,
    ) -> Result<Challenge, DraError> {
        let agreement = self
            .agreement
            .as_ref()
            .ok_or(DraError::InvalidStateTransition)?;
        let family = self
            .registry
            .family(agreement.rule.id)
            .ok_or(DraError::UnknownRule)?;
        let params = RuleParams::generate(agreement.rule.id, rng)?;
        params.validate()?;
        let (public_input, target) = family.generate_challenge(&params, rng)?;
        let mut nonce = [0_u8; 32];
        rng.fill_bytes(&mut nonce);
        let ttl = self.policy.challenge_ttl_seconds;
        let challenge = Challenge {
            protocol_version: agreement.protocol_version,
            nonce,
            issued_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl),
            rule: agreement.rule,
            mode: family.descriptor().mode,
            public_input,
            params: params.encode(),
            target: target.encode(),
            commitment: [0_u8; 32],
        };
        let mut challenge = challenge;
        challenge.commitment = challenge_commitment(&challenge);
        Ok(challenge)
    }

    fn handle_client_hello(
        &mut self,
        hello: &ClientHello,
        now_unix: u64,
        rng: &mut impl Rng,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        // Cheap, policy-level gating happens before any negotiation, rule, or
        // signature work: peer key lifecycle state and per-peer budgets.
        if let Some(ring) = &self.key_ring {
            if let Err(error) = ring.valid_peer_key(&self.peer_key, now_unix) {
                return Err(fail(&mut self.state, error));
            }
        }
        if let Some(limiter) = &self.limiter {
            let peer_id = peer_identifier(&self.peer_key);
            let result = limiter
                .allow_handshake(&peer_id, now_unix)
                .map_err(limit_error);
            if let Err(error) = result {
                return Err(fail(&mut self.state, error));
            }
        }
        let result = negotiate(&self.registry, &self.policy, &hello.capabilities, rng);
        let agreement = match result {
            Ok(agreement) => agreement,
            Err(error) => return Err(fail(&mut self.state, error)),
        };
        let server_hello = ServerHello {
            protocol_version: agreement.protocol_version,
            rule: agreement.rule,
            sig_algorithm: agreement.sig_algorithm,
            nonce: self.server_nonce,
        };
        self.transcript.absorb("client_hello", &hello.encode());
        self.transcript
            .absorb("server_hello", &server_hello.encode());
        absorb_keys(
            &mut self.transcript,
            &self.peer_key,
            &self.signing_key.verifying_key(),
        );
        self.agreement = Some(agreement);
        self.state = SessionState::HelloReceived;
        Ok(Some(HandshakeMessage::ServerHello(server_hello)))
    }

    fn handle_response(
        &mut self,
        response: &Response,
        now_unix: u64,
    ) -> Result<Option<HandshakeMessage>, DraError> {
        let result = self.verify_response(response, now_unix);
        if let Err(error) = result {
            return Err(fail(&mut self.state, error));
        }
        let signature = self
            .signing_key
            .sign(&finish_signature_message(&self.transcript.snapshot()))
            .to_bytes();
        let finish = Finish { signature };
        self.transcript.absorb("finish", &finish.encode());
        self.state = SessionState::Accepted;
        Ok(Some(HandshakeMessage::Finish(finish)))
    }

    fn verify_response(&mut self, response: &Response, now_unix: u64) -> Result<(), DraError> {
        let challenge = self
            .challenge
            .as_ref()
            .ok_or(DraError::InvalidStateTransition)?;
        crate::rules::validation::check_time_window(
            now_unix,
            challenge.issued_at_unix,
            challenge.expires_at_unix,
            CLOCK_SKEW_SECONDS,
        )?;
        // Fast-path duplicate rejection. This probe is non-binding: it must
        // never consume the nonce, because a forged response that fails later
        // verification must not poison the cache (v3 invariant, preserved).
        let known = self
            .replay_store
            .check(&challenge.nonce, now_unix)
            .map_err(|_| DraError::ReplayStoreUnavailable)?;
        if known {
            return Err(DraError::Replay);
        }
        if challenge_commitment(challenge) != challenge.commitment {
            return Err(DraError::InvalidCommitment);
        }
        let family = self
            .registry
            .family(challenge.rule.id)
            .ok_or(DraError::UnknownRule)?;
        let params = RuleParams::decode(challenge.rule.id, &challenge.params)?;
        params.validate()?;
        let target = Target::decode(challenge.rule.id, &challenge.target)?;
        if family.evaluate(&params, response.witness)? != target {
            return Err(DraError::InvalidRuleProof);
        }
        let snapshot = self
            .challenge_snapshot
            .as_ref()
            .ok_or(DraError::InvalidStateTransition)?;
        let signature = Signature::from_bytes(&response.signature);
        let message = response_signature_message(snapshot, response.witness);
        if self.peer_key.verify(&message, &signature).is_err() {
            return Err(DraError::InvalidSignature);
        }
        // Full verification succeeded: the nonce is consumed atomically and
        // durably (per backend). Only one concurrent handshake holding this
        // nonce can observe `Ok(true)`.
        let claimed = self
            .replay_store
            .claim(&challenge.nonce, now_unix, challenge.expires_at_unix)
            .map_err(|_| DraError::ReplayStoreUnavailable)?;
        if !claimed {
            return Err(DraError::Replay);
        }
        self.transcript.absorb("response", &response.encode());
        self.state = SessionState::Verified;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRng;

    fn run_handshake() -> (Session, Session) {
        let client = SigningKey::generate(&mut OsRng);
        let server = SigningKey::generate(&mut OsRng);
        let client_vk = client.verifying_key();
        let server_vk = server.verifying_key();
        let registry = Arc::new(RuleRegistry::standard());
        let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
        let (mut initiator, hello) = Initiator::new(
            client,
            server_vk,
            registry.clone(),
            policy.clone(),
            &mut OsRng,
        )
        .expect("initiator");
        let mut responder = Responder::new(server, client_vk, registry, policy, &mut OsRng);
        let now = unix_time_now().expect("clock");
        let reply = responder
            .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
            .expect("server hello")
            .expect("server hello message");
        initiator.receive(&reply, now).expect("negotiated");
        let challenge = responder
            .issue_challenge(now, &mut OsRng)
            .expect("challenge");
        let response = initiator
            .receive(&HandshakeMessage::Challenge(challenge), now)
            .expect("response")
            .expect("response message");
        let finish = responder
            .receive(&response, now, &mut OsRng)
            .expect("finish")
            .expect("finish message");
        initiator.receive(&finish, now).expect("accepted");
        (
            initiator.session().expect("session"),
            responder.session().expect("session"),
        )
    }

    #[test]
    fn full_handshake_is_accepted_with_matching_sessions() {
        let (client_session, server_session) = run_handshake();
        assert_eq!(client_session, server_session);
        assert_eq!(client_session.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn challenge_binds_the_selected_rule() {
        let client = SigningKey::generate(&mut OsRng);
        let server = SigningKey::generate(&mut OsRng);
        let registry = Arc::new(RuleRegistry::standard());
        let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
        let client_vk = client.verifying_key();
        let (mut initiator, hello) = Initiator::new(
            client,
            server.verifying_key(),
            registry.clone(),
            policy.clone(),
            &mut OsRng,
        )
        .expect("initiator");
        let mut responder = Responder::new(server, client_vk, registry, policy, &mut OsRng);
        let now = unix_time_now().expect("clock");
        let reply = responder
            .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
            .expect("hello")
            .expect("hello message");
        initiator.receive(&reply, now).expect("negotiated");
        let mut challenge = responder
            .issue_challenge(now, &mut OsRng)
            .expect("challenge");
        challenge.nonce[0] ^= 1;
        assert_eq!(
            initiator
                .receive(&HandshakeMessage::Challenge(challenge), now)
                .err(),
            Some(DraError::InvalidCommitment)
        );
        assert_eq!(initiator.state(), SessionState::Rejected);
    }
}
