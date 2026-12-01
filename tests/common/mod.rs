//! Shared handshake helpers for the integration test suites.

#![allow(dead_code)]

use std::sync::Arc;

use dynamic_rule_agreement::OsRng;
use dynamic_rule_agreement::{
    Initiator, Responder, RuleRegistry, SelectionPolicy, Session, PROTOCOL_VERSION,
};

/// A matched pair of peers with pinned long-term keys.
pub struct PeerPair {
    pub client_key: ed25519_dalek::SigningKey,
    pub server_key: ed25519_dalek::SigningKey,
    pub registry: Arc<RuleRegistry>,
}

impl PeerPair {
    pub fn new() -> Self {
        Self {
            client_key: ed25519_dalek::SigningKey::generate(&mut OsRng),
            server_key: ed25519_dalek::SigningKey::generate(&mut OsRng),
            registry: Arc::new(RuleRegistry::standard()),
        }
    }

    pub fn policy(&self) -> SelectionPolicy {
        SelectionPolicy::permissive(&[PROTOCOL_VERSION])
    }

    pub fn client_policy(
        &self,
        policy: SelectionPolicy,
    ) -> (Initiator, dynamic_rule_agreement::protocol::ClientHello) {
        Initiator::new(
            self.client_key.clone(),
            self.server_key.verifying_key(),
            self.registry.clone(),
            policy,
            &mut OsRng,
        )
        .expect("initiator")
    }

    pub fn responder(&self, policy: SelectionPolicy) -> Responder {
        Responder::new(
            self.server_key.clone(),
            self.client_key.verifying_key(),
            self.registry.clone(),
            policy,
            &mut OsRng,
        )
    }
}

/// Run a complete, valid handshake and return both session records.
pub fn complete_handshake(pair: &PeerPair) -> (Session, Session) {
    let (mut initiator, hello) = pair.client_policy(pair.policy());
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let reply = responder
        .receive(
            &dynamic_rule_agreement::protocol::HandshakeMessage::ClientHello(hello),
            now,
            &mut OsRng,
        )
        .expect("server hello")
        .expect("server hello message");
    initiator.receive(&reply, now).expect("negotiated");
    let challenge = responder
        .issue_challenge(now, &mut OsRng)
        .expect("challenge");
    let response = initiator
        .receive(
            &dynamic_rule_agreement::protocol::HandshakeMessage::Challenge(challenge),
            now,
        )
        .expect("response")
        .expect("response message");
    let finish = responder
        .receive(&response, now, &mut OsRng)
        .expect("finish")
        .expect("finish message");
    initiator.receive(&finish, now).expect("accepted");
    (
        initiator.session().expect("client session"),
        responder.session().expect("server session"),
    )
}
