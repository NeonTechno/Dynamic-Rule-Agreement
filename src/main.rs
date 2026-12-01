//! DRA v3 demo: a complete handshake between two in-process peers.

use std::sync::Arc;

use dynamic_rule_agreement::OsRng;
use dynamic_rule_agreement::{
    protocol::HandshakeMessage, unix_time_now, Initiator, Responder, RuleRegistry, SelectionPolicy,
    PROTOCOL_VERSION,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let server_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let registry = Arc::new(RuleRegistry::standard());
    let client_policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
    let server_policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);

    let client_vk = client_key.verifying_key();
    let server_vk = server_key.verifying_key();
    let (mut initiator, client_hello) = Initiator::new(
        client_key,
        server_vk,
        registry.clone(),
        client_policy,
        &mut OsRng,
    )?;
    let mut responder = Responder::new(server_key, client_vk, registry, server_policy, &mut OsRng);

    let now = unix_time_now()?;

    let reply = responder
        .receive(
            &HandshakeMessage::ClientHello(client_hello),
            now,
            &mut OsRng,
        )?
        .expect("server hello");
    println!("phase 1+2: negotiated {reply:?}");
    initiator.receive(&reply, now)?;

    let challenge = responder.issue_challenge(now, &mut OsRng)?;
    println!(
        "phase 3: challenge for rule {} v{} mode {:?}",
        challenge.rule.id, challenge.rule.version, challenge.mode
    );

    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), now)?
        .expect("response");
    let finish = responder
        .receive(&response, now, &mut OsRng)?
        .expect("finish");
    initiator.receive(&finish, now)?;

    let client_session = initiator.session()?;
    let server_session = responder.session()?;
    assert_eq!(client_session, server_session);
    println!("phase 4+5: handshake accepted");
    println!("session id: {}", hex::encode(client_session.session_id));
    Ok(())
}
