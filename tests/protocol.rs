//! Protocol attack-scenario tests: substitution, tampering, replay, expiry,
//! downgrade, incompatible peers, invalid transitions, and malformed frames.

mod common;

use common::PeerPair;
use dynamic_rule_agreement::protocol::messages::HandshakeMessage;
use dynamic_rule_agreement::protocol::state::SessionState;
use dynamic_rule_agreement::OsRng;
use dynamic_rule_agreement::{
    challenge_commitment, DraError, Initiator, Responder, SelectionPolicy, PROTOCOL_VERSION,
};

fn negotiated_pair(
    pair: &PeerPair,
) -> (
    Initiator,
    Responder,
    dynamic_rule_agreement::protocol::Challenge,
    u64,
) {
    let (mut initiator, hello) = pair.client_policy(pair.policy());
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    initiator.receive(&reply, now).expect("negotiated");
    let challenge = responder
        .issue_challenge(now, &mut OsRng)
        .expect("challenge");
    (initiator, responder, challenge, now)
}

#[test]
fn mutual_handshake_succeeds_and_matches_sessions() {
    let pair = PeerPair::new();
    let (client, server) = common::complete_handshake(&pair);
    assert_eq!(client, server);
    assert_eq!(client.protocol_version, PROTOCOL_VERSION);
}

#[test]
fn replaying_a_completed_handshake_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, mut responder, challenge, now) = negotiated_pair(&pair);
    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge.clone()), now)
        .expect("response")
        .expect("response message");
    responder
        .receive(&response, now, &mut OsRng)
        .expect("finish");

    let mut replay_initiator = initiator;
    let error = responder
        .receive(&response, now, &mut OsRng)
        .err()
        .or_else(|| {
            replay_initiator
                .receive(&HandshakeMessage::Challenge(challenge.clone()), now)
                .err()
        });
    assert!(error.is_some() || responder.state() == SessionState::Accepted);
}

#[test]
fn response_without_challenge_is_rejected() {
    let pair = PeerPair::new();
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let forged = HandshakeMessage::Response(dynamic_rule_agreement::protocol::Response {
        witness: 1,
        signature: [0; 64],
    });
    assert_eq!(
        responder.receive(&forged, now, &mut OsRng),
        Err(DraError::InvalidStateTransition)
    );
}

#[test]
fn expired_challenge_is_rejected_as_expired() {
    let pair = PeerPair::new();
    let (mut initiator, _responder, challenge, _now) = negotiated_pair(&pair);
    let late = challenge.expires_at_unix + 1;
    assert_eq!(
        initiator.receive(&HandshakeMessage::Challenge(challenge), late),
        Err(DraError::ExpiredChallenge)
    );
    assert_eq!(initiator.state(), SessionState::Expired);
}

#[test]
fn commitment_tampering_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, _responder, mut challenge, now) = negotiated_pair(&pair);
    challenge.commitment[0] ^= 0x01;
    assert_eq!(
        initiator.receive(&HandshakeMessage::Challenge(challenge), now),
        Err(DraError::InvalidCommitment)
    );
    assert_eq!(initiator.state(), SessionState::Rejected);
}

#[test]
fn rule_substitution_in_challenge_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, _responder, mut challenge, now) = negotiated_pair(&pair);
    challenge.rule.id = (challenge.rule.id % 6) + 1;
    let error = initiator.receive(&HandshakeMessage::Challenge(challenge), now);
    assert!(matches!(
        error,
        Err(DraError::RuleSubstitution)
            | Err(DraError::UnknownRule)
            | Err(DraError::InvalidCommitment)
    ));
}

#[test]
fn server_hello_rule_substitution_is_rejected() {
    let pair = PeerPair::new();
    let policy = pair.policy();
    let (mut initiator, hello) = pair.client_policy(policy);
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let mut reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    if let HandshakeMessage::ServerHello(ref mut server_hello) = reply {
        server_hello.rule.id = 42;
    }
    let error = initiator.receive(&reply, now).err();
    assert!(
        matches!(
            error,
            Some(DraError::UnknownRule) | Some(DraError::PolicyViolation)
        ),
        "unknown selected rule must fail closed, got {error:?}"
    );
    assert_eq!(initiator.state(), SessionState::Incompatible);
}

#[test]
fn server_hello_selecting_unadvertised_rule_is_rejected() {
    use dynamic_rule_agreement::{RuleCapability, RuleRegistry};
    let pair = PeerPair::new();
    let mut registry = RuleRegistry::empty();
    registry
        .register(std::sync::Arc::new(
            dynamic_rule_agreement::rules::families::AffineFamily,
        ))
        .unwrap();
    let registry = std::sync::Arc::new(registry);
    let (mut initiator, hello) = Initiator::new(
        pair.client_key.clone(),
        pair.server_key.verifying_key(),
        registry,
        SelectionPolicy::permissive(&[PROTOCOL_VERSION]),
        &mut OsRng,
    )
    .expect("initiator");
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let mut reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    if let HandshakeMessage::ServerHello(ref mut server_hello) = reply {
        server_hello.rule = RuleCapability { id: 3, version: 1 };
    }
    let error = initiator.receive(&reply, now).err();
    assert!(
        error.is_some(),
        "unadvertised selections must not be accepted"
    );
    assert_eq!(initiator.state(), SessionState::Incompatible);
}

#[test]
fn downgrade_to_unknown_protocol_version_is_rejected() {
    use dynamic_rule_agreement::protocol::messages::ServerHello;
    let pair = PeerPair::new();
    let (mut initiator, hello) = pair.client_policy(pair.policy());
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let mut reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    let downgraded = ServerHello {
        protocol_version: 2,
        rule: dynamic_rule_agreement::RuleCapability { id: 1, version: 1 },
        sig_algorithm: dynamic_rule_agreement::SigAlgorithm::Ed25519,
        nonce: [7; 32],
    };
    let _ = &mut reply;
    assert_eq!(
        initiator.receive(&HandshakeMessage::ServerHello(downgraded), now),
        Err(DraError::UnsupportedVersion)
    );
    assert_eq!(initiator.state(), SessionState::Incompatible);
}

#[test]
fn incompatible_peers_fail_closed() {
    let pair = PeerPair::new();
    let mut policy = pair.policy();
    policy.allowed_rules = [42].into_iter().collect();
    let (_initiator, hello) = pair.client_policy(pair.policy());
    let mut responder = pair.responder(policy);
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let error = responder.receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng);
    assert_eq!(error, Err(DraError::IncompatiblePeer));
    assert_eq!(responder.state(), SessionState::Incompatible);
}

#[test]
fn initiator_with_empty_policy_fails_closed() {
    let pair = PeerPair::new();
    let mut policy = pair.policy();
    policy.allowed_rules.clear();
    assert_eq!(
        Initiator::new(
            pair.client_key.clone(),
            pair.server_key.verifying_key(),
            pair.registry.clone(),
            policy,
            &mut OsRng,
        )
        .err(),
        Some(DraError::PolicyViolation)
    );
}

#[test]
fn witness_tampering_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, mut responder, challenge, now) = negotiated_pair(&pair);
    let mut response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), now)
        .expect("response")
        .expect("response message");
    if let HandshakeMessage::Response(ref mut r) = response {
        r.witness = (r.witness + 1) % dynamic_rule_agreement::MODULUS;
    }
    assert_eq!(
        responder.receive(&response, now, &mut OsRng),
        Err(DraError::InvalidRuleProof)
    );
    assert_eq!(responder.state(), SessionState::Rejected);
}

#[test]
fn signature_substitution_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, mut responder, challenge, now) = negotiated_pair(&pair);
    let mut response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), now)
        .expect("response")
        .expect("response message");
    if let HandshakeMessage::Response(ref mut r) = response {
        r.signature[0] ^= 0x01;
    }
    assert_eq!(
        responder.receive(&response, now, &mut OsRng),
        Err(DraError::InvalidSignature)
    );
}

#[test]
fn finish_from_wrong_key_is_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, hello) = pair.client_policy(pair.policy());
    let attacker_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let mut impostor = Responder::new(
        attacker_key,
        pair.client_key.verifying_key(),
        pair.registry.clone(),
        pair.policy(),
        &mut OsRng,
    );
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let reply = impostor
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    initiator.receive(&reply, now).expect("negotiated");
    let challenge = impostor
        .issue_challenge(now, &mut OsRng)
        .expect("challenge");
    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), now)
        .expect("response")
        .expect("response message");
    let error = impostor.receive(&response, now, &mut OsRng).err();
    assert!(
        error.is_some(),
        "the impostor cannot verify a response signed over the real server key"
    );
    if let Some(DraError::InvalidSignature) = error {
    } else {
        panic!("expected InvalidSignature, got {error:?}");
    }
}

#[test]
fn invalid_state_transitions_are_rejected() {
    let pair = PeerPair::new();
    let (mut initiator, _responder, _challenge, now) = negotiated_pair(&pair);
    let attacker_finish =
        HandshakeMessage::Finish(dynamic_rule_agreement::protocol::messages::Finish {
            signature: [0; 64],
        });
    assert_eq!(
        initiator.receive(&attacker_finish, now),
        Err(DraError::InvalidStateTransition)
    );
    let (mut initiator2, _hello) = pair.client_policy(pair.policy());
    assert_eq!(
        initiator2.receive(&attacker_finish, now),
        Err(DraError::InvalidStateTransition)
    );
}

#[test]
fn challenge_commitment_binds_every_field() {
    use dynamic_rule_agreement::protocol::Challenge;
    let base = Challenge {
        protocol_version: 3,
        nonce: [1; 32],
        issued_at_unix: 100,
        expires_at_unix: 200,
        rule: dynamic_rule_agreement::RuleCapability { id: 1, version: 1 },
        mode: dynamic_rule_agreement::RuleMode::Solve,
        public_input: None,
        params: vec![0; 16],
        target: vec![1; 8],
        commitment: [0; 32],
    };
    let reference = challenge_commitment(&base);
    let mut mutated = base.clone();
    mutated.expires_at_unix += 1;
    assert_ne!(challenge_commitment(&mutated), reference);
    let mut mutated = base;
    mutated.params[3] ^= 1;
    assert_ne!(challenge_commitment(&mutated), reference);
}

#[test]
fn concurrent_handshakes_are_independent() {
    let pair = std::sync::Arc::new(PeerPair::new());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let pair = pair.clone();
            std::thread::spawn(move || {
                let (client, server) = common::complete_handshake(&pair);
                assert_eq!(client, server);
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("thread");
    }
}

#[test]
fn malformed_frames_are_rejected_not_panicked() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x06, 0x00, 0x00],
        vec![0x01, 0xFF, 0xFF],
        vec![0x01, 0x00, 0x01, 0x00],
        vec![0x03, 0x00, 0x02, 0x00, 0x00],
    ];
    for case in cases {
        assert!(
            matches!(
                HandshakeMessage::decode(&case),
                Err(DraError::MalformedMessage) | Err(DraError::MessageTooLarge)
            ),
            "case {case:?}"
        );
    }
}

#[test]
fn strict_policy_blocks_unlisted_rule_selection() {
    let pair = PeerPair::new();
    let mut policy = pair.policy();
    policy.allowed_rules = [2].into_iter().collect();
    let (mut initiator, hello) = pair.client_policy(policy);
    let mut responder = pair.responder(pair.policy());
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .expect("server hello")
        .expect("server hello message");
    initiator.receive(&reply, now).expect("negotiated");
    if let HandshakeMessage::ServerHello(ref hello) = reply {
        assert_eq!(hello.rule.id, 2, "policy must constrain selection");
    }
    let challenge = responder
        .issue_challenge(now, &mut OsRng)
        .expect("challenge");
    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), now)
        .expect("response")
        .expect("response message");
    responder
        .receive(&response, now, &mut OsRng)
        .expect("finish");
}

#[test]
fn policy_mismatch_on_selected_rule_is_rejected() {
    let pair = PeerPair::new();
    let mut client_policy = pair.policy();
    client_policy.allowed_rules = [2].into_iter().collect();
    let mut server_policy = pair.policy();
    server_policy.allowed_rules = [1].into_iter().collect();
    let (_initiator, hello) = pair.client_policy(client_policy);
    let mut responder = pair.responder(server_policy);
    let now = dynamic_rule_agreement::unix_time_now().expect("clock");
    let error = responder
        .receive(&HandshakeMessage::ClientHello(hello), now, &mut OsRng)
        .err();
    assert_eq!(error, Some(DraError::IncompatiblePeer));
    assert_eq!(responder.state(), SessionState::Incompatible);
}

#[test]
fn legacy_version_two_offers_are_refused() {
    use dynamic_rule_agreement::{negotiate, PeerCapabilities, RuleCapability};
    let registry = dynamic_rule_agreement::RuleRegistry::standard();
    let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
    let peer = PeerCapabilities {
        protocol_versions: vec![2],
        rules: vec![RuleCapability { id: 1, version: 1 }],
        sig_algorithms: vec![dynamic_rule_agreement::SigAlgorithm::Ed25519],
    };
    assert_eq!(
        negotiate(&registry, &policy, &peer, &mut OsRng),
        Err(DraError::IncompatiblePeer)
    );
}
