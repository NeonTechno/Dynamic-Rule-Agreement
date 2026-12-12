//! v3.1 hardening integration tests: durable replay protection, key
//! lifecycle, and denial-of-service limits, exercised through the protocol
//! drivers.

mod common;

use std::sync::Arc;

use common::PeerPair;
use dynamic_rule_agreement::protocol::{
    Challenge, ClientHello, HandshakeMessage, Initiator, Responder,
};
use dynamic_rule_agreement::{
    unix_time_now, ChallengeLimiter, DraError, KeyAction, KeyRecord, KeyRing, KeyTransition, OsRng,
    PeerLimits, ReplayStore, ReplayStoreError, RuleRegistry, SelectionPolicy, Session,
    SessionState, SqliteReplayStore, PROTOCOL_VERSION,
};

fn now() -> u64 {
    unix_time_now().expect("clock")
}

/// Build (initiator, client_hello, responder) with `decorate` applied to the
/// responder.
fn pair_with(
    pair: &PeerPair,
    decorate: impl Fn(Responder) -> Responder,
) -> (Initiator, ClientHello, Responder) {
    let (initiator, hello) = pair.client_policy(pair.policy());
    let responder = decorate(pair.responder(pair.policy()));
    (initiator, hello, responder)
}

fn peer_pair_with_keys(
    client: ed25519_dalek::SigningKey,
    server: ed25519_dalek::SigningKey,
) -> PeerPair {
    PeerPair {
        client_key: client,
        server_key: server,
        registry: Arc::new(RuleRegistry::standard()),
    }
}

/// Phases 1+2: exchange hellos.
fn exchange_hellos(
    initiator: &mut Initiator,
    hello: ClientHello,
    responder: &mut Responder,
    stamp: u64,
) -> Result<(), DraError> {
    let reply = responder
        .receive(&HandshakeMessage::ClientHello(hello), stamp, &mut OsRng)?
        .expect("server hello message");
    initiator.receive(&reply, stamp)?;
    Ok(())
}

/// Phases 1-3: hellos exchanged and challenge issued.
fn negotiate_challenge(
    initiator: &mut Initiator,
    hello: ClientHello,
    responder: &mut Responder,
    stamp: u64,
) -> Result<Challenge, DraError> {
    exchange_hellos(initiator, hello, responder, stamp)?;
    responder.issue_challenge(stamp, &mut OsRng)
}

/// Phases 4+5 given an outstanding challenge.
fn finish_handshake(
    initiator: &mut Initiator,
    responder: &mut Responder,
    challenge: Challenge,
    stamp: u64,
) -> Result<Session, DraError> {
    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), stamp)?
        .expect("response message");
    let finish = responder
        .receive(&response, stamp, &mut OsRng)?
        .expect("finish");
    initiator.receive(&finish, stamp)?;
    responder.session()
}

/// Full handshake between a pre-built pair.
fn drive(
    initiator: &mut Initiator,
    hello: ClientHello,
    responder: &mut Responder,
    stamp: u64,
) -> Result<Session, DraError> {
    let challenge = negotiate_challenge(initiator, hello, responder, stamp)?;
    finish_handshake(initiator, responder, challenge, stamp)
}

fn unique_temp_db(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "dra-hardening-{label}-{}-{nanos}.db",
        std::process::id()
    ))
}

// ---------------------------------------------------------------------------
// WP1: durable replay protection
// ---------------------------------------------------------------------------

#[test]
fn memory_store_remains_the_default_and_sessions_stay_independent() {
    let pair = PeerPair::new();
    let (mut initiator, hello, mut responder) = pair_with(&pair, |r| r);
    let stamp = now();
    let first_session = drive(&mut initiator, hello, &mut responder, stamp).unwrap();

    // A second, independent pair (fresh in-memory stores) completes normally:
    // v3 behavior is preserved when no shared store is configured.
    let pair2 = PeerPair::new();
    let (mut initiator2, hello2, mut responder2) = pair_with(&pair2, |r| r);
    let second_session = drive(&mut initiator2, hello2, &mut responder2, stamp).unwrap();
    assert_ne!(first_session.session_id, second_session.session_id);
}

/// Models a nonce source that repeats across verifier instances (the exact
/// failure mode a durable shared store defends against): every nonce is
/// redirected to one fixed slot, so distinct sessions collide in the store
/// exactly as repeated nonces would.
struct CollidingNonceStore {
    inner: SqliteReplayStore,
}

const COLLISION_SLOT: [u8; 32] = [1_u8; 32];

impl ReplayStore for CollidingNonceStore {
    fn check(&self, _nonce: &[u8; 32], now_unix: u64) -> Result<bool, ReplayStoreError> {
        self.inner.check(&COLLISION_SLOT, now_unix)
    }

    fn claim(
        &self,
        _nonce: &[u8; 32],
        now_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ReplayStoreError> {
        self.inner.claim(&COLLISION_SLOT, now_unix, expires_at_unix)
    }

    fn purge_expired(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        self.inner.purge_expired(now_unix)
    }

    fn live_entries(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        self.inner.live_entries(now_unix)
    }
}

#[test]
fn colliding_nonce_across_verifier_instances_is_rejected_as_replay() {
    let store: Arc<dyn ReplayStore> = Arc::new(CollidingNonceStore {
        inner: SqliteReplayStore::open_in_memory().unwrap(),
    });

    // Instance one consumes the (colliding) nonce slot via a full handshake.
    let pair = PeerPair::new();
    let (mut initiator, hello, mut responder) =
        pair_with(&pair, |r| r.with_replay_store(store.clone()));
    let stamp = now();
    drive(&mut initiator, hello, &mut responder, stamp).unwrap();

    // Instance two shares the durable store; its challenge carries a nonce
    // that collides with the consumed one. The initiator sees a perfectly
    // valid challenge and answers; the shared store must reject the response.
    let pair2 = PeerPair::new();
    let (mut initiator2, hello2, mut responder2) =
        pair_with(&pair2, |r| r.with_replay_store(store.clone()));
    let stamp2 = now();
    let challenge2 = negotiate_challenge(&mut initiator2, hello2, &mut responder2, stamp2).unwrap();
    let response2 = initiator2
        .receive(&HandshakeMessage::Challenge(challenge2), stamp2)
        .expect("response")
        .expect("response message");
    assert_eq!(
        responder2.receive(&response2, stamp2, &mut OsRng).err(),
        Some(DraError::Replay),
        "shared durable store must reject the colliding nonce"
    );
    assert_eq!(responder2.state(), SessionState::Rejected);
}

#[test]
fn replay_record_survives_responder_restart() {
    let db = unique_temp_db("replay-restart");
    let stamp = now();

    // Instance one consumes the colliding nonce slot via a full handshake.
    {
        let store: Arc<dyn ReplayStore> = Arc::new(CollidingNonceStore {
            inner: SqliteReplayStore::open(&db).unwrap(),
        });
        let pair = PeerPair::new();
        let (mut initiator, hello, mut responder) =
            pair_with(&pair, |r| r.with_replay_store(store.clone()));
        drive(&mut initiator, hello, &mut responder, stamp).unwrap();
        assert_eq!(store.live_entries(stamp).unwrap(), 1);
        // Instance one's responder is dropped: a "restart".
    }

    // Instance two reopens the SAME database file (fresh process state) and
    // must still honor the durable replay record.
    let store: Arc<dyn ReplayStore> = Arc::new(CollidingNonceStore {
        inner: SqliteReplayStore::open(&db).unwrap(),
    });
    assert!(store.check(&COLLISION_SLOT, stamp).unwrap());
    let pair2 = PeerPair::new();
    let (mut initiator2, hello2, mut responder2) =
        pair_with(&pair2, |r| r.with_replay_store(store.clone()));
    let stamp2 = now();
    let challenge2 = negotiate_challenge(&mut initiator2, hello2, &mut responder2, stamp2).unwrap();
    let response2 = initiator2
        .receive(&HandshakeMessage::Challenge(challenge2), stamp2)
        .expect("response")
        .expect("response message");
    assert_eq!(
        responder2.receive(&response2, stamp2, &mut OsRng).err(),
        Some(DraError::Replay),
        "restarted instance must honor the durable replay record"
    );
    std::fs::remove_file(&db).ok();
}

#[test]
fn concurrent_claims_of_one_nonce_admit_exactly_one_verifier() {
    let store = Arc::new(SqliteReplayStore::open_in_memory().unwrap());
    let nonce = [42_u8; 32];
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let store = store.clone();
            std::thread::spawn(move || store.claim(&nonce, 1_000, 9_000).unwrap())
        })
        .collect();
    let admissions: usize = handles
        .into_iter()
        .map(|handle| usize::from(handle.join().unwrap()))
        .sum();
    assert_eq!(admissions, 1, "exactly one concurrent claim may win");
}

#[test]
fn replay_store_failure_fails_closed() {
    /// Backend that always errors, simulating an unavailable database.
    struct FailingStore;
    impl ReplayStore for FailingStore {
        fn claim(&self, _: &[u8; 32], _: u64, _: u64) -> Result<bool, ReplayStoreError> {
            Err(ReplayStoreError::Backend("simulated outage".into()))
        }

        fn purge_expired(&self, _: u64) -> Result<u64, ReplayStoreError> {
            Err(ReplayStoreError::Backend("simulated outage".into()))
        }

        fn live_entries(&self, _: u64) -> Result<u64, ReplayStoreError> {
            Err(ReplayStoreError::Backend("simulated outage".into()))
        }
    }

    let pair = PeerPair::new();
    let (mut initiator, hello, mut responder) =
        pair_with(&pair, |r| r.with_replay_store(Arc::new(FailingStore)));
    let stamp = now();
    let challenge =
        negotiate_challenge(&mut initiator, hello, &mut responder, stamp).expect("challenge");
    let response = initiator
        .receive(&HandshakeMessage::Challenge(challenge), stamp)
        .expect("response")
        .expect("response message");
    // Verification itself succeeds, but consuming the nonce fails closed.
    assert_eq!(
        responder.receive(&response, stamp, &mut OsRng).err(),
        Some(DraError::ReplayStoreUnavailable)
    );
    assert_eq!(responder.state(), SessionState::Rejected);
}

// ---------------------------------------------------------------------------
// WP2: key lifecycle
// ---------------------------------------------------------------------------

#[test]
fn revoked_peer_key_is_rejected_before_any_processing() {
    let pair = PeerPair::new();
    let (_initiator, hello, responder) = pair_with(&pair, |r| r);
    let ring = Arc::new({
        let mut ring = KeyRing::single(pair.server_key.clone(), pair.client_key.verifying_key());
        ring.revoke_peer_key(0, now());
        ring
    });
    let mut responder = responder.with_key_ring(ring);
    let stamp = now();
    assert_eq!(
        responder
            .receive(&HandshakeMessage::ClientHello(hello), stamp, &mut OsRng)
            .err(),
        Some(DraError::KeyRevoked)
    );
    assert_eq!(responder.state(), SessionState::Rejected);
}

#[test]
fn expired_peer_key_window_is_rejected() {
    let pair = PeerPair::new();
    let (_initiator, hello, responder) = pair_with(&pair, |r| r);
    let mut ring = KeyRing::single(pair.server_key.clone(), pair.client_key.verifying_key());
    // Replace the always-valid record with a window that closed in the past.
    ring.add_peer_key(KeyRecord {
        key_id: 0,
        verifying_key: pair.client_key.verifying_key(),
        not_before_unix: 0,
        not_after_unix: 1,
        revoked_at_unix: None,
    });
    let mut responder = responder.with_key_ring(Arc::new(ring));
    let stamp = now();
    assert_eq!(
        responder
            .receive(&HandshakeMessage::ClientHello(hello), stamp, &mut OsRng)
            .err(),
        Some(DraError::KeyNotValid)
    );
    assert_eq!(responder.state(), SessionState::Rejected);
}

#[test]
fn unknown_and_rotated_peer_keys_are_handled_explicitly() {
    let pair = PeerPair::new();
    let old_key = pair.client_key.clone();
    let server_key = pair.server_key.clone();
    let new_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let stamp = now();

    // Ring trusts only the old (in-flight) key.
    let ring = Arc::new(KeyRing::single(server_key.clone(), old_key.verifying_key()));

    // A: initiator still on the old key — in-flight compatibility is kept.
    let (mut initiator_old, hello_old, mut responder_old) =
        pair_with(&pair, |r| r.with_key_ring(ring.clone()));
    assert!(drive(&mut initiator_old, hello_old, &mut responder_old, stamp).is_ok());

    // B: initiator rotates to a key the ring does not know → rejected at the
    // hello, before negotiation or any rule work.
    let rotated_pair = peer_pair_with_keys(new_key.clone(), server_key.clone());
    let (_initiator_new, hello_new, mut responder_b) =
        pair_with(&rotated_pair, |r| r.with_key_ring(ring.clone()));
    let error = responder_b
        .receive(&HandshakeMessage::ClientHello(hello_new), stamp, &mut OsRng)
        .err();
    assert!(
        matches!(
            error,
            Some(DraError::InvalidSignature)
                | Some(DraError::KeyRevoked)
                | Some(DraError::KeyNotValid)
        ),
        "unknown peer key must fail closed, got {error:?}"
    );
    assert_eq!(responder_b.state(), SessionState::Rejected);

    // C: a signed rotation transition distributes the new key; applying it
    // makes the rotated initiator acceptable.
    let transition = KeyTransition::sign(
        KeyAction::Rotate,
        1,
        new_key.verifying_key().to_bytes(),
        stamp,
        &old_key,
    );
    transition.verify(&old_key.verifying_key()).unwrap();
    let mut updated_ring = KeyRing::single(server_key.clone(), old_key.verifying_key());
    transition.apply_to(&mut updated_ring, stamp).unwrap();
    let updated_ring = Arc::new(updated_ring);
    let (mut initiator_new2, hello_new2, mut responder_c) =
        pair_with(&rotated_pair, |r| r.with_key_ring(updated_ring.clone()));
    assert!(drive(&mut initiator_new2, hello_new2, &mut responder_c, stamp).is_ok());
}

#[test]
fn forged_and_future_key_transitions_are_rejected() {
    let issuer = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let impostor = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let stamp = now();

    let transition = KeyTransition::sign(KeyAction::Revoke, 0, [0_u8; 32], stamp, &issuer);
    transition.verify(&issuer.verifying_key()).unwrap();
    assert_eq!(
        transition.verify(&impostor.verifying_key()).err(),
        Some(DraError::InvalidSignature),
        "transitions signed by any other key are rejected"
    );

    // A transition effective in the future is not applied yet.
    let mut ring = KeyRing::single(issuer.clone(), impostor.verifying_key());
    let future = KeyTransition::sign(KeyAction::Revoke, 0, [0_u8; 32], stamp + 10_000, &issuer);
    assert_eq!(
        future.apply_to(&mut ring, stamp).err(),
        Some(DraError::KeyNotValid)
    );
    // Applied at its effective time, the revocation takes hold.
    future.apply_to(&mut ring, stamp + 10_000).unwrap();
    assert_eq!(
        ring.valid_peer_key(&impostor.verifying_key(), stamp + 10_000)
            .err(),
        Some(DraError::KeyRevoked)
    );
}

// ---------------------------------------------------------------------------
// WP3: denial-of-service protection
// ---------------------------------------------------------------------------

#[test]
fn per_peer_handshake_budget_blocks_handshake_flooding() {
    let pair = PeerPair::new();
    let limiter = Arc::new(ChallengeLimiter::new(PeerLimits {
        handshake_budget: 1,
        challenge_budget: 100,
        window_seconds: 60,
        max_tracked_peers: 1_000,
    }));
    let stamp = now();

    let (mut initiator, hello, mut responder) =
        pair_with(&pair, |r| r.with_limiter(limiter.clone()));
    exchange_hellos(&mut initiator, hello, &mut responder, stamp).unwrap();

    // A second handshake from the same peer key within the window is refused.
    let (initiator2, hello2, mut responder2) =
        pair_with(&pair, |r| r.with_limiter(limiter.clone()));
    let _ = initiator2;
    assert_eq!(
        responder2
            .receive(&HandshakeMessage::ClientHello(hello2), stamp, &mut OsRng)
            .err(),
        Some(DraError::RateLimited)
    );
    assert_eq!(responder2.state(), SessionState::Rejected);
}

#[test]
fn per_peer_challenge_budget_blocks_challenge_flooding() {
    let pair = PeerPair::new();
    let limiter = Arc::new(ChallengeLimiter::new(PeerLimits {
        handshake_budget: 100,
        challenge_budget: 1,
        window_seconds: 60,
        max_tracked_peers: 1_000,
    }));
    let stamp = now();

    let (mut initiator, hello, mut responder) =
        pair_with(&pair, |r| r.with_limiter(limiter.clone()));
    exchange_hellos(&mut initiator, hello, &mut responder, stamp).unwrap();
    responder
        .issue_challenge(stamp, &mut OsRng)
        .expect("first challenge within budget");

    // A second session with the same peer key: hello is fine, challenge is not.
    let (mut initiator2, hello2, mut responder2) =
        pair_with(&pair, |r| r.with_limiter(limiter.clone()));
    exchange_hellos(&mut initiator2, hello2, &mut responder2, stamp).unwrap();
    assert_eq!(
        responder2.issue_challenge(stamp, &mut OsRng).err(),
        Some(DraError::RateLimited)
    );
    assert_eq!(responder2.state(), SessionState::Rejected);
}

#[test]
fn oversized_frames_are_rejected_before_any_crypto() {
    // A frame above MAX_MESSAGE_BYTES must fail decoding without ever
    // reaching rule evaluation or signature verification.
    let oversized = vec![0_u8; 65 * 1024];
    assert!(matches!(
        HandshakeMessage::decode(&oversized),
        Err(DraError::MessageTooLarge) | Err(DraError::MalformedMessage)
    ));
}

#[test]
fn malformed_frames_are_rejected_before_any_crypto() {
    let (_initiator, hello) =
        PeerPair::new().client_policy(SelectionPolicy::permissive(&[PROTOCOL_VERSION]));
    let good = HandshakeMessage::ClientHello(hello).encode();

    let mut unknown_tag = good.clone();
    unknown_tag[0] = 0xEE;
    let mut truncated = good.clone();
    truncated.truncate(truncated.len() - 1);

    for corrupt in [&unknown_tag, &truncated] {
        assert_eq!(
            HandshakeMessage::decode(corrupt).err(),
            Some(DraError::MalformedMessage)
        );
    }
    // Round-trip still works (unchanged v3 wire format).
    assert!(HandshakeMessage::decode(&good).is_ok());
}
