//! Key lifecycle management: validity windows, rotation, and revocation.
//!
//! DRA v3 pinned exactly one long-term Ed25519 key per peer and never
//! revisited it. v3.1 adds a [`KeyRing`]:
//!
//! * **Validity windows.** Every peer key record carries
//!   `[not_before_unix, not_after_unix]`; a verifier refuses handshakes whose
//!   peer key is outside its window *at the handshake's own authenticated
//!   time* (`now_unix`), before any expensive processing.
//! * **Revocation.** `revoke` marks a key dead from a given instant; a
//!   handshake naming a revoked key fails closed with [`DraError::KeyRevoked`].
//! * **Rotation.** The local signing key can be replaced atomically; peers
//!   learn the new key out-of-band (DRA does not define a PKI) and the old
//!   key remains valid *for verification of in-flight sessions* until its
//!   window closes.
//!
//! Wire-format compatibility: messages are unchanged. A [`KeyRing`] with a
//! single full-window peer record behaves exactly like the v3 pinned key, so
//! existing call sites keep working. Key identifiers are an operational
//! concept (used by deployments and the transition records below), not a wire
//! field.
//!
//! **Authenticated transitions.** Rotation and revocation can be published as
//! a signed [`KeyTransition`] using the same domain-separated signing style as
//! the handshake (`DRA/v3/key-transition`). Any peer holding the old trusted
//! key can verify the transition and update its ring; unauthenticated or
//! forged transitions are rejected. This binds key transitions to
//! authenticated protocol state without extending the handshake wire format.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier as _, VerifyingKey};

use crate::error::DraError;

/// Domain separator for signed key-transition records.
pub const DOMAIN_KEY_TRANSITION: &str = "DRA/v3/key-transition";

/// A peer key with its operational metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// Deployment-chosen identifier (not a wire field).
    pub key_id: u32,
    pub verifying_key: VerifyingKey,
    /// Inclusive lower bound of validity (unix seconds).
    pub not_before_unix: u64,
    /// Inclusive upper bound of validity (unix seconds); `u64::MAX` = no end.
    pub not_after_unix: u64,
    /// Instant from which the key is revoked, if revoked.
    pub revoked_at_unix: Option<u64>,
}

impl KeyRecord {
    /// A record valid for all time.
    pub fn always_valid(key_id: u32, verifying_key: VerifyingKey) -> Self {
        Self {
            key_id,
            verifying_key,
            not_before_unix: 0,
            not_after_unix: u64::MAX,
            revoked_at_unix: None,
        }
    }

    /// True when the key is usable at `now_unix`.
    pub fn is_valid_at(&self, now_unix: u64) -> bool {
        now_unix >= self.not_before_unix
            && now_unix <= self.not_after_unix
            && self
                .revoked_at_unix
                .is_none_or(|revoked_at| now_unix < revoked_at)
    }
}

/// The local signing key plus the trusted peer key set.
///
/// Constructing [`KeyRing::single`] reproduces v3 behavior exactly. All
/// methods take explicit `now_unix` so time is supplied by the same clock the
/// protocol validates challenges with.
pub struct KeyRing {
    signing_key: SigningKey,
    signing_key_id: u32,
    /// Previous signing keys retained only to verify in-flight traffic.
    retired_signing: Vec<(u32, SigningKey)>,
    peer_keys: BTreeMap<u32, KeyRecord>,
}

impl KeyRing {
    /// v3-compatible ring: one signing key, one always-valid peer key.
    pub fn single(signing_key: SigningKey, peer_key: VerifyingKey) -> Self {
        Self {
            signing_key,
            signing_key_id: 0,
            retired_signing: Vec::new(),
            peer_keys: BTreeMap::from([(0, KeyRecord::always_valid(0, peer_key))]),
        }
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn signing_key_id(&self) -> u32 {
        self.signing_key_id
    }

    /// Replace the local signing key. The previous key is retained so
    /// responses signed by in-flight sessions still verify during the
    /// overlap the deployment configures (via the new key's `not_before`).
    pub fn rotate_signing(&mut self, new_key: SigningKey, new_key_id: u32) {
        let previous = std::mem::replace(&mut self.signing_key, new_key);
        let previous_id = std::mem::replace(&mut self.signing_key_id, new_key_id);
        self.retired_signing.push((previous_id, previous));
    }

    /// Verify a signature against the current *or* retired local keys.
    pub fn verify_local(&self, message: &[u8], signature: &Signature) -> Result<(), DraError> {
        if self
            .signing_key
            .verifying_key()
            .verify(message, signature)
            .is_ok()
        {
            return Ok(());
        }
        for (_, key) in &self.retired_signing {
            if key.verifying_key().verify(message, signature).is_ok() {
                return Ok(());
            }
        }
        Err(DraError::InvalidSignature)
    }

    /// Add or replace a peer key record.
    pub fn add_peer_key(&mut self, record: KeyRecord) {
        self.peer_keys.insert(record.key_id, record);
    }

    /// Revoke a peer key from `now_unix`. Returns the record if it existed.
    pub fn revoke_peer_key(&mut self, key_id: u32, now_unix: u64) -> Option<KeyRecord> {
        let record = self.peer_keys.get_mut(&key_id)?;
        record.revoked_at_unix = Some(now_unix);
        Some(record.clone())
    }

    /// Look up a peer key that is valid at `now_unix`, fail closed otherwise.
    pub fn valid_peer_key(&self, key: &VerifyingKey, now_unix: u64) -> Result<(), DraError> {
        for record in self.peer_keys.values() {
            if &record.verifying_key == key {
                if record.revoked_at_unix.is_some_and(|at| now_unix >= at) {
                    return Err(DraError::KeyRevoked);
                }
                if !record.is_valid_at(now_unix) {
                    return Err(DraError::KeyNotValid);
                }
                return Ok(());
            }
        }
        // Unknown peer key: same failure v3 produced for a wrong pinned key.
        Err(DraError::InvalidSignature)
    }

    /// Every stored peer record (for persistence and tooling).
    pub fn peer_records(&self) -> Vec<KeyRecord> {
        self.peer_keys.values().cloned().collect()
    }
}

/// Action described by a signed [`KeyTransition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyAction {
    Rotate = 1,
    Revoke = 2,
}

impl KeyAction {
    pub fn from_u8(value: u8) -> Result<Self, DraError> {
        match value {
            1 => Ok(KeyAction::Rotate),
            2 => Ok(KeyAction::Revoke),
            _ => Err(DraError::MalformedMessage),
        }
    }
}

/// A signed, distributable key-lifecycle event.
///
/// The encoding is the same length-prefixed style used by the handshake
/// transcript, hashed under a dedicated domain and signed with the trusted
/// signing key. Receivers verify with the key they currently trust for the
/// issuer, then apply the transition to their [`KeyRing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTransition {
    pub action: KeyAction,
    pub key_id: u32,
    /// Verification key for `Rotate`; ignored (zero) for `Revoke`.
    pub subject_key: [u8; 32],
    /// Instant the transition takes effect.
    pub effective_unix: u64,
    pub signature: [u8; 64],
}

impl KeyTransition {
    /// Sign a transition with the issuer's trusted signing key.
    pub fn sign(
        action: KeyAction,
        key_id: u32,
        subject_key: [u8; 32],
        effective_unix: u64,
        issuer: &SigningKey,
    ) -> Self {
        let unsigned = unsigned_message(action, key_id, &subject_key, effective_unix);
        let signature = issuer.sign(&unsigned).to_bytes();
        Self {
            action,
            key_id,
            subject_key,
            effective_unix,
            signature,
        }
    }

    /// Verify against the issuer's currently trusted key.
    pub fn verify(&self, issuer_key: &VerifyingKey) -> Result<(), DraError> {
        let unsigned = unsigned_message(
            self.action,
            self.key_id,
            &self.subject_key,
            self.effective_unix,
        );
        issuer_key
            .verify(&unsigned, &Signature::from_bytes(&self.signature))
            .map_err(|_| DraError::InvalidSignature)
    }

    /// Apply a verified transition to a ring at `now_unix`.
    pub fn apply_to(&self, ring: &mut KeyRing, now_unix: u64) -> Result<(), DraError> {
        if now_unix < self.effective_unix {
            return Err(DraError::KeyNotValid);
        }
        match self.action {
            KeyAction::Revoke => {
                ring.revoke_peer_key(self.key_id, now_unix);
                Ok(())
            }
            KeyAction::Rotate => {
                let key = VerifyingKey::from_bytes(&self.subject_key)
                    .map_err(|_| DraError::MalformedMessage)?;
                ring.add_peer_key(KeyRecord {
                    key_id: self.key_id,
                    verifying_key: key,
                    not_before_unix: self.effective_unix,
                    not_after_unix: u64::MAX,
                    revoked_at_unix: None,
                });
                Ok(())
            }
        }
    }
}

fn unsigned_message(
    action: KeyAction,
    key_id: u32,
    subject_key: &[u8; 32],
    effective_unix: u64,
) -> Vec<u8> {
    let domain = DOMAIN_KEY_TRANSITION.as_bytes();
    let mut message = Vec::with_capacity(domain.len() + 2 + 4 + 32 + 8);
    message.extend_from_slice(&(domain.len() as u64).to_be_bytes());
    message.extend_from_slice(domain);
    message.extend_from_slice(&(action as u8).to_be_bytes());
    message.extend_from_slice(&key_id.to_be_bytes());
    message.extend_from_slice(subject_key);
    message.extend_from_slice(&effective_unix.to_be_bytes());
    message
}

/// Convenience helper for deployments using the system clock.
pub fn unix_time_now() -> Result<u64, DraError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| DraError::ClockUnavailable)?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRng;

    #[test]
    fn windows_and_revocation_gate_validity() {
        let key = SigningKey::generate(&mut OsRng);
        let record = KeyRecord {
            key_id: 1,
            verifying_key: key.verifying_key(),
            not_before_unix: 100,
            not_after_unix: 200,
            revoked_at_unix: None,
        };
        assert!(!record.is_valid_at(99));
        assert!(record.is_valid_at(100));
        assert!(record.is_valid_at(200));
        assert!(!record.is_valid_at(201));
        let mut record = record.clone();
        record.revoked_at_unix = Some(150);
        assert!(record.is_valid_at(149));
        assert!(!record.is_valid_at(150));
    }

    #[test]
    fn transitions_sign_and_verify_and_tamper_rejects() {
        let issuer = SigningKey::generate(&mut OsRng);
        let new_key = SigningKey::generate(&mut OsRng);
        let transition = KeyTransition::sign(
            KeyAction::Rotate,
            7,
            new_key.verifying_key().to_bytes(),
            5_000,
            &issuer,
        );
        transition.verify(&issuer.verifying_key()).unwrap();
        let mut tampered = transition.clone();
        tampered.effective_unix += 1;
        assert_eq!(
            tampered.verify(&issuer.verifying_key()).err(),
            Some(DraError::InvalidSignature)
        );
    }

    #[test]
    fn ring_rotation_retires_the_old_signing_key() {
        let old = SigningKey::generate(&mut OsRng);
        let new = SigningKey::generate(&mut OsRng);
        let mut ring = KeyRing::single(old.clone(), new.verifying_key());
        let signature = old.sign(b"payload");
        ring.verify_local(b"payload", &signature).unwrap();
        ring.rotate_signing(new.clone(), 1);
        // Old signatures still verify (in-flight sessions), new key signs.
        ring.verify_local(b"payload", &signature).unwrap();
        ring.verify_local(b"payload", &new.sign(b"payload"))
            .unwrap();
        assert_eq!(
            ring.verify_local(b"other", &signature).err(),
            Some(DraError::InvalidSignature)
        );
    }
}
