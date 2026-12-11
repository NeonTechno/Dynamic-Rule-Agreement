//! Pluggable, durable replay protection for challenge nonces.
//!
//! DRA v3 consumed challenge nonces in a process-local `HashSet`. That is
//! correct for a single in-process responder but silently loses replay
//! protection across restarts and across multiple verifier instances. v3.1
//! replaces the hard-coded set with the [`ReplayStore`] trait:
//!
//! * [`MemoryReplayStore`] — the previous behavior, retained as the default so
//!   existing call sites are unaffected (backward compatible).
//! * [`sqlite::SqliteReplayStore`] (feature `sqlite`) — an atomic, durable,
//!   multi-instance backend on a shared SQLite database file.
//!
//! Semantics required of every backend:
//!
//! * `claim` is **atomic**: exactly one caller (thread, process, or machine
//!   sharing the backend) ever receives `Ok(true)` for a given nonce while it
//!   is unexpired.
//! * Claims are durable once `claim` returns `Ok(true)`: a restart must not
//!   resurrect a consumed nonce while its expiry window is still in the
//!   future.
//! * Backends may garbage-collect entries whose expiry has passed; an expired
//!   nonce may be forgotten, but must never be reported as a duplicate.
//! * Errors must fail **closed**: a verifier that cannot consult the store
//!   rejects the handshake rather than skipping the replay check.

use std::collections::BTreeMap;
use std::sync::Mutex;

use thiserror::Error;

use crate::error::DraError;

/// Errors surfaced by replay-store backends.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReplayStoreError {
    /// The backend could not complete the operation (I/O, lock, corruption).
    #[error("replay store backend error: {0}")]
    Backend(String),
}

impl From<ReplayStoreError> for DraError {
    fn from(_: ReplayStoreError) -> Self {
        // The protocol never inspects backend details; it fails closed.
        DraError::ReplayStoreUnavailable
    }
}

/// Atomic nonce-consumption store used to reject replayed challenges.
pub trait ReplayStore: Send + Sync {
    /// Non-binding duplicate probe used as a cheap fast path.
    ///
    /// Returns `Ok(true)` when the nonce is *known to be consumed and still
    /// unexpired*. `Ok(false)` means "no objection" — it does not reserve
    /// anything, and a subsequent [`claim`](ReplayStore::claim) decides
    /// authoritatively. Backends that cannot answer cheaply may always
    /// return `Ok(false)`; correctness relies on `claim`.
    fn check(&self, nonce: &[u8; 32], now_unix: u64) -> Result<bool, ReplayStoreError> {
        let _ = (nonce, now_unix);
        Ok(false)
    }

    /// Atomically claim `nonce` at verification time `now_unix`.
    ///
    /// Returns `Ok(true)` when this call is the first claim (the handshake may
    /// proceed) and `Ok(false)` when the nonce was already consumed and its
    /// recorded expiry has not yet passed.
    fn claim(
        &self,
        nonce: &[u8; 32],
        now_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ReplayStoreError>;

    /// Remove all entries whose expiry has passed; returns how many were
    /// removed. Backends may also prune lazily; this method exists for
    /// explicit maintenance and is safe to call concurrently.
    fn purge_expired(&self, now_unix: u64) -> Result<u64, ReplayStoreError>;

    /// Number of live (unexpired) entries, where the backend can count them
    /// cheaply. Used by tests and operational checks.
    fn live_entries(&self, now_unix: u64) -> Result<u64, ReplayStoreError>;
}

/// In-memory [`ReplayStore`]: the v3 behavior, formalized.
///
/// Suitable for a single process. Entries whose expiry has passed are pruned
/// on every operation to bound memory by live challenges. Not shared across
/// processes or restarts; production verifiers should use a durable backend
/// (for example `SqliteReplayStore`).
#[derive(Debug, Default)]
pub struct MemoryReplayStore {
    entries: Mutex<BTreeMap<[u8; 32], u64>>,
}

impl MemoryReplayStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ReplayStore for MemoryReplayStore {
    fn check(&self, nonce: &[u8; 32], now_unix: u64) -> Result<bool, ReplayStoreError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| ReplayStoreError::Backend("memory store mutex poisoned".into()))?;
        Ok(matches!(entries.get(nonce), Some(expiry) if *expiry > now_unix))
    }

    fn claim(
        &self,
        nonce: &[u8; 32],
        now_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ReplayStoreError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| ReplayStoreError::Backend("memory store mutex poisoned".into()))?;
        // Lazy garbage collection: drop anything already expired.
        entries.retain(|_, expiry| *expiry > now_unix);
        match entries.get(nonce) {
            // Live duplicate.
            Some(expiry) if *expiry > now_unix => Ok(false),
            _ => {
                entries.insert(*nonce, expires_at_unix);
                Ok(true)
            }
        }
    }

    fn purge_expired(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| ReplayStoreError::Backend("memory store mutex poisoned".into()))?;
        let before = entries.len() as u64;
        entries.retain(|_, expiry| *expiry > now_unix);
        Ok(before - entries.len() as u64)
    }

    fn live_entries(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| ReplayStoreError::Backend("memory store mutex poisoned".into()))?;
        Ok(entries
            .values()
            .filter(|expiry| **expiry > now_unix)
            .count() as u64)
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_claims_once_until_expiry() {
        let store = MemoryReplayStore::new();
        let nonce = [7_u8; 32];
        assert!(store.claim(&nonce, 1_000, 1_060).unwrap());
        assert!(!store.claim(&nonce, 1_030, 1_090).unwrap());
        assert_eq!(store.live_entries(1_030).unwrap(), 1);
        assert_eq!(store.purge_expired(1_500).unwrap(), 1);
        // After expiry the entry is gone; the nonce may be claimed again.
        assert!(store.claim(&nonce, 1_600, 1_660).unwrap());
    }

    #[test]
    fn memory_store_replaces_expired_entry() {
        let store = MemoryReplayStore::new();
        let nonce = [9_u8; 32];
        assert!(store.claim(&nonce, 1_000, 1_060).unwrap());
        // Same nonce, but the earlier claim has expired: fresh claim wins.
        assert!(store.claim(&nonce, 1_100, 1_160).unwrap());
        assert_eq!(store.live_entries(1_100).unwrap(), 1);
    }
}
