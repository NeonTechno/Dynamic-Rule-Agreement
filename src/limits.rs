//! Denial-of-service protection: per-peer budgets enforced before expensive
//! work.
//!
//! DRA's decoders already bound message cost statically (64 KiB frames, 512
//! byte parameter blobs, 64-entry lists, strict canonical parsing), so a
//! malformed frame is rejected before any rule evaluation or signature
//! verification runs. What v3 lacked was *rate* control: a peer could open
//! unlimited handshakes and request unlimited challenges. v3.1 adds
//! [`ChallengeLimiter`], a fixed-window per-peer limiter integrated at the
//! protocol layer:
//!
//! * `challenge_budget` — challenges one peer may trigger per window.
//! * `handshake_budget` — concurrent/recent handshakes one peer may open.
//! * `max_tracked_peers` — memory budget; when exceeded the oldest peer
//!   records are evicted (the limiter degrades gracefully under address
//!   spoofing instead of growing without bound).
//!
//! The limiter is keyed by an opaque peer identifier. At the protocol layer
//! the identifier is the peer's Ed25519 public key (unforgeable, already
//! available). Transport adapters may instead key by source address; see
//! THREAT_MODEL.md for the trade-offs (NATs, spoofing, rotating addresses).

use std::collections::HashMap;
use std::sync::Mutex;

use thiserror::Error;

/// Static per-message cost ceilings (enforced by the strict decoders).
pub mod budgets {
    /// Maximum bytes for any single handshake frame (see
    /// `rules::encoding::MAX_MESSAGE_BYTES`).
    pub const MAX_FRAME_BYTES: usize = 64 * 1024;
    /// Maximum bytes for a rule parameter blob.
    pub const MAX_PARAM_BLOB_BYTES: usize = 512;
    /// Maximum list entries in any capability or parameter list.
    pub const MAX_LIST_ENTRIES: usize = 64;
}

/// Errors produced by limiter backends.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LimitError {
    #[error("peer exceeded the configured limit")]
    RateLimited,
    #[error("limiter state unavailable")]
    Unavailable,
}

/// Fixed-window per-peer rate and concurrency limits.
#[derive(Debug, Clone, Copy)]
pub struct PeerLimits {
    /// Challenges one peer may trigger per `window_seconds`.
    pub challenge_budget: u32,
    /// Handshakes one peer may open per `window_seconds`.
    pub handshake_budget: u32,
    /// Length of the fixed accounting window.
    pub window_seconds: u64,
    /// Maximum number of peers tracked simultaneously (memory budget).
    pub max_tracked_peers: usize,
}

impl PeerLimits {
    /// Defaults used by the test suite and the demo binary.
    pub fn default_limits() -> Self {
        Self {
            challenge_budget: 16,
            handshake_budget: 32,
            window_seconds: 60,
            max_tracked_peers: 10_000,
        }
    }
}

#[derive(Default)]
struct WindowRecord {
    handshakes: Vec<u64>,
    challenges: Vec<u64>,
}

/// Shared, thread-safe fixed-window limiter.
pub struct ChallengeLimiter {
    limits: PeerLimits,
    records: Mutex<HashMap<[u8; 32], WindowRecord>>,
}

impl ChallengeLimiter {
    pub fn new(limits: PeerLimits) -> Self {
        Self {
            limits,
            records: Mutex::new(HashMap::new()),
        }
    }

    /// Account one handshake for `peer`; fails when the budget is exhausted.
    pub fn allow_handshake(&self, peer: &[u8; 32], now_unix: u64) -> Result<(), LimitError> {
        self.allow(peer, now_unix, Budget::Handshake)
    }

    /// Account one challenge issuance for `peer`; fails when exhausted.
    pub fn allow_challenge(&self, peer: &[u8; 32], now_unix: u64) -> Result<(), LimitError> {
        self.allow(peer, now_unix, Budget::Challenge)
    }

    fn allow(&self, peer: &[u8; 32], now_unix: u64, budget: Budget) -> Result<(), LimitError> {
        let mut records = self.records.lock().map_err(|_| LimitError::Unavailable)?;
        if !records.contains_key(peer) && records.len() >= self.limits.max_tracked_peers {
            // Memory budget: first forget peers whose entire window is stale,
            // then (if still full) the single least-recently-active record.
            let cutoff = now_unix.saturating_sub(self.limits.window_seconds);
            records.retain(|_, record| {
                record
                    .handshakes
                    .last()
                    .is_some_and(|&stamp| stamp > cutoff)
                    || record
                        .challenges
                        .last()
                        .is_some_and(|&stamp| stamp > cutoff)
            });
            if records.len() >= self.limits.max_tracked_peers {
                let oldest = records
                    .iter()
                    .min_by_key(|(_, record)| {
                        record
                            .handshakes
                            .last()
                            .copied()
                            .unwrap_or(0)
                            .max(record.challenges.last().copied().unwrap_or(0))
                    })
                    .map(|(peer, _)| *peer);
                if let Some(peer) = oldest {
                    records.remove(&peer);
                }
            }
        }
        let record = records.entry(*peer).or_default();
        let list = match budget {
            Budget::Handshake => &mut record.handshakes,
            Budget::Challenge => &mut record.challenges,
        };
        list.retain(|&stamp| stamp > now_unix.saturating_sub(self.limits.window_seconds));
        let cap = match budget {
            Budget::Handshake => self.limits.handshake_budget,
            Budget::Challenge => self.limits.challenge_budget,
        };
        if list.len() >= cap as usize {
            return Err(LimitError::RateLimited);
        }
        list.push(now_unix);
        Ok(())
    }

    /// Number of tracked peers (operational visibility / tests).
    pub fn tracked_peers(&self) -> Result<usize, LimitError> {
        Ok(self
            .records
            .lock()
            .map_err(|_| LimitError::Unavailable)?
            .len())
    }
}

enum Budget {
    Handshake,
    Challenge,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(challenges: u32, handshakes: u32) -> ChallengeLimiter {
        ChallengeLimiter::new(PeerLimits {
            challenge_budget: challenges,
            handshake_budget: handshakes,
            window_seconds: 60,
            max_tracked_peers: 1_000,
        })
    }

    #[test]
    fn challenge_budget_exhausts_and_window_resets() {
        let limiter = limiter(3, 100);
        let peer = [1_u8; 32];
        for stamp in 1_000..1_003 {
            limiter.allow_challenge(&peer, stamp).unwrap();
        }
        assert_eq!(
            limiter.allow_challenge(&peer, 1_003).err(),
            Some(LimitError::RateLimited)
        );
        // Outside the window the budget is restored.
        limiter.allow_challenge(&peer, 1_000 + 61).unwrap();
    }

    #[test]
    fn peers_are_accounted_independently() {
        let limiter = limiter(1, 100);
        let a = [2_u8; 32];
        let b = [3_u8; 32];
        limiter.allow_challenge(&a, 500).unwrap();
        assert_eq!(
            limiter.allow_challenge(&a, 501).err(),
            Some(LimitError::RateLimited)
        );
        limiter.allow_challenge(&b, 501).unwrap();
    }

    #[test]
    fn tracked_peer_count_stays_bounded() {
        let limiter = ChallengeLimiter::new(PeerLimits {
            challenge_budget: 1,
            handshake_budget: 1,
            window_seconds: 60,
            max_tracked_peers: 8,
        });
        for index in 0..64_u32 {
            let mut peer = [0_u8; 32];
            peer[..4].copy_from_slice(&index.to_be_bytes());
            let _ = limiter.allow_challenge(&peer, 1_000);
        }
        assert!(limiter.tracked_peers().unwrap() <= 8);
    }
}
