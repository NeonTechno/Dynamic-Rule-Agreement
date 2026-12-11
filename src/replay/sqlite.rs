//! Durable SQLite-backed [`ReplayStore`].
//!
//! Design notes (mirrors the module contract in `super`):
//!
//! * **Atomicity.** A claim is a single `INSERT OR IGNORE` into a table whose
//!   primary key is the nonce; SQLite's file locking makes this atomic across
//!   threads *and* across separate processes sharing the same database file.
//!   Exactly one claimant observes `changes() == 1`.
//! * **Durability.** The database runs in WAL mode with `synchronous=FULL`,
//!   so a consumed nonce survives process crashes and restarts.
//! * **Concurrency.** A generous `busy_timeout` plus WAL readers-writer
//!   isolation lets multiple verifier instances share one database. Writers
//!   serialize briefly; the critical section is a single small insert.
//! * **Expiry.** `claim` deletes the pre-existing row when its recorded expiry
//!   has passed, then retries the insert, so expired nonces are forgettable
//!   while live ones stay atomic. `purge_expired` provides explicit
//!   maintenance for deployment cron jobs.
//! * **Fail closed.** Every backend error maps to
//!   `DraError::ReplayStoreUnavailable`, which rejects the handshake.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;

use super::{ReplayStore, ReplayStoreError};

/// Durable replay store backed by one SQLite database file.
pub struct SqliteReplayStore {
    conn: Mutex<Connection>,
}

impl SqliteReplayStore {
    /// Open (creating if needed) a replay database at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayStoreError> {
        let conn =
            Connection::open(path).map_err(|e| ReplayStoreError::Backend(format!("open: {e}")))?;
        Self::configure(conn)
    }

    /// Open an in-memory database (useful for tests; not durable).
    pub fn open_in_memory() -> Result<Self, ReplayStoreError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| ReplayStoreError::Backend(format!("open: {e}")))?;
        Self::configure(conn)
    }

    fn configure(conn: Connection) -> Result<Self, ReplayStoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| ReplayStoreError::Backend(format!("busy_timeout: {e}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| ReplayStoreError::Backend(format!("journal_mode: {e}")))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| ReplayStoreError::Backend(format!("synchronous: {e}")))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS consumed_nonces (
                 nonce      BLOB PRIMARY KEY,
                 expires_at INTEGER NOT NULL
             ) WITHOUT ROWID;",
        )
        .map_err(|e| ReplayStoreError::Backend(format!("schema: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn with_conn<T>(
        &self,
        op: &str,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, ReplayStoreError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| ReplayStoreError::Backend("sqlite mutex poisoned".into()))?;
        f(&guard).map_err(|e| ReplayStoreError::Backend(format!("{op}: {e}")))
    }
}

impl ReplayStore for SqliteReplayStore {
    fn check(&self, nonce: &[u8; 32], now_unix: u64) -> Result<bool, ReplayStoreError> {
        self.with_conn("check", |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM consumed_nonces WHERE nonce = ?1 AND expires_at > ?2",
                rusqlite::params![&nonce[..], now_unix as i64],
                |row| row.get(0),
            )?;
            Ok(count > 0)
        })
    }

    fn claim(
        &self,
        nonce: &[u8; 32],
        now_unix: u64,
        expires_at_unix: u64,
    ) -> Result<bool, ReplayStoreError> {
        self.with_conn("claim", |conn| {
            let inserted = conn
                .execute(
                    "INSERT OR IGNORE INTO consumed_nonces (nonce, expires_at) VALUES (?1, ?2)",
                    rusqlite::params![&nonce[..], expires_at_unix as i64],
                )
                .map(|n| n == 1)?;
            if inserted {
                return Ok(true);
            }
            // Duplicate row exists: if it has expired, forget it and retry.
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT expires_at FROM consumed_nonces WHERE nonce = ?1",
                    [&nonce[..]],
                    |row| row.get(0),
                )
                .map(Some)
                .or_else(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            match existing {
                Some(recorded) if (recorded as u64) <= now_unix => {
                    conn.execute(
                        "DELETE FROM consumed_nonces WHERE nonce = ?1 AND expires_at <= ?2",
                        rusqlite::params![&nonce[..], now_unix as i64],
                    )?;
                    let retry = conn.execute(
                        "INSERT OR IGNORE INTO consumed_nonces (nonce, expires_at) VALUES (?1, ?2)",
                        rusqlite::params![&nonce[..], expires_at_unix as i64],
                    )?;
                    Ok(retry == 1)
                }
                _ => Ok(false),
            }
        })
    }

    fn purge_expired(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        self.with_conn("purge_expired", |conn| {
            let removed = conn.execute(
                "DELETE FROM consumed_nonces WHERE expires_at <= ?1",
                [now_unix as i64],
            )?;
            Ok(removed as u64)
        })
    }

    fn live_entries(&self, now_unix: u64) -> Result<u64, ReplayStoreError> {
        self.with_conn("live_entries", |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM consumed_nonces WHERE expires_at > ?1",
                [now_unix as i64],
                |row| row.get(0),
            )?;
            Ok(count as u64)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_store_claims_once_until_expiry() {
        let store = SqliteReplayStore::open_in_memory().unwrap();
        let nonce = [3_u8; 32];
        assert!(store.claim(&nonce, 1_000, 1_060).unwrap());
        assert!(!store.claim(&nonce, 1_030, 1_090).unwrap());
        assert_eq!(store.live_entries(1_030).unwrap(), 1);
        assert_eq!(store.purge_expired(1_500).unwrap(), 1);
        assert!(store.claim(&nonce, 1_600, 1_660).unwrap());
    }

    #[test]
    fn sqlite_store_is_durable_across_reopen() {
        let path = std::env::temp_dir().join(format!(
            "dra-replay-test-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nonce = [5_u8; 32];
        {
            let store = SqliteReplayStore::open(&path).unwrap();
            assert!(store.claim(&nonce, 1_000, 9_000).unwrap());
        }
        {
            let store = SqliteReplayStore::open(&path).unwrap();
            assert!(!store.claim(&nonce, 2_000, 9_500).unwrap());
        }
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("db-wal")).ok();
        std::fs::remove_file(path.with_extension("db-shm")).ok();
    }

    #[test]
    fn sqlite_store_is_shared_across_instances() {
        let path = std::env::temp_dir().join(format!(
            "dra-replay-shared-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nonce = [6_u8; 32];
        let a = SqliteReplayStore::open(&path).unwrap();
        let b = SqliteReplayStore::open(&path).unwrap();
        assert!(a.claim(&nonce, 1_000, 9_000).unwrap());
        assert!(!b.claim(&nonce, 1_001, 9_000).unwrap());
        drop(a);
        drop(b);
        std::fs::remove_file(&path).ok();
    }
}
