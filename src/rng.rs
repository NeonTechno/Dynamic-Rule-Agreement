//! OS-backed CSPRNG adapter for `rand_core` 0.10 trait ecosystem.
//!
//! `rand_core` 0.10 no longer ships `OsRng`; this wrapper provides the
//! standard OS random source (`getrandom::fill`) behind the infallible
//! `Rng`/`CryptoRng` traits that `ed25519_dalek::SigningKey::generate`
//! requires. An OS RNG failure is unrecoverable for key generation, so it
//! aborts rather than proceeding with weakened randomness.

use rand_core::{Infallible, TryCryptoRng, TryRng};

/// Stateless OS-backed cryptographically secure random number generator.
#[derive(Debug)]
pub struct OsRng;

impl TryRng for OsRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0_u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0_u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        getrandom::fill(dst).expect("OS random source failed; cannot continue securely");
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}
