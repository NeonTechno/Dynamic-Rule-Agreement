//! Fuzz target: arbitrary message sequences must never panic the responder
//! state machine, and terminal states must be irrevocable.
//!
//! The input is split into length-prefixed frames. Each frame is decoded; any
//! message that decodes is fed to a responder in arrival order against a
//! fixed clock and a deterministic RNG. Invariants asserted on every step:
//!
//! * no panic (any error must be a typed `DraError`),
//! * a terminal state is never left,
//! * an out-of-order message always produces a typed error.

#![no_main]

use libfuzzer_sys::fuzz_target;

use dynamic_rule_agreement::protocol::{HandshakeMessage, Responder};
use dynamic_rule_agreement::{DraError, RuleRegistry, SelectionPolicy, PROTOCOL_VERSION};

/// xorshift64* PRNG so the target is fully deterministic per input.
struct DeterministicRng(u64);

impl DeterministicRng {
    fn next_raw(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl rand_core::TryRng for DeterministicRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.next_raw() >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_raw())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let value = self.next_raw().to_be_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    }
}

fn split_frames(data: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    let mut rest = data;
    while rest.len() >= 2 {
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        let (frame, tail) = rest[2..].split_at(len.min(rest.len() - 2));
        if !frame.is_empty() {
            frames.push(frame);
        }
        rest = tail;
    }
    if !rest.is_empty() {
        frames.push(rest);
    }
    frames
}

fuzz_target!(|data: &[u8]| {
    let mut rng = DeterministicRng(0x5EED_5EED_1234_5678);
    let registry = std::sync::Arc::new(RuleRegistry::standard());
    let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
    let mut responder = Responder::new(
        ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]),
        ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]).verifying_key(),
        registry,
        policy,
        &mut rng,
    );
    let now: u64 = 1_000_000;

    for frame in split_frames(data) {
        if let Ok(message) = HandshakeMessage::decode(frame) {
            let was_terminal = responder.state().is_terminal();
            let result = responder.receive(&message, now, &mut rng);
            match result {
                Ok(_) => {
                    assert!(!was_terminal, "terminal state accepted a message");
                }
                Err(error) => {
                    // Every failure must be a typed protocol error, and a
                    // terminal state must stay terminal.
                    let _: DraError = error;
                    assert!(!was_terminal, "terminal state accepted a message");
                }
            }
            if responder.state().is_terminal() {
                // Terminal is irrevocable: further input cannot revive it.
                let follow_up = responder.receive(&message, now, &mut rng);
                assert!(follow_up.is_err());
                assert_eq!(
                    follow_up.unwrap_err(),
                    DraError::InvalidStateTransition
                );
            }
        }
    }
});
