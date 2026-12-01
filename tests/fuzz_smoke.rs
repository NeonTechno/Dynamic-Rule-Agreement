//! Deterministic structured-fuzz smoke test, executable in normal CI.
//!
//! cargo-fuzz targets in `fuzz/` cover the same decoders with libFuzzer on
//! nightly; this test gives every commit a fast, reproducible mutation sweep
//! asserting that malformed input is always rejected, never panicked.

use dynamic_rule_agreement::protocol::HandshakeMessage;
use dynamic_rule_agreement::RuleParams;

/// xorshift64* PRNG: deterministic across platforms for reproducibility.
struct DeterministicRng(u64);

impl DeterministicRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

/// Build valid encoded messages for mutation.
fn seed_messages() -> Vec<Vec<u8>> {
    use dynamic_rule_agreement::protocol::ServerHello;
    use dynamic_rule_agreement::{RuleCapability, SigAlgorithm};
    let server_hello = ServerHello {
        protocol_version: 3,
        rule: RuleCapability { id: 1, version: 1 },
        sig_algorithm: SigAlgorithm::Ed25519,
        nonce: [7; 32],
    };
    vec![HandshakeMessage::ServerHello(server_hello).encode()]
}

#[test]
fn mutated_frames_never_panic_the_decoder() {
    let seeds = seed_messages();
    let mut rng = DeterministicRng(0x1D2A_5EED_BEEF);
    for seed in &seeds {
        for _ in 0..2000 {
            let mut candidate = seed.clone();
            let mutations = 1 + (rng.next_u64() as usize % 8);
            for _ in 0..mutations {
                if candidate.is_empty() {
                    break;
                }
                let index = (rng.next_u64() as usize) % candidate.len();
                match rng.next_u64() % 4 {
                    0 => candidate[index] ^= 0xFF,
                    1 => candidate[index] = (rng.next_u64() >> 32) as u8,
                    2 => {
                        candidate.truncate(index.max(1));
                    }
                    _ => candidate.insert(index, (rng.next_u64() >> 40) as u8),
                }
                if candidate.len() > 64 * 1024 {
                    candidate.truncate(64 * 1024);
                }
            }
            let _ = HandshakeMessage::decode(&candidate);
        }
    }
}

#[test]
fn mutated_parameter_blobs_never_panic_family_decoders() {
    let mut rng = DeterministicRng(0x5EED_5EED);
    let base = vec![0x42_u8; 64];
    for _ in 0..5000 {
        let mut candidate = base.clone();
        let mutations = 1 + (rng.next_u64() as usize % 16);
        for _ in 0..mutations {
            let index = (rng.next_u64() as usize) % candidate.len();
            candidate[index] = (rng.next_u64() >> 32) as u8;
        }
        for rule_id in 1..=6_u16 {
            let _ = RuleParams::decode(rule_id, &candidate);
            let _ = dynamic_rule_agreement::Target::decode(rule_id, &candidate);
        }
    }
}

#[test]
fn oversized_frames_are_rejected_without_allocation_panics() {
    let big = vec![0u8; 64 * 1024 + 1];
    assert!(matches!(
        HandshakeMessage::decode(&big),
        Err(dynamic_rule_agreement::DraError::MessageTooLarge)
    ));
}
