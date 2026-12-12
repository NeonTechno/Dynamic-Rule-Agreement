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

/// Deterministic seeding of protocol RNG parameters (infallible PRNG).
impl rand_core::TryRng for DeterministicRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.next_u64() >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let value = self.next_u64().to_be_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    }
}

/// Build valid encoded messages for mutation: one seed per handshake phase
/// plus a rule parameter blob, so every decoder is exercised.
fn seed_messages() -> Vec<Vec<u8>> {
    use dynamic_rule_agreement::protocol::{Challenge, ClientHello, Finish, Response, ServerHello};
    use dynamic_rule_agreement::{RuleCapability, RuleMode, SigAlgorithm};

    let mut seeds = Vec::new();

    let client_hello = ClientHello {
        capabilities: dynamic_rule_agreement::PeerCapabilities {
            protocol_versions: vec![3],
            rules: vec![
                RuleCapability { id: 1, version: 1 },
                RuleCapability { id: 2, version: 1 },
            ],
            sig_algorithms: vec![SigAlgorithm::Ed25519],
        },
        nonce: [11; 32],
    };
    seeds.push(HandshakeMessage::ClientHello(client_hello).encode());

    let server_hello = ServerHello {
        protocol_version: 3,
        rule: RuleCapability { id: 1, version: 1 },
        sig_algorithm: SigAlgorithm::Ed25519,
        nonce: [7; 32],
    };
    seeds.push(HandshakeMessage::ServerHello(server_hello).encode());

    let mut challenge = Challenge {
        protocol_version: 3,
        nonce: [13; 32],
        issued_at_unix: 1_000,
        expires_at_unix: 2_000,
        rule: RuleCapability { id: 1, version: 1 },
        mode: RuleMode::Solve,
        public_input: None,
        params: vec![1, 2, 3, 4],
        target: vec![5, 6, 7, 8],
        commitment: [0; 32],
    };
    challenge.commitment = dynamic_rule_agreement::challenge_commitment(&challenge);
    seeds.push(HandshakeMessage::Challenge(challenge).encode());

    seeds.push(
        HandshakeMessage::Response(Response {
            witness: 42,
            signature: [17; 64],
        })
        .encode(),
    );
    seeds.push(
        HandshakeMessage::Finish(Finish {
            signature: [19; 64],
        })
        .encode(),
    );

    // A valid rule parameter blob, mutated by the parameter-decoder sweep.
    seeds.push(
        dynamic_rule_agreement::RuleParams::Affine {
            a: 12_345,
            b: 67_890,
        }
        .encode(),
    );

    seeds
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

#[test]
fn mutated_messages_never_panic_the_responder_state_machine() {
    use dynamic_rule_agreement::protocol::Responder;
    use dynamic_rule_agreement::{RuleRegistry, SelectionPolicy, PROTOCOL_VERSION};

    let seeds = seed_messages();
    let mut rng = DeterministicRng(0x0057_A7E5_EED5_EED5_u64);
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

    for seed in &seeds {
        for _ in 0..500 {
            let mut candidate = seed.clone();
            let mutations = 1 + (rng.next_u64() as usize % 12);
            for _ in 0..mutations {
                if candidate.is_empty() {
                    break;
                }
                let index = (rng.next_u64() as usize) % candidate.len();
                match rng.next_u64() % 3 {
                    0 => candidate[index] ^= 0xFF,
                    1 => candidate[index] = (rng.next_u64() >> 32) as u8,
                    _ => {
                        candidate.truncate(index.max(1));
                    }
                }
                if candidate.len() > 64 * 1024 {
                    candidate.truncate(64 * 1024);
                }
            }
            if let Ok(message) = HandshakeMessage::decode(&candidate) {
                // Typed errors are fine; panics are failures.
                let _ = responder.receive(&message, now, &mut rng);
            }
        }
    }
}
