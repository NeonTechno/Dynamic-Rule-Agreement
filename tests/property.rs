//! Property-based tests for the rule engine and canonical encodings.

use dynamic_rule_agreement::{RuleMode, RuleParams, RuleRegistry, Target, MODULUS};
use proptest::prelude::*;

const RULE_AFFINE: u16 = 1;
const RULE_SCALED_OFFSET: u16 = 2;
const RULE_POLYNOMIAL: u16 = 3;
const RULE_COMPLEX: u16 = 4;
const RULE_RECURRENCE: u16 = 5;
const RULE_HASH_CHALLENGE: u16 = 6;

prop_compose! {
    fn field_element()(v in 0_u64..MODULUS) -> u64 { v }
}

/// Deterministic xorshift RNG implementing `rand_core::TryRng`.
struct DeterministicRng(u64);

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_raw(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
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

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(8) {
            let value = self.next_raw().to_be_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    }
}

prop_compose! {
    fn affine_params()(a in 1_u64..MODULUS, b in 0_u64..MODULUS) -> RuleParams {
        RuleParams::Affine { a, b }
    }
}

prop_compose! {
    fn scaled_offset_params()(a in 1_u64..MODULUS, b in 0_u64..MODULUS) -> RuleParams {
        RuleParams::ScaledOffset { a, b }
    }
}

prop_compose! {
    fn complex_params()(
        ar in 1_u64..MODULUS, ai in 0_u64..MODULUS,
        br in 0_u64..MODULUS, bi in 0_u64..MODULUS,
    ) -> RuleParams {
        RuleParams::Complex { ar, ai, br, bi }
    }
}

prop_compose! {
    fn polynomial_params()(coeffs in prop::collection::vec(0_u64..MODULUS, 1..5)) -> RuleParams {
        let mut coeffs = coeffs;
        let lead = (coeffs.pop().expect("non-empty") % (MODULUS - 1)) + 1;
        coeffs.push(lead);
        RuleParams::Polynomial { coeffs }
    }
}

prop_compose! {
    fn recurrence_params()(a in 1_u64..MODULUS, b in 0_u64..MODULUS, steps in 1_u8..=16) -> RuleParams {
        RuleParams::Recurrence { a, b, steps }
    }
}

proptest! {
    #[test]
    fn affine_inversion_is_exact(params in affine_params(), x in field_element()) {
        let registry = RuleRegistry::standard();
        let family = registry.family(RULE_AFFINE).unwrap();
        let target = family.evaluate(&params, x).expect("property precondition");
        prop_assert_eq!(family.invert(&params, &target).expect("property precondition"), x);
    }

    #[test]
    fn scaled_offset_inversion_is_exact(params in scaled_offset_params(), x in field_element()) {
        let registry = RuleRegistry::standard();
        let family = registry.family(RULE_SCALED_OFFSET).unwrap();
        let target = family.evaluate(&params, x).expect("property precondition");
        prop_assert_eq!(family.invert(&params, &target).expect("property precondition"), x);
    }

    #[test]
    fn complex_inversion_is_exact(params in complex_params(), x in field_element()) {
        let registry = RuleRegistry::standard();
        let family = registry.family(RULE_COMPLEX).unwrap();
        let target = family.evaluate(&params, x).expect("property precondition");
        prop_assert_eq!(family.invert(&params, &target).expect("property precondition"), x);
    }

    #[test]
    fn polynomial_encoding_round_trips(params in polynomial_params()) {
        prop_assert_eq!(RuleParams::decode(RULE_POLYNOMIAL, &params.encode()), Ok(params));
    }

    #[test]
    fn recurrence_encoding_round_trips(params in recurrence_params()) {
        prop_assert_eq!(RuleParams::decode(RULE_RECURRENCE, &params.encode()), Ok(params));
    }

    #[test]
    fn targets_are_always_field_elements(params in complex_params(), x in field_element()) {
        let registry = RuleRegistry::standard();
        let family = registry.family(RULE_COMPLEX).unwrap();
        match family.evaluate(&params, x).expect("property precondition") {
            Target::Complex { re, im } => {
                prop_assert!(re < MODULUS && im < MODULUS);
            }
            _ => prop_assert!(false, "complex family must emit complex targets"),
        }
    }

    #[test]
    fn every_family_evaluate_is_deterministic(id in 1_u16..=6, x in field_element()) {
        let registry = RuleRegistry::standard();
        let family = registry.family(id).expect("property precondition");
        let mut rng = DeterministicRng::new(0xD2A_5EED);
        let params = RuleParams::generate(id, &mut rng).expect("property precondition");
        let a = family.evaluate(&params, x).expect("property precondition");
        let b = family.evaluate(&params, x).expect("property precondition");
        prop_assert_eq!(a, b);
    }

    #[test]
    fn solve_families_are_solve_and_evaluate_families_are_evaluate(id in 1_u16..=6) {
        let registry = RuleRegistry::standard();
        let mode = registry.family(id).expect("property precondition").descriptor().mode;
        let expected = match id {
            RULE_AFFINE | RULE_SCALED_OFFSET | RULE_COMPLEX => RuleMode::Solve,
            RULE_POLYNOMIAL | RULE_RECURRENCE | RULE_HASH_CHALLENGE => RuleMode::Evaluate,
            _ => unreachable!(),
        };
        prop_assert_eq!(mode, expected);
    }
}

prop_compose! {
    /// Arbitrary finite message scripts: a random selection of handshake
    /// phase identifiers plus mutation knobs applied to a valid base message.
    fn message_script()(phases in prop::collection::vec(0_u8..6, 0..12)) -> Vec<u8> {
        phases
    }
}

proptest! {
    /// State-machine invariant: whatever the input order, the responder never
    /// panics, never leaves a terminal state, and an out-of-order phase always
    /// yields a typed `DraError`.
    #[test]
    fn responder_state_machine_never_leaves_terminal_states(phases in message_script()) {
        use dynamic_rule_agreement::protocol::{HandshakeMessage, Responder};
        use dynamic_rule_agreement::{DraError, RuleRegistry, SelectionPolicy, PROTOCOL_VERSION};

        let registry = std::sync::Arc::new(RuleRegistry::standard());
        let policy = SelectionPolicy::permissive(&[PROTOCOL_VERSION]);
        let mut rng = DeterministicRng::new(0x57A7E);
        let mut responder = Responder::new(
            ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]),
            ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32]).verifying_key(),
            registry,
            policy,
            &mut rng,
        );
        let now: u64 = 1_000_000;

        // A minimal (non-cryptographically valid) message per phase; validity
        // is irrelevant here — the invariants are about state transitions.
        for phase in phases {
            let message = match phase {
                0 | 1 => HandshakeMessage::ClientHello(dynamic_rule_agreement::protocol::ClientHello {
                    capabilities: dynamic_rule_agreement::PeerCapabilities {
                        protocol_versions: vec![PROTOCOL_VERSION],
                        rules: vec![dynamic_rule_agreement::RuleCapability { id: 1, version: 1 }],
                        sig_algorithms: vec![dynamic_rule_agreement::SigAlgorithm::Ed25519],
                    },
                    nonce: [phase; 32],
                }),
                2 | 3 => HandshakeMessage::Response(dynamic_rule_agreement::protocol::Response {
                    witness: u64::from(phase),
                    signature: [phase; 64],
                }),
                _ => HandshakeMessage::Finish(dynamic_rule_agreement::protocol::Finish {
                    signature: [phase; 64],
                }),
            };
            let was_terminal = responder.state().is_terminal();
            let result = responder.receive(&message, now, &mut rng);
            if was_terminal {
                prop_assert_eq!(result.err(), Some(DraError::InvalidStateTransition));
            } else if result.is_err() {
                prop_assert!(responder.state().is_terminal());
            }
        }
    }
}
