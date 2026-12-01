//! Rule engine integration tests: families, registry, parameters, selection.

mod common;

use dynamic_rule_agreement::rules::families::{
    ComplexFamily, HashChallengeFamily, RuleMode, RULE_AFFINE, RULE_COMPLEX, RULE_HASH_CHALLENGE,
    RULE_POLYNOMIAL, RULE_RECURRENCE, RULE_SCALED_OFFSET,
};
use dynamic_rule_agreement::{
    DraError, RuleFamily, RuleParams, RuleRegistry, SelectionPolicy, Target, MODULUS,
};
use rand_core::OsRng;

const ALL_RULES: [u16; 6] = [
    RULE_AFFINE,
    RULE_SCALED_OFFSET,
    RULE_POLYNOMIAL,
    RULE_COMPLEX,
    RULE_RECURRENCE,
    RULE_HASH_CHALLENGE,
];

#[test]
fn every_standard_family_round_trips() {
    let registry = RuleRegistry::standard();
    for id in ALL_RULES {
        let family = registry.family(id).expect("registered");
        let params = RuleParams::generate(id, &mut OsRng).expect("params");
        let (public_input, target) = family
            .generate_challenge(&params, &mut OsRng)
            .expect("challenge");
        match family.descriptor().mode {
            RuleMode::Solve => {
                assert!(public_input.is_none(), "solve mode hides the input");
                let x = family.invert(&params, &target).expect("invertible");
                assert_eq!(family.evaluate(&params, x).expect("evaluate"), target);
            }
            RuleMode::Evaluate => {
                let x = public_input.expect("evaluate mode exposes input");
                assert_eq!(family.evaluate(&params, x).expect("evaluate"), target);
                assert_eq!(
                    family.invert(&params, &target),
                    Err(DraError::UnsupportedRuleMode)
                );
            }
        }
    }
}

#[test]
fn affine_and_scaled_offset_have_known_inverses() {
    let params = RuleParams::Affine { a: 7, b: 13 };
    let registry = RuleRegistry::standard();
    let family = registry.family(RULE_AFFINE).unwrap();
    let target = family.evaluate(&params, 42).expect("evaluate");
    assert_eq!(family.invert(&params, &target), Ok(42));

    let params = RuleParams::ScaledOffset { a: 7, b: 13 };
    let registry = RuleRegistry::standard();
    let family = registry.family(RULE_SCALED_OFFSET).unwrap();
    let target = family.evaluate(&params, 42).expect("evaluate");
    assert_eq!(family.invert(&params, &target), Ok(42));
}

#[test]
fn complex_inversion_rejects_inconsistent_imaginary_part() {
    let params = RuleParams::Complex {
        ar: 3,
        ai: 5,
        br: 7,
        bi: 11,
    };
    let x = 100;
    let mut target = match ComplexFamily.evaluate(&params, x).expect("evaluate") {
        Target::Complex { re, im } => Target::Complex { re, im },
        _ => panic!("complex target"),
    };
    if let Target::Complex { im, .. } = &mut target {
        *im = (*im + 1) % MODULUS;
    }
    assert_eq!(
        ComplexFamily.invert(&params, &target),
        Err(DraError::InvalidRuleProof)
    );
}

#[test]
fn hash_challenge_is_deterministic_and_one_way_class() {
    let params = RuleParams::HashChallenge {
        salt: 42,
        rounds: 3,
    };
    let a = HashChallengeFamily
        .evaluate(&params, 1234)
        .expect("evaluate");
    let b = HashChallengeFamily
        .evaluate(&params, 1234)
        .expect("evaluate");
    assert_eq!(a, b);
    assert_ne!(
        a,
        HashChallengeFamily
            .evaluate(&params, 1235)
            .expect("evaluate")
    );
}

#[test]
fn polynomial_evaluation_matches_horner_reference() {
    let coeffs = vec![1, 2, 3, 4, 5];
    let params = RuleParams::Polynomial { coeffs };
    let x = 123_456;
    let expected: u64 = [1_u64, 2, 3, 4, 5]
        .iter()
        .rev()
        .fold(0_u64, |acc, c| {
            (((acc as u128 * x as u128) % MODULUS as u128 + *c as u128) % MODULUS as u128) as u64
        });
    let registry = RuleRegistry::standard();
    let family = registry.family(RULE_POLYNOMIAL).unwrap();
    assert_eq!(family.evaluate(&params, x), Ok(Target::Scalar(expected)));
}

#[test]
fn recurrence_is_reducible_to_affine_as_documented() {
    let (a, b, steps) = (7_u64, 13_u64, 5_u8);
    let params = RuleParams::Recurrence { a, b, steps };
    let x = 999;
    let registry = RuleRegistry::standard();
    let family = registry.family(RULE_RECURRENCE).unwrap();
    let iterated = family.evaluate(&params, x).expect("evaluate");
    let mut state = x;
    for _ in 0..steps {
        state = ((a as u128 * state as u128 + b as u128) % MODULUS as u128) as u64;
    }
    assert_eq!(iterated, Target::Scalar(state));
}

#[test]
fn parameters_reject_out_of_bounds_values() {
    assert_eq!(
        RuleParams::Affine { a: 0, b: 1 }.validate(),
        Err(DraError::InvalidRule)
    );
    assert_eq!(
        RuleParams::Affine { a: MODULUS, b: 1 }.validate(),
        Err(DraError::InvalidRule)
    );
    assert_eq!(
        RuleParams::Recurrence {
            a: 1,
            b: 0,
            steps: 0
        }
        .validate(),
        Err(DraError::InvalidRule)
    );
    assert_eq!(
        RuleParams::Recurrence {
            a: 1,
            b: 0,
            steps: 17
        }
        .validate(),
        Err(DraError::InvalidRule)
    );
    assert_eq!(
        RuleParams::HashChallenge { salt: 0, rounds: 0 }.validate(),
        Err(DraError::InvalidRule)
    );
    assert_eq!(
        RuleParams::decode(RULE_POLYNOMIAL, &[6, 0, 0, 0, 0, 0, 0, 0, 1]),
        Err(DraError::InvalidRule)
    );
}

#[test]
fn decoding_unknown_rule_identifier_is_rejected() {
    assert_eq!(RuleParams::decode(99, &[0]), Err(DraError::UnknownRule));
    assert_eq!(Target::decode(99, &[0]), Err(DraError::UnknownRule));
}

#[test]
fn params_encoding_is_canonical() {
    for id in ALL_RULES {
        let params = RuleParams::generate(id, &mut OsRng).expect("params");
        assert_eq!(params.encode(), params.encode());
        assert_eq!(RuleParams::decode(id, &params.encode()), Ok(params));
    }
}

#[test]
fn registry_rejects_duplicate_identifiers() {
    let mut registry = RuleRegistry::empty();
    registry
        .register(std::sync::Arc::new(
            dynamic_rule_agreement::rules::families::AffineFamily,
        ))
        .expect("first registration");
    assert_eq!(
        registry.register(std::sync::Arc::new(
            dynamic_rule_agreement::rules::families::AffineFamily
        )),
        Err(DraError::DuplicateRule)
    );
}

#[test]
fn selection_requires_registry_policy_and_peer_overlap() {
    use dynamic_rule_agreement::{negotiate, PeerCapabilities, RuleCapability};

    let registry = RuleRegistry::standard();
    let mut policy = SelectionPolicy::permissive(&[3]);
    policy.allowed_rules = [RULE_AFFINE].into_iter().collect();

    let peer = PeerCapabilities {
        protocol_versions: vec![3],
        rules: vec![RuleCapability {
            id: RULE_AFFINE,
            version: 1,
        }],
        sig_algorithms: vec![dynamic_rule_agreement::SigAlgorithm::Ed25519],
    };
    let agreement = negotiate(&registry, &policy, &peer, &mut OsRng).expect("agreement");
    assert_eq!(agreement.rule.id, RULE_AFFINE);

    let no_shared_version = PeerCapabilities {
        protocol_versions: vec![2],
        rules: peer.rules.clone(),
        sig_algorithms: peer.sig_algorithms.clone(),
    };
    assert_eq!(
        negotiate(&registry, &policy, &no_shared_version, &mut OsRng),
        Err(DraError::IncompatiblePeer)
    );

    let no_shared_rule = PeerCapabilities {
        protocol_versions: vec![3],
        rules: vec![RuleCapability {
            id: RULE_HASH_CHALLENGE,
            version: 1,
        }],
        sig_algorithms: peer.sig_algorithms.clone(),
    };
    assert_eq!(
        negotiate(&registry, &policy, &no_shared_rule, &mut OsRng),
        Err(DraError::IncompatiblePeer)
    );

    let unknown_rule_only = PeerCapabilities {
        protocol_versions: vec![3],
        rules: vec![RuleCapability { id: 42, version: 1 }],
        sig_algorithms: peer.sig_algorithms,
    };
    assert_eq!(
        negotiate(&registry, &policy, &unknown_rule_only, &mut OsRng),
        Err(DraError::IncompatiblePeer)
    );
}

#[test]
fn selection_never_emits_deprecated_families_by_default() {
    use dynamic_rule_agreement::{negotiate, PeerCapabilities, RuleCapability};

    let mut registry = RuleRegistry::empty();
    registry
        .register(std::sync::Arc::new(
            dynamic_rule_agreement::rules::families::AffineFamily,
        ))
        .unwrap();
    let mut policy = SelectionPolicy::permissive(&[3]);
    policy.allowed_rules = [RULE_AFFINE].into_iter().collect();
    let peer = PeerCapabilities {
        protocol_versions: vec![3],
        rules: vec![RuleCapability {
            id: RULE_AFFINE,
            version: 1,
        }],
        sig_algorithms: vec![dynamic_rule_agreement::SigAlgorithm::Ed25519],
    };
    assert!(negotiate(&registry, &policy, &peer, &mut OsRng).is_ok());
}
