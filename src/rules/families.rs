//! Registered mathematical rule families.
//!
//! Every family here is a **consistency-check relation**, not a cryptographic
//! primitive: authentication in DRA comes exclusively from Ed25519 signatures
//! over the handshake transcript. See MATHEMATICAL_FOUNDATIONS.md for the
//! definition, complexity, and limitations of each family.

use rand_core::RngCore;
use sha2::{Digest, Sha256};

use crate::error::DraError;
use crate::rules::parameters::{sample_field, RuleParams, Target, MODULUS};

pub const RULE_AFFINE: u16 = 1;
pub const RULE_SCALED_OFFSET: u16 = 2;
pub const RULE_POLYNOMIAL: u16 = 3;
pub const RULE_COMPLEX: u16 = 4;
pub const RULE_RECURRENCE: u16 = 5;
pub const RULE_HASH_CHALLENGE: u16 = 6;

/// How the responder produces the witness for a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMode {
    /// The challenge input x is hidden; the responder must invert the relation.
    Solve,
    /// The challenge input x is public; the responder recomputes the output.
    Evaluate,
}

impl RuleMode {
    pub fn as_u8(self) -> u8 {
        match self {
            RuleMode::Solve => 1,
            RuleMode::Evaluate => 2,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, DraError> {
        match value {
            1 => Ok(RuleMode::Solve),
            2 => Ok(RuleMode::Evaluate),
            _ => Err(DraError::MalformedMessage),
        }
    }
}

/// Static description of a rule family as exposed by the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleDescriptor {
    pub id: u16,
    pub name: &'static str,
    pub version: u16,
    pub mode: RuleMode,
    pub deprecated: bool,
    pub description: &'static str,
}

/// Behaviour contract implemented by every rule family.
pub trait RuleFamily: Send + Sync {
    fn descriptor(&self) -> RuleDescriptor;

    /// Compute the relation output for a field-element input.
    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError>;

    /// Invert the relation: recover the unique x with `evaluate(x) == target`.
    /// Only meaningful for `RuleMode::Solve` families with validated params.
    fn invert(&self, params: &RuleParams, target: &Target) -> Result<u64, DraError> {
        let _ = (params, target);
        Err(DraError::UnsupportedRuleMode)
    }

    /// Generate a challenge pair by sampling an input and evaluating the
    /// relation. In `Solve` mode the input is not sent (the responder must
    /// invert the relation); note the target still determines the input, so
    /// Solve mode never claims input secrecy — it only varies responder work.
    fn generate_challenge(
        &self,
        params: &RuleParams,
        rng: &mut dyn RngCore,
    ) -> Result<(Option<u64>, Target), DraError> {
        params.validate()?;
        let x = sample_field(rng);
        let target = self.evaluate(params, x)?;
        match self.descriptor().mode {
            RuleMode::Solve => Ok((None, target)),
            RuleMode::Evaluate => Ok((Some(x), target)),
        }
    }
}

fn affine_output(a: u64, b: u64, x: u64) -> u64 {
    ((a as u128 * x as u128 + b as u128) % MODULUS as u128) as u64
}

/// Extended Euclidean inverse in F_p for a nonzero element.
pub fn modular_inverse(value: u64) -> Result<u64, DraError> {
    if value == 0 || value >= MODULUS {
        return Err(DraError::InvalidRule);
    }
    let (mut old_r, mut r) = (value as i128, MODULUS as i128);
    let (mut old_s, mut s) = (1_i128, 0_i128);
    while r != 0 {
        let quotient = old_r / r;
        (old_r, r) = (r, old_r - quotient * r);
        (old_s, s) = (s, old_s - quotient * s);
    }
    if old_r != 1 {
        return Err(DraError::InvalidRule);
    }
    Ok(old_s.rem_euclid(MODULUS as i128) as u64)
}

fn field_sub(a: u64, b: u64) -> u64 {
    ((a as u128 + MODULUS as u128 - b as u128) % MODULUS as u128) as u64
}

fn field_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % MODULUS as u128) as u64
}

// ---------------------------------------------------------------------------
// Family 1: Affine — y = (a*x + b) mod p
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct AffineFamily;

impl RuleFamily for AffineFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_AFFINE,
            name: "Affine",
            version: 1,
            mode: RuleMode::Solve,
            deprecated: false,
            description: "y = (a*x + b) mod p over F_p; linear, trivially invertible",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::Affine { a, b } => Ok(Target::Scalar(affine_output(*a, *b, x))),
            _ => Err(DraError::InvalidRule),
        }
    }

    fn invert(&self, params: &RuleParams, target: &Target) -> Result<u64, DraError> {
        let (a, b) = match (params, target) {
            (RuleParams::Affine { a, b }, Target::Scalar(y)) => (*a, field_sub(*y, *b)),
            _ => return Err(DraError::InvalidRule),
        };
        let inverse = modular_inverse(a)?;
        Ok(field_mul(inverse, b))
    }
}

// ---------------------------------------------------------------------------
// Family 2: ScaledOffset — y = a*(x + b) mod p
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct ScaledOffsetFamily;

impl RuleFamily for ScaledOffsetFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_SCALED_OFFSET,
            name: "ScaledOffset",
            version: 1,
            mode: RuleMode::Solve,
            deprecated: false,
            description: "y = a*(x + b) mod p over F_p; linear, trivially invertible",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::ScaledOffset { a, b } => {
                let shifted = ((x as u128 + *b as u128) % MODULUS as u128) as u64;
                Ok(Target::Scalar(field_mul(*a, shifted)))
            }
            _ => Err(DraError::InvalidRule),
        }
    }

    fn invert(&self, params: &RuleParams, target: &Target) -> Result<u64, DraError> {
        let (a, b, y) = match (params, target) {
            (RuleParams::ScaledOffset { a, b }, Target::Scalar(y)) => (*a, *b, *y),
            _ => return Err(DraError::InvalidRule),
        };
        let inverse = modular_inverse(a)?;
        Ok(field_sub(field_mul(inverse, y), b))
    }
}

// ---------------------------------------------------------------------------
// Family 3: Polynomial — y = sum(c_i * x^i) mod p, degree <= 4
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct PolynomialFamily;

impl PolynomialFamily {
    fn eval_horner(coeffs: &[u64], x: u64) -> u64 {
        let mut acc = 0_u64;
        for c in coeffs.iter().rev() {
            acc = (field_mul(acc, x) + *c) % MODULUS;
        }
        acc
    }
}

impl RuleFamily for PolynomialFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_POLYNOMIAL,
            name: "Polynomial",
            version: 1,
            mode: RuleMode::Evaluate,
            deprecated: false,
            description:
                "y = sum(c_i*x^i) mod p, degree <= 4; Evaluate-only (no closed-form inverse)",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::Polynomial { coeffs } => {
                params.validate()?;
                Ok(Target::Scalar(Self::eval_horner(coeffs, x)))
            }
            _ => Err(DraError::InvalidRule),
        }
    }
}

// ---------------------------------------------------------------------------
// Family 4: Complex — (re, im) = (ar + ai*i)*x + (br + bi*i) over F_p[i]
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct ComplexFamily;

impl RuleFamily for ComplexFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_COMPLEX,
            name: "Complex",
            version: 1,
            mode: RuleMode::Solve,
            deprecated: false,
            description:
                "F_p^2 affine map of a real input; Solve via the real component when ar != 0",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::Complex { ar, ai, br, bi } => {
                params.validate()?;
                let re = (field_mul(*ar, x) + *br) % MODULUS;
                let im = (field_mul(*ai, x) + *bi) % MODULUS;
                Ok(Target::Complex { re, im })
            }
            _ => Err(DraError::InvalidRule),
        }
    }

    fn invert(&self, params: &RuleParams, target: &Target) -> Result<u64, DraError> {
        let (ar, ai, br, bi, re, im) = match (params, target) {
            (RuleParams::Complex { ar, ai, br, bi }, Target::Complex { re, im }) => {
                (*ar, *ai, *br, *bi, *re, *im)
            }
            _ => return Err(DraError::InvalidRule),
        };
        let inverse = modular_inverse(ar)?;
        let x = field_mul(inverse, field_sub(re, br));
        let check = (field_mul(ai, x) + bi) % MODULUS;
        if check != im {
            return Err(DraError::InvalidRuleProof);
        }
        Ok(x)
    }
}

// ---------------------------------------------------------------------------
// Family 5: Recurrence — x_{n+1} = (a*x_n + b) mod p
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct RecurrenceFamily;

impl RuleFamily for RecurrenceFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_RECURRENCE,
            name: "Recurrence",
            version: 1,
            mode: RuleMode::Evaluate,
            deprecated: false,
            description: "iterative affine recurrence; algebraically reducible to Affine (documented limitation)",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::Recurrence { a, b, steps } => {
                params.validate()?;
                let mut state = x;
                for _ in 0..*steps {
                    state = affine_output(*a, *b, state);
                }
                Ok(Target::Scalar(state))
            }
            _ => Err(DraError::InvalidRule),
        }
    }
}

// ---------------------------------------------------------------------------
// Family 6: HashChallenge — iterated SHA-256 fold over F_p
// ---------------------------------------------------------------------------

const HASH_RULE_DOMAIN: &[u8] = b"DRA/rule/hash/v1";

#[derive(Debug, Clone, Copy, Default)]
pub struct HashChallengeFamily;

impl HashChallengeFamily {
    fn fold(salt: u64, x: u64) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(HASH_RULE_DOMAIN);
        hasher.update(salt.to_be_bytes());
        hasher.update(x.to_be_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let mut value = u64::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]);
        value %= MODULUS;
        value
    }
}

impl RuleFamily for HashChallengeFamily {
    fn descriptor(&self) -> RuleDescriptor {
        RuleDescriptor {
            id: RULE_HASH_CHALLENGE,
            name: "HashChallenge",
            version: 1,
            mode: RuleMode::Evaluate,
            deprecated: false,
            description: "iterated SHA-256 fold; one-way by construction, Evaluate-only, not a proof of knowledge",
        }
    }

    fn evaluate(&self, params: &RuleParams, x: u64) -> Result<Target, DraError> {
        match params {
            RuleParams::HashChallenge { salt, rounds } => {
                params.validate()?;
                let mut state = x;
                for _ in 0..*rounds {
                    state = Self::fold(*salt, state);
                }
                Ok(Target::Scalar(state))
            }
            _ => Err(DraError::InvalidRule),
        }
    }
}

/// All families shipped with the standard registry, in identifier order.
pub fn standard_families() -> Vec<Box<dyn RuleFamily>> {
    vec![
        Box::new(AffineFamily),
        Box::new(ScaledOffsetFamily),
        Box::new(PolynomialFamily),
        Box::new(ComplexFamily),
        Box::new(RecurrenceFamily),
        Box::new(HashChallengeFamily),
    ]
}
