//! Canonical parameter and target encodings for all registered rule families.
//!
//! Parameters are self-describing only through the negotiated rule identifier:
//! the family that interprets a parameter blob is fixed by the handshake, never
//! inferred from the bytes. Structural bounds are enforced here at decode time;
//! family-specific semantic constraints (nonzero multipliers, degree limits)
//! are enforced by `validate_params` in `families.rs`.

use rand_core::RngCore;

use crate::error::DraError;
use crate::rules::encoding::{decode_list_len, Decoder};
use crate::rules::validation::{check_field, check_nonzero_field};

/// The 61-bit Mersenne prime used as the base field for every rule family.
pub const MODULUS: u64 = (1_u64 << 61) - 1;

/// Maximum polynomial degree supported by the `Polynomial` family.
pub const MAX_POLYNOMIAL_DEGREE: usize = 4;

/// Maximum iteration count for the `Recurrence` and `HashChallenge` families.
pub const MAX_ITERATIONS: u8 = 16;

/// Parameters of the relation selected during negotiation.
///
/// Every variant is canonically encoded; decoding rejects out-of-range field
/// elements and oversized lists before any family logic runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleParams {
    /// y = (a*x + b) mod p
    Affine { a: u64, b: u64 },
    /// y = a*(x + b) mod p
    ScaledOffset { a: u64, b: u64 },
    /// y = sum(coeffs[i] * x^i) mod p, 1..=5 coefficients, ascending powers
    Polynomial { coeffs: Vec<u64> },
    /// (re, im) = (ar + ai*i)*x + (br + bi*i) over F_p[i] = F_p^2
    Complex { ar: u64, ai: u64, br: u64, bi: u64 },
    /// x_0 = input, x_{n+1} = (a*x_n + b) mod p, y = x_steps, 1..=16 steps
    Recurrence { a: u64, b: u64, steps: u8 },
    /// t_0 = input, t_{n+1} = fold(SHA-256(salt, t_n)), y = t_rounds
    HashChallenge { salt: u64, rounds: u8 },
}

impl RuleParams {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            RuleParams::Affine { a, b } => {
                out.extend_from_slice(&a.to_be_bytes());
                out.extend_from_slice(&b.to_be_bytes());
            }
            RuleParams::ScaledOffset { a, b } => {
                out.extend_from_slice(&a.to_be_bytes());
                out.extend_from_slice(&b.to_be_bytes());
            }
            RuleParams::Polynomial { coeffs } => {
                crate::rules::validation::encode_field_list(&mut out, coeffs);
            }
            RuleParams::Complex { ar, ai, br, bi } => {
                out.extend_from_slice(&ar.to_be_bytes());
                out.extend_from_slice(&ai.to_be_bytes());
                out.extend_from_slice(&br.to_be_bytes());
                out.extend_from_slice(&bi.to_be_bytes());
            }
            RuleParams::Recurrence { a, b, steps } => {
                out.extend_from_slice(&a.to_be_bytes());
                out.extend_from_slice(&b.to_be_bytes());
                out.push(*steps);
            }
            RuleParams::HashChallenge { salt, rounds } => {
                out.extend_from_slice(&salt.to_be_bytes());
                out.push(*rounds);
            }
        }
        out
    }

    /// Decode parameters for a rule family identifier. Unknown identifiers are
    /// rejected before any bytes are interpreted.
    pub fn decode(rule_id: u16, bytes: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(bytes);
        let params = match rule_id {
            crate::rules::families::RULE_AFFINE => {
                let a = decoder.u64()?;
                let b = decoder.u64()?;
                check_nonzero_field(a)?;
                check_field(b)?;
                RuleParams::Affine { a, b }
            }
            crate::rules::families::RULE_SCALED_OFFSET => {
                let a = decoder.u64()?;
                let b = decoder.u64()?;
                check_nonzero_field(a)?;
                check_field(b)?;
                RuleParams::ScaledOffset { a, b }
            }
            crate::rules::families::RULE_POLYNOMIAL => {
                let coeffs = decode_coefficients(&mut decoder)?;
                RuleParams::Polynomial { coeffs }
            }
            crate::rules::families::RULE_COMPLEX => {
                let ar = decoder.u64()?;
                let ai = decoder.u64()?;
                let br = decoder.u64()?;
                let bi = decoder.u64()?;
                check_nonzero_field(ar)?;
                check_field(ai)?;
                check_field(br)?;
                check_field(bi)?;
                RuleParams::Complex { ar, ai, br, bi }
            }
            crate::rules::families::RULE_RECURRENCE => {
                let a = decoder.u64()?;
                let b = decoder.u64()?;
                let steps = decoder.u8()?;
                check_nonzero_field(a)?;
                check_field(b)?;
                if steps == 0 || steps > MAX_ITERATIONS {
                    return Err(DraError::InvalidRule);
                }
                RuleParams::Recurrence { a, b, steps }
            }
            crate::rules::families::RULE_HASH_CHALLENGE => {
                let salt = decoder.u64()?;
                let rounds = decoder.u8()?;
                if rounds == 0 || rounds > MAX_ITERATIONS {
                    return Err(DraError::InvalidRule);
                }
                RuleParams::HashChallenge { salt, rounds }
            }
            _ => return Err(DraError::UnknownRule),
        };
        decoder.finish()?;
        Ok(params)
    }

    /// Family-specific semantic validation beyond structural decode bounds.
    pub fn validate(&self) -> Result<(), DraError> {
        match self {
            RuleParams::Affine { a, b } | RuleParams::ScaledOffset { a, b } => {
                check_nonzero_field(*a)?;
                check_field(*b)
            }
            RuleParams::Polynomial { coeffs } => {
                if coeffs.is_empty() {
                    return Err(DraError::InvalidRule);
                }
                if coeffs.len() - 1 > MAX_POLYNOMIAL_DEGREE {
                    return Err(DraError::InvalidRule);
                }
                coeffs.iter().try_for_each(|c| check_field(*c))?;
                Ok(())
            }
            RuleParams::Complex { ar, ai, br, bi } => {
                check_nonzero_field(*ar)?;
                check_field(*ai)?;
                check_field(*br)?;
                check_field(*bi)
            }
            RuleParams::Recurrence { a, b, steps } => {
                check_nonzero_field(*a)?;
                check_field(*b)?;
                if *steps == 0 || *steps > MAX_ITERATIONS {
                    Err(DraError::InvalidRule)
                } else {
                    Ok(())
                }
            }
            RuleParams::HashChallenge { salt: _, rounds } => {
                if *rounds == 0 || *rounds > MAX_ITERATIONS {
                    Err(DraError::InvalidRule)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Sample fresh parameters from a cryptographically secure RNG.
    pub fn generate(rule_id: u16, rng: &mut impl RngCore) -> Result<Self, DraError> {
        match rule_id {
            crate::rules::families::RULE_AFFINE => Ok(RuleParams::Affine {
                a: sample_nonzero_field(rng),
                b: sample_field(rng),
            }),
            crate::rules::families::RULE_SCALED_OFFSET => Ok(RuleParams::ScaledOffset {
                a: sample_nonzero_field(rng),
                b: sample_field(rng),
            }),
            crate::rules::families::RULE_POLYNOMIAL => {
                let degree = 1 + (rng.next_u64() as usize % MAX_POLYNOMIAL_DEGREE);
                let mut coeffs = Vec::with_capacity(degree + 1);
                for _ in 0..degree {
                    coeffs.push(sample_field(rng));
                }
                coeffs.push(sample_nonzero_field(rng));
                Ok(RuleParams::Polynomial { coeffs })
            }
            crate::rules::families::RULE_COMPLEX => Ok(RuleParams::Complex {
                ar: sample_nonzero_field(rng),
                ai: sample_field(rng),
                br: sample_field(rng),
                bi: sample_field(rng),
            }),
            crate::rules::families::RULE_RECURRENCE => Ok(RuleParams::Recurrence {
                a: sample_nonzero_field(rng),
                b: sample_field(rng),
                steps: 1 + (rng.next_u64() as u8 % MAX_ITERATIONS),
            }),
            crate::rules::families::RULE_HASH_CHALLENGE => Ok(RuleParams::HashChallenge {
                salt: sample_field(rng),
                rounds: 1 + (rng.next_u64() as u8 % 8),
            }),
            _ => Err(DraError::UnknownRule),
        }
    }
}

fn decode_coefficients(decoder: &mut Decoder<'_>) -> Result<Vec<u64>, DraError> {
    let len = decode_list_len(decoder)?;
    if len - 1 > MAX_POLYNOMIAL_DEGREE {
        return Err(DraError::InvalidRule);
    }
    let mut coeffs = Vec::with_capacity(len);
    for _ in 0..len {
        let value = decoder.u64()?;
        check_field(value)?;
        coeffs.push(value);
    }
    Ok(coeffs)
}

/// Expected output of a rule relation: a scalar in F_p or a pair in F_p^2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Scalar(u64),
    Complex { re: u64, im: u64 },
}

impl Target {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Target::Scalar(value) => value.to_be_bytes().to_vec(),
            Target::Complex { re, im } => {
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&re.to_be_bytes());
                out.extend_from_slice(&im.to_be_bytes());
                out
            }
        }
    }

    /// Decode a target, rejecting field elements outside F_p.
    pub fn decode(rule_id: u16, bytes: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(bytes);
        let target = match rule_id {
            crate::rules::families::RULE_COMPLEX => {
                let re = decoder.u64()?;
                let im = decoder.u64()?;
                check_field(re)?;
                check_field(im)?;
                Target::Complex { re, im }
            }
            crate::rules::families::RULE_AFFINE
            | crate::rules::families::RULE_SCALED_OFFSET
            | crate::rules::families::RULE_POLYNOMIAL
            | crate::rules::families::RULE_RECURRENCE
            | crate::rules::families::RULE_HASH_CHALLENGE => {
                let value = decoder.u64()?;
                check_field(value)?;
                Target::Scalar(value)
            }
            _ => return Err(DraError::UnknownRule),
        };
        decoder.finish()?;
        Ok(target)
    }
}

/// Unbiased rejection sampling of a field element from a CSPRNG.
///
/// The rejection zone removes the 7-value bias that plain `next_u64() % p`
/// would introduce because 2^64 is not a multiple of the Mersenne prime.
pub fn sample_field(rng: &mut dyn RngCore) -> u64 {
    let limit = u64::MAX - (u64::MAX % MODULUS);
    loop {
        let value = rng.next_u64();
        if value < limit {
            return value % MODULUS;
        }
    }
}

pub fn sample_nonzero_field(rng: &mut dyn RngCore) -> u64 {
    loop {
        let value = sample_field(rng);
        if value != 0 {
            return value;
        }
    }
}
