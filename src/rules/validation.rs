//! Field-element bounds, list bounds, and time-window validation shared by all
//! rule families.

use crate::error::DraError;
use crate::rules::encoding::{decode_list_len, encode_list_len, Decoder, MAX_PARAM_BYTES};
use crate::rules::parameters::MODULUS;

/// Every scalar used by rule families is an element of F_p.
pub fn check_field(value: u64) -> Result<(), DraError> {
    if value < MODULUS {
        Ok(())
    } else {
        Err(DraError::InvalidRule)
    }
}

pub fn check_nonzero_field(value: u64) -> Result<(), DraError> {
    if value == 0 {
        Err(DraError::InvalidRule)
    } else {
        check_field(value)
    }
}

/// Validate the negotiated challenge window against the verifier clock.
///
/// `skew_seconds` allows bounded clock differences between peers.
pub fn check_time_window(
    now_unix: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    skew_seconds: u64,
) -> Result<(), DraError> {
    if expires_at_unix <= issued_at_unix {
        return Err(DraError::MalformedMessage);
    }
    let earliest = issued_at_unix.saturating_sub(skew_seconds);
    if now_unix < earliest {
        return Err(DraError::ExpiredChallenge);
    }
    if now_unix > expires_at_unix {
        return Err(DraError::ExpiredChallenge);
    }
    Ok(())
}

/// Decode a length-prefixed parameter blob, enforcing the size bound.
pub fn decode_param_blob<'a>(decoder: &mut Decoder<'a>) -> Result<&'a [u8], DraError> {
    let len = decoder.u16()? as usize;
    if len == 0 || len > MAX_PARAM_BYTES {
        return Err(DraError::MalformedMessage);
    }
    decoder.fixed(len)
}

/// Decode a list of field elements with a strict entry-count bound.
pub fn decode_field_list(
    decoder: &mut Decoder<'_>,
    max_entries: usize,
) -> Result<Vec<u64>, DraError> {
    let len = decode_list_len(decoder)?;
    if len > max_entries {
        return Err(DraError::MalformedMessage);
    }
    let mut values = Vec::with_capacity(len);
    for _ in 0..len {
        let value = decoder.u64()?;
        check_field(value)?;
        values.push(value);
    }
    Ok(values)
}

pub fn encode_field_list(out: &mut Vec<u8>, values: &[u64]) {
    encode_list_len(out, values.len());
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
}
