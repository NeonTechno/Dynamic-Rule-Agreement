//! Canonical, deterministic byte encoding shared by the rule engine and the
//! protocol layer.
//!
//! All integers are big-endian. All variable-length data is length-prefixed
//! with an explicit field width. Domain-separated hashing length-prefixes
//! every part so concatenated fields can never be re-associated differently.

use sha2::{Digest, Sha256};

use crate::error::DraError;

/// Hard upper bound for any single encoded handshake message.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// Hard upper bound for any encoded rule-parameter or target blob.
pub const MAX_PARAM_BYTES: usize = 512;

/// Maximum number of entries in any capability or parameter list.
pub const MAX_LIST_ENTRIES: usize = 64;

pub fn encode_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn encode_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn encode_bytes(out: &mut Vec<u8>, value: &[u8]) {
    encode_u16(out, value.len() as u16);
    out.extend_from_slice(value);
}

/// Streaming decoder over a byte slice with strict bounds checking.
#[derive(Debug)]
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn u8(&mut self) -> Result<u8, DraError> {
        let byte = *self.buf.get(self.pos).ok_or(DraError::MalformedMessage)?;
        self.pos += 1;
        Ok(byte)
    }

    pub fn u16(&mut self) -> Result<u16, DraError> {
        let slice = self.take(2)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, DraError> {
        let slice = self.take(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, DraError> {
        let slice = self.take(8)?;
        Ok(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], DraError> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    pub fn fixed(&mut self, len: usize) -> Result<&'a [u8], DraError> {
        self.take(len)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DraError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DraError::MalformedMessage)?;
        if end > self.buf.len() {
            return Err(DraError::MalformedMessage);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Succeeds only when every byte of the buffer has been consumed.
    pub fn finish(&self) -> Result<(), DraError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(DraError::MalformedMessage)
        }
    }
}

/// Decode a list length prefix and enforce the list-entry bound.
pub fn decode_list_len(decoder: &mut Decoder<'_>) -> Result<usize, DraError> {
    let len = decoder.u8()? as usize;
    if len == 0 || len > MAX_LIST_ENTRIES {
        return Err(DraError::MalformedMessage);
    }
    Ok(len)
}

/// Encode a list length prefix.
pub fn encode_list_len(out: &mut Vec<u8>, len: usize) {
    out.push(len as u8);
}

/// Domain-separated hash with explicit length prefixes on every part.
///
/// The domain string prevents cross-protocol reuse; per-part length prefixes
/// make the encoding injective for the field sequences used by DRA.
pub fn hash_domain(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update((domain.len() as u64).to_be_bytes());
    hasher.update(domain);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_rejects_short_buffers() {
        let mut decoder = Decoder::new(&[0x00]);
        assert_eq!(decoder.u16(), Err(DraError::MalformedMessage));
    }

    #[test]
    fn decoder_rejects_trailing_bytes() {
        let mut out = Vec::new();
        encode_u16(&mut out, 7);
        out.push(0xFF);
        let mut decoder = Decoder::new(&out);
        assert_eq!(decoder.u16(), Ok(7));
        assert_eq!(decoder.finish(), Err(DraError::MalformedMessage));
    }

    #[test]
    fn length_prefix_makes_parts_unambiguous() {
        let a = hash_domain(b"d", &[&[1, 2], &[3]]);
        let b = hash_domain(b"d", &[&[1], &[2, 3]]);
        assert_ne!(a, b);
    }
}
