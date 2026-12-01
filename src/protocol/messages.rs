//! Canonical wire messages for the DRA v3 handshake.
//!
//! Frame format for every message: `tag(1) || payload_len(u16) || payload`.
//! Decoding is strict: unknown tags, trailing bytes, unsorted or duplicate
//! capability lists, and oversized frames are rejected. These parsers are the
//! fuzz-target surface of the crate.

use ed25519_dalek::Signature;

use crate::error::DraError;
use crate::rules::encoding::{
    decode_list_len, encode_bytes, encode_list_len, encode_u16, encode_u64, Decoder,
    MAX_MESSAGE_BYTES,
};
use crate::rules::families::RuleMode;
use crate::rules::registry::RuleCapability;
use crate::rules::selection::{PeerCapabilities, SigAlgorithm};
use crate::rules::validation::{check_field, decode_param_blob};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageTag {
    ClientHello = 1,
    ServerHello = 2,
    Challenge = 3,
    Response = 4,
    Finish = 5,
}

impl MessageTag {
    fn from_u8(value: u8) -> Result<Self, DraError> {
        match value {
            1 => Ok(MessageTag::ClientHello),
            2 => Ok(MessageTag::ServerHello),
            3 => Ok(MessageTag::Challenge),
            4 => Ok(MessageTag::Response),
            5 => Ok(MessageTag::Finish),
            _ => Err(DraError::MalformedMessage),
        }
    }
}

/// Phase 1 (initiator): protocol versions, rule capabilities, algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub capabilities: PeerCapabilities,
    pub nonce: [u8; 32],
}

/// Phase 1 (responder) / Phase 2: the negotiated agreement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub protocol_version: u16,
    pub rule: RuleCapability,
    pub sig_algorithm: SigAlgorithm,
    pub nonce: [u8; 32],
}

/// Phase 3: a bound, expiring challenge for the negotiated rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub protocol_version: u16,
    pub nonce: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub rule: RuleCapability,
    pub mode: RuleMode,
    /// Public challenge input; present exactly when mode is `Evaluate`.
    pub public_input: Option<u64>,
    pub params: Vec<u8>,
    pub target: Vec<u8>,
    pub commitment: [u8; 32],
}

/// Phase 4: the responder's witness and transcript signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub witness: u64,
    pub signature: [u8; 64],
}

/// Phase 5: the initiator-verifying confirmation from the responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finish {
    pub signature: [u8; 64],
}

/// Any handshake message in its canonical frame encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeMessage {
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    Challenge(Challenge),
    Response(Response),
    Finish(Finish),
}

impl ClientHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_list_len(&mut out, self.capabilities.protocol_versions.len());
        for version in &self.capabilities.protocol_versions {
            encode_u16(&mut out, *version);
        }
        encode_list_len(&mut out, self.capabilities.rules.len());
        for cap in &self.capabilities.rules {
            encode_u16(&mut out, cap.id);
            encode_u16(&mut out, cap.version);
        }
        encode_list_len(&mut out, self.capabilities.sig_algorithms.len());
        for alg in &self.capabilities.sig_algorithms {
            out.push(alg.as_u8());
        }
        out.extend_from_slice(&self.nonce);
        frame(MessageTag::ClientHello, &out)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(payload);
        let version_len = decode_list_len(&mut decoder)?;
        let mut protocol_versions = Vec::with_capacity(version_len);
        for _ in 0..version_len {
            let version = decoder.u16()?;
            if protocol_versions
                .last()
                .is_some_and(|last| *last >= version)
            {
                return Err(DraError::MalformedMessage);
            }
            protocol_versions.push(version);
        }
        let rule_len = decode_list_len(&mut decoder)?;
        let mut rules = Vec::with_capacity(rule_len);
        for _ in 0..rule_len {
            let cap = RuleCapability {
                id: decoder.u16()?,
                version: decoder.u16()?,
            };
            if rules
                .last()
                .is_some_and(|last: &RuleCapability| *last >= cap)
            {
                return Err(DraError::MalformedMessage);
            }
            rules.push(cap);
        }
        let alg_len = decode_list_len(&mut decoder)?;
        let mut sig_algorithms = Vec::with_capacity(alg_len);
        for _ in 0..alg_len {
            let algorithm = SigAlgorithm::from_u8(decoder.u8()?)?;
            if sig_algorithms
                .last()
                .is_some_and(|last: &SigAlgorithm| *last >= algorithm)
            {
                return Err(DraError::MalformedMessage);
            }
            sig_algorithms.push(algorithm);
        }
        let nonce = decoder.fixed(32)?;
        let nonce: [u8; 32] = nonce.try_into().expect("fixed 32 bytes");
        decoder.finish()?;
        if protocol_versions.is_empty() || rules.is_empty() || sig_algorithms.is_empty() {
            return Err(DraError::MalformedMessage);
        }
        Ok(Self {
            capabilities: PeerCapabilities {
                protocol_versions,
                rules,
                sig_algorithms,
            },
            nonce,
        })
    }
}

impl ServerHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_u16(&mut out, self.protocol_version);
        encode_u16(&mut out, self.rule.id);
        encode_u16(&mut out, self.rule.version);
        out.push(self.sig_algorithm.as_u8());
        out.extend_from_slice(&self.nonce);
        frame(MessageTag::ServerHello, &out)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(payload);
        let protocol_version = decoder.u16()?;
        let rule = RuleCapability {
            id: decoder.u16()?,
            version: decoder.u16()?,
        };
        let sig_algorithm = SigAlgorithm::from_u8(decoder.u8()?)?;
        let nonce = decoder.fixed(32)?;
        let nonce: [u8; 32] = nonce.try_into().expect("fixed 32 bytes");
        decoder.finish()?;
        Ok(Self {
            protocol_version,
            rule,
            sig_algorithm,
            nonce,
        })
    }
}

impl Challenge {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_u16(&mut out, self.protocol_version);
        out.extend_from_slice(&self.nonce);
        encode_u64(&mut out, self.issued_at_unix);
        encode_u64(&mut out, self.expires_at_unix);
        encode_u16(&mut out, self.rule.id);
        encode_u16(&mut out, self.rule.version);
        out.push(self.mode.as_u8());
        match self.public_input {
            Some(x) => {
                out.push(1);
                encode_u64(&mut out, x);
            }
            None => out.push(0),
        }
        encode_bytes(&mut out, &self.params);
        encode_bytes(&mut out, &self.target);
        out.extend_from_slice(&self.commitment);
        frame(MessageTag::Challenge, &out)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(payload);
        let protocol_version = decoder.u16()?;
        let nonce = decoder.fixed(32)?.try_into().expect("fixed 32 bytes");
        let issued_at_unix = decoder.u64()?;
        let expires_at_unix = decoder.u64()?;
        let rule = RuleCapability {
            id: decoder.u16()?,
            version: decoder.u16()?,
        };
        let mode = RuleMode::from_u8(decoder.u8()?)?;
        let public_input = match decoder.u8()? {
            0 => {
                if mode == RuleMode::Evaluate {
                    return Err(DraError::MalformedMessage);
                }
                None
            }
            1 => {
                if mode == RuleMode::Solve {
                    return Err(DraError::MalformedMessage);
                }
                let x = decoder.u64()?;
                check_field(x)?;
                Some(x)
            }
            _ => return Err(DraError::MalformedMessage),
        };
        let params = decode_param_blob(&mut decoder)?.to_vec();
        let target = decode_param_blob(&mut decoder)?.to_vec();
        let commitment = decoder.fixed(32)?.try_into().expect("fixed 32 bytes");
        decoder.finish()?;
        Ok(Self {
            protocol_version,
            nonce,
            issued_at_unix,
            expires_at_unix,
            rule,
            mode,
            public_input,
            params,
            target,
            commitment,
        })
    }
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_u64(&mut out, self.witness);
        out.extend_from_slice(&self.signature);
        frame(MessageTag::Response, &out)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(payload);
        let witness = decoder.u64()?;
        check_field(witness)?;
        let signature = decoder.fixed(64)?.try_into().expect("fixed 64 bytes");
        decoder.finish()?;
        Ok(Self { witness, signature })
    }
}

impl Finish {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.signature);
        frame(MessageTag::Finish, &out)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, DraError> {
        let mut decoder = Decoder::new(payload);
        let signature = decoder.fixed(64)?.try_into().expect("fixed 64 bytes");
        decoder.finish()?;
        Ok(Self { signature })
    }
}

impl HandshakeMessage {
    pub fn tag(&self) -> MessageTag {
        match self {
            HandshakeMessage::ClientHello(_) => MessageTag::ClientHello,
            HandshakeMessage::ServerHello(_) => MessageTag::ServerHello,
            HandshakeMessage::Challenge(_) => MessageTag::Challenge,
            HandshakeMessage::Response(_) => MessageTag::Response,
            HandshakeMessage::Finish(_) => MessageTag::Finish,
        }
    }

    /// Canonical frame encoding of this message.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            HandshakeMessage::ClientHello(m) => m.encode(),
            HandshakeMessage::ServerHello(m) => m.encode(),
            HandshakeMessage::Challenge(m) => m.encode(),
            HandshakeMessage::Response(m) => m.encode(),
            HandshakeMessage::Finish(m) => m.encode(),
        }
    }

    /// Strict frame decoding: the whole input must be exactly one message.
    pub fn decode(bytes: &[u8]) -> Result<Self, DraError> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(DraError::MessageTooLarge);
        }
        let mut decoder = Decoder::new(bytes);
        let tag = MessageTag::from_u8(decoder.u8()?)?;
        let payload = decoder.bytes()?;
        decoder.finish()?;
        match tag {
            MessageTag::ClientHello => Ok(HandshakeMessage::ClientHello(
                ClientHello::decode_payload(payload)?,
            )),
            MessageTag::ServerHello => Ok(HandshakeMessage::ServerHello(
                ServerHello::decode_payload(payload)?,
            )),
            MessageTag::Challenge => Ok(HandshakeMessage::Challenge(Challenge::decode_payload(
                payload,
            )?)),
            MessageTag::Response => Ok(HandshakeMessage::Response(Response::decode_payload(
                payload,
            )?)),
            MessageTag::Finish => Ok(HandshakeMessage::Finish(Finish::decode_payload(payload)?)),
        }
    }
}

fn frame(tag: MessageTag, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(len <= u16::MAX as usize, "message payload exceeds u16");
    let mut out = Vec::with_capacity(3 + len);
    out.push(tag as u8);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The Ed25519 signature bytes of a `Response` or `Finish` message.
pub fn signature_from_bytes(bytes: &[u8; 64]) -> Signature {
    Signature::from_bytes(bytes)
}
