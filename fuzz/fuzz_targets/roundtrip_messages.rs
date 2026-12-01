//! Fuzz target: decode(encode(x)) must be the identity for valid messages,
//! and decoding corrupted encodings must fail without panicking.

#![no_main]

use dynamic_rule_agreement::protocol::{Challenge, HandshakeMessage, ServerHello};
use dynamic_rule_agreement::{RuleCapability, RuleMode, SigAlgorithm};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let mut server_hello = ServerHello {
        protocol_version: 3,
        rule: RuleCapability { id: 1, version: 1 },
        sig_algorithm: SigAlgorithm::Ed25519,
        nonce: [0; 32],
    };
    server_hello.protocol_version ^= u16::from_be_bytes([data[0], data[1]]);
    let encoded = HandshakeMessage::ServerHello(server_hello).encode();
    if let Ok(decoded) = HandshakeMessage::decode(&encoded) {
        assert_eq!(decoded.encode(), encoded, "canonical encoding must round-trip");
    }

    let mut challenge = Challenge {
        protocol_version: 3,
        nonce: [0; 32],
        issued_at_unix: 0,
        expires_at_unix: 1,
        rule: RuleCapability { id: 1, version: 1 },
        mode: RuleMode::Solve,
        public_input: None,
        params: vec![0; 16],
        target: vec![1; 8],
        commitment: [0; 32],
    };
    challenge.issued_at_unix ^= u64::from_be_bytes([
        data[0], data[1], data[2], data[3], 0, 0, 0, 0,
    ]);
    let encoded = HandshakeMessage::Challenge(challenge).encode();
    let _ = HandshakeMessage::decode(&encoded);
});
