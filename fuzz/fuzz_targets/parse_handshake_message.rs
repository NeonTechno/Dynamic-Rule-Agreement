//! Fuzz target: arbitrary bytes must never panic the strict message decoder.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = dynamic_rule_agreement::protocol::HandshakeMessage::decode(data);
});
