//! Fuzz target: arbitrary parameter blobs must never panic family decoders.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for rule_id in 1..=6_u16 {
        let _ = dynamic_rule_agreement::RuleParams::decode(rule_id, data);
        let _ = dynamic_rule_agreement::Target::decode(rule_id, data);
    }
});
