// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sorane_trust::{parse_compact_jades, parse_lote_json, verify_compact_jades};

fuzz_target!(|data: &[u8]| {
    let _ = parse_lote_json(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_compact_jades(text);
        let _ = verify_compact_jades(text, &[vec![0x30, 0x00]]);
    }
});
