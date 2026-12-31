// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sorane_trust_artifacts::{
    age_crypto::{inspect_age_header, parse_age_recipient},
    inspect_artifact,
    openpgp_armor::{decode_ascii_armor, inspect_openpgp_message, parse_openpgp_packets},
    openpgp_sym::{is_openpgp_encrypted, password_envelope_version},
};

fuzz_target!(|data: &[u8]| {
    let _ = inspect_artifact(data);
    let _ = decode_ascii_armor(data);
    let _ = parse_openpgp_packets(data);
    let _ = inspect_openpgp_message(data);
    let _ = is_openpgp_encrypted(data);
    let _ = password_envelope_version(data);
    let _ = inspect_age_header(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_age_recipient(s);
    }
});
