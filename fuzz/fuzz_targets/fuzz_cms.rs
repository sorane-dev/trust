// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sorane_trust::{SignatureValidation, cms, verify_cades_detached};

fuzz_target!(|data: &[u8]| {
    let _ = cms::decode_signed_data(data, false);
    let _ = cms::decode_signed_data(data, true);
    let _ = verify_cades_detached(
        data,
        b"fuzz-payload",
        SignatureValidation::default(),
        None,
        None,
    );
});
