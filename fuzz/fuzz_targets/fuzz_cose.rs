// SPDX-License-Identifier: MIT OR Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use sorane_trust::{C2paCertRole, SignatureValidation, parse_cose_sign1, verify_cose_sign1};

fuzz_target!(|data: &[u8]| {
    let _ = parse_cose_sign1(data);
    let _ = verify_cose_sign1(
        data,
        Some(b"fuzz-payload"),
        b"",
        SignatureValidation::default(),
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    );
});
