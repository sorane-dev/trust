// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic adversarial fuzz-regression tests for `sorane-trust-artifacts`.

#![cfg(feature = "age")]

use sorane_trust_artifacts::age_crypto::{
    decrypt_age, inspect_age_header, is_age_encrypted, parse_age_recipient,
};

#[test]
fn age_parsers_survive_malformed_and_random_inputs_without_panic() {
    let samples: &[&[u8]] = &[
        b"",
        b"age-encryption.org/v1\n",
        b"age-encryption.org/v1\n-> X25519 AAAA\n---\n",
        b"age-encryption.org/v1\n-> mlkem768x25519 AAAA\n-> X25519 BBBB\n---\n",
        b"age-encryption.org/v1\n-> scrypt AAAA 9999999\n---\n",
    ];
    for s in samples {
        let _ = is_age_encrypted(s);
        let _ = inspect_age_header(s);
        let _ = decrypt_age(
            s,
            "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
        );
    }

    for r in [
        "",
        "age1",
        "age1invalid!",
        "ssh-ed25519 AAAA",
        "mlkem768x25519",
    ] {
        let _ = parse_age_recipient(r);
    }

    let mut state: u64 = 0x4147_455f_4655_5a5a;
    for i in 0..200 {
        let len = (i * 13) % 512;
        let mut buf: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xff) as u8
            })
            .collect();
        if i % 3 == 0 {
            let mut v = b"age-encryption.org/v1\n".to_vec();
            v.extend(buf);
            buf = v;
        }
        let _ = is_age_encrypted(&buf);
        let _ = inspect_age_header(&buf);
        let _ = decrypt_age(&buf, "invalid-secret");
    }
}
