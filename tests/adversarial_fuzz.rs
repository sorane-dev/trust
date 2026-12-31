// SPDX-License-Identifier: MIT OR Apache-2.0
//! Deterministic adversarial fuzz-regression tests for `sorane-trust` parsers.

use sorane_trust::{
    cose::parse_cose_sign1,
    jades::parse_compact_jades,
    lote::parse_lote_json,
    x509::{
        parse_authority_access_from_der, parse_qc_statements_from_der, parse_x509_base64,
        parse_x509_der,
    },
};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

fn exercise_parsers(buf: &[u8]) {
    let _ = parse_x509_der(buf);
    let _ = parse_qc_statements_from_der(buf);
    let _ = parse_authority_access_from_der(buf);
    let _ = parse_cose_sign1(buf);
    let _ = parse_lote_json(buf);
    let text = String::from_utf8_lossy(buf);
    let _ = parse_x509_base64(&text);
    let _ = parse_compact_jades(&text);
}

#[test]
fn parsers_survive_structured_malformed_inputs_without_panic() {
    let crafted: &[&[u8]] = &[
        b"",
        b"\x30",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x80\x02\x01\x00\x00\x00",
        b"\xd2\x84\x40\xa0\x40\x40",
        b"\xd2\x98\xff\xff\xff\xff",
        b"eyJhbGciOiJFUzI1NiJ9..AAAA",
        b"...",
        b"{\"trustServiceProviders\":[[[[[[[[[[",
        b"{\"version\":99999999999999999999999999}",
        b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----",
    ];
    for sample in crafted {
        exercise_parsers(sample);
    }
}

#[test]
fn parsers_survive_deterministic_random_fuzz_corpus() {
    let mut rng = XorShift64(0x5041_5253_4552_2026);
    for i in 0..500 {
        let len = (i * 17) % 1024;
        let mut buf = rng.bytes(len);
        if i % 3 == 0 && len >= 2 {
            // Force DER SEQUENCE or CBOR tag 18 prefix to exercise deeper parser states.
            buf[0] = if i % 6 == 0 { 0x30 } else { 0xd2 };
        }
        exercise_parsers(&buf);
    }
}
