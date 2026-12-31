// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end cryptographic integration tests for C2PA Content Credentials trust-list
//! ingestion (PEM & ETSI TS 119 602 LoTE JSON), `c2pa-kp-claimSigning` EKU policy,
//! C2PA certificate profile inspection, and zero-dependency RFC 9052 `COSE_Sign1`
//! verification with `x5chain`, `sigTst2`/`sigTst` RFC 3161 timestamps, and `rVals`
//! revocation stapling.

#![cfg(feature = "verification")]

use p256::ecdsa::{DerSignature, Signature as P1363Signature, SigningKey, signature::Signer};
use sorane_trust::{
    C2paAssuranceLevel, C2paCertRole, CoseAlgorithm, SignatureCheck, SignatureValidation,
    SignerTrust, SigningEkuPolicy, TrustListPool, TrustServiceCategory, TrustServiceState,
    VerifyOptions, base64_encode, build_c2pa_countersign_tbs, build_cose_sign1_tbs,
    inspect_c2pa_cert_profile, load_c2pa_trust_lists_into_pool, parse_c2pa_trust_list_json,
    parse_cose_sign1, parse_iso8601_utc_unix,
    pki::{CertificatePathStatus, RevocationStatus},
    sha256_bytes, verify_cose_sign1,
};

// --- Minimal DER + CBOR test builders for real P-256 C2PA certs, CRLs, RFC 3161 & COSE_Sign1 ---

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    der_tlv(0x06, content)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_name(cn: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, cn.as_bytes()),
    ])])])
}

fn der_to_pem(der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

// Encoded OID bytes for C2PA private enterprise arc 1.3.6.1.4.1.62558.*
// 62558 = 0xF45E -> base-128 VLQ: (0x03 | 0x80) = 0x83, (0x68 | 0x80) = 0xE8, 0x5E
const C2PA_ARC: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE8, 0x5E];

fn c2pa_oid(suffix: &[u8]) -> Vec<u8> {
    let mut body = C2PA_ARC.to_vec();
    body.extend_from_slice(suffix);
    der_oid(&body)
}

fn build_aia_cdp_exts() -> Vec<Vec<u8>> {
    let ocsp = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
        der_tlv(0x86, b"https://ocsp.c2pa.example"),
    ]);
    let aia = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]),
        der_tlv(0x04, &der_seq(&[ocsp])),
    ]);
    let dp = der_seq(&[der_tlv(
        0xA0,
        &der_tlv(0xA0, &der_tlv(0x86, b"https://crl.c2pa.example/ca.crl")),
    )]);
    let cdp = der_seq(&[der_oid(&[0x55, 0x1D, 0x1F]), der_tlv(0x04, &der_seq(&[dp]))]);
    vec![aia, cdp]
}

fn build_c2pa_full_claim_signer_exts() -> Vec<Vec<u8>> {
    // EKU: c2pa-kp-claimSigning (1.3.6.1.4.1.62558.2.1)
    let eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x04, &der_seq(&[c2pa_oid(&[0x02, 0x01])])),
    ]);
    // CertificatePolicies: 1.3.6.1.4.1.62558.1.1
    let policies = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x20]),
        der_tlv(0x04, &der_seq(&[der_seq(&[c2pa_oid(&[0x01, 0x01])])])),
    ]);
    // Assurance Level extension: 1.3.6.1.4.1.62558.3 = OID(1.3.6.1.4.1.62558.3.20)
    let assurance = der_seq(&[c2pa_oid(&[0x03]), der_tlv(0x04, &c2pa_oid(&[0x03, 0x14]))]);
    // CPL Record ID extension: 1.3.6.1.4.1.62558.4 = UTF8String("CPL-2026-00042")
    let cpl = der_seq(&[
        c2pa_oid(&[0x04]),
        der_tlv(0x04, &der_tlv(0x0C, b"CPL-2026-00042")),
    ]);
    let mut exts = vec![eku, policies, assurance, cpl];
    exts.extend(build_aia_cdp_exts());
    exts
}

#[allow(clippy::too_many_arguments)]
fn issue_p256_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    is_ca: bool,
    extra_exts: Vec<Vec<u8>>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let ec_alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let pub_point = subject_key.verifying_key().to_sec1_point(false);
    let spki = der_seq(&[ec_alg, der_bit_string(pub_point.as_bytes())]);

    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xFF])])
    } else {
        der_seq(&[])
    };
    let ext_bc = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &bc_val),
    ]);
    let ku_bits = if is_ca {
        vec![0x01, 0x06] // keyCertSign + cRLSign
    } else {
        vec![0x07, 0x80] // digitalSignature
    };
    let ext_ku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &der_tlv(0x03, &ku_bits)),
    ]);

    let mut exts = vec![ext_bc, ext_ku];
    exts.extend(extra_exts);

    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[serial]),
        sig_alg.clone(),
        der_name(issuer_cn),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"301231235959Z"),
        ]),
        der_name(subject_cn),
        spki,
        der_tlv(0xA3, &der_seq(&exts)),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn build_empty_p256_crl(issuer_cn: &str, issuer_key: &SigningKey) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let tbs = der_seq(&[
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        der_name(issuer_cn),
        der_tlv(0x17, b"260601080000Z"),
        der_tlv(0x17, b"260608080000Z"),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn build_rfc3161_token(
    stamped_bytes: &[u8],
    tsa_cert: &[u8],
    tsa_key: &SigningKey,
    tsa_issuer_cn: &str,
    tsa_serial: u8,
) -> Vec<u8> {
    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        der_tlv(0x05, &[]),
    ]);
    let digest = sha256_bytes(stamped_bytes);
    let tst_info = der_seq(&[
        der_tlv(0x02, &[1]),
        der_oid(&[0x2A, 0x03, 0x04, 0x01]),
        der_seq(&[sha256_alg.clone(), der_tlv(0x04, &digest)]),
        der_tlv(0x02, &[77]),
        der_tlv(0x18, b"20260601100000Z"),
    ]);

    let oid_signed_data = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
    let oid_tst_info = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
    ]);
    let oid_content_type = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]);
    let oid_message_digest = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]);
    let oid_signing_cert_v2 = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
    ]);
    let ecdsa_sha256_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);

    let attr_ct = der_seq(&[
        oid_content_type,
        der_set(std::slice::from_ref(&oid_tst_info)),
    ]);
    let attr_md = der_seq(&[
        oid_message_digest,
        der_set(&[der_tlv(0x04, &sha256_bytes(&tst_info))]),
    ]);
    let cert_hash = sha256_bytes(tsa_cert);
    let scv2 = der_seq(&[der_seq(&[der_seq(&[der_tlv(0x04, &cert_hash)])])]);
    let attr_scv2 = der_seq(&[oid_signing_cert_v2, der_set(&[scv2])]);

    let mut attr_list = vec![attr_ct, attr_md, attr_scv2];
    attr_list.sort();
    let signed_attrs_set = der_set(&attr_list);
    let sig: DerSignature = tsa_key.sign(&signed_attrs_set);

    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xA0;

    let sid = der_seq(&[der_name(tsa_issuer_cn), der_tlv(0x02, &[tsa_serial])]);
    let signer_info = der_seq(&[
        der_tlv(0x02, &[1]),
        sid,
        sha256_alg.clone(),
        signed_attrs_implicit,
        ecdsa_sha256_alg,
        der_tlv(0x04, sig.as_bytes()),
    ]);

    let encap = der_seq(&[oid_tst_info, der_tlv(0xA0, &der_tlv(0x04, &tst_info))]);
    let signed_data = der_seq(&[
        der_tlv(0x02, &[3]),
        der_set(&[sha256_alg]),
        encap,
        der_tlv(0xA0, tsa_cert),
        der_set(&[signer_info]),
    ]);
    der_seq(&[oid_signed_data, der_tlv(0xA0, &signed_data)])
}

// --- Tiny CBOR encoding helpers for test COSE_Sign1 construction ---

fn cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    }
}

fn cbor_bstr(bytes: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn cbor_tstr(s: &str, out: &mut Vec<u8>) {
    cbor_head(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn cbor_neg_int(v: i64, out: &mut Vec<u8>) {
    assert!(v < 0);
    cbor_head(1, (-1 - v) as u64, out);
}

#[test]
fn c2pa_trust_list_pem_json_loading_profile_and_eku_enforcement() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let root_key = SigningKey::from_bytes(&[0x71u8; 32].into()).expect("root");
    let signer_key = SigningKey::from_bytes(&[0x72u8; 32].into()).expect("signer");
    let tsa_root_key = SigningKey::from_bytes(&[0x73u8; 32].into()).expect("tsa root");
    let tsa_key = SigningKey::from_bytes(&[0x74u8; 32].into()).expect("tsa");

    let root_cert = issue_p256_cert(
        1,
        "C2PA Test Root CA",
        "C2PA Test Root CA",
        &root_key,
        &root_key,
        true,
        vec![],
    );
    let tsa_root_cert = issue_p256_cert(
        2,
        "C2PA Test TSA Root CA",
        "C2PA Test TSA Root CA",
        &tsa_root_key,
        &tsa_root_key,
        true,
        vec![],
    );

    // Compliant C2PA Claim Signer cert (c2pa-kp-claimSigning + policy + AL2 + CPL + AIA/CDP)
    let good_signer = issue_p256_cert(
        3,
        "C2PA Test Root CA",
        "Sorane Camera Product",
        &signer_key,
        &root_key,
        false,
        build_c2pa_full_claim_signer_exts(),
    );

    // Non-compliant #1: includes anyExtendedKeyUsage alongside c2pa-kp-claimSigning
    let any_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[c2pa_oid(&[0x02, 0x01]), der_oid(&[0x55, 0x1D, 0x25, 0x00])]),
        ),
    ]);
    let bad_any_eku_signer = issue_p256_cert(
        4,
        "C2PA Test Root CA",
        "Bad AnyEKU Signer",
        &signer_key,
        &root_key,
        false,
        vec![any_eku],
    );

    // Non-compliant #2: only id-kp-documentSigning (missing c2pa-kp-claimSigning)
    let doc_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24])]),
        ),
    ]);
    let doc_only_signer = issue_p256_cert(
        5,
        "C2PA Test Root CA",
        "DocSigning Only Signer",
        &signer_key,
        &root_key,
        false,
        vec![doc_eku],
    );

    // Compliant C2PA TSA cert
    let tsa_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
        ),
    ]);
    let tsa_cert = issue_p256_cert(
        6,
        "C2PA Test TSA Root CA",
        "C2PA Test TSU",
        &tsa_key,
        &tsa_root_key,
        false,
        vec![tsa_eku],
    );

    // 1. Inspect C2PA certificate profiles
    let ok_profile =
        inspect_c2pa_cert_profile(&good_signer, C2paCertRole::ClaimSigner).expect("profile");
    assert!(ok_profile.compliant, "findings: {:?}", ok_profile.findings);
    assert!(ok_profile.advisories.is_empty());
    assert!(ok_profile.has_c2pa_claim_signing_eku);
    assert!(ok_profile.has_c2pa_certificate_policy);
    assert_eq!(ok_profile.assurance_level, Some(C2paAssuranceLevel::Level2));
    assert_eq!(ok_profile.cpl_record_id.as_deref(), Some("CPL-2026-00042"));

    let any_profile = inspect_c2pa_cert_profile(&bad_any_eku_signer, C2paCertRole::ClaimSigner)
        .expect("any eku profile");
    assert!(!any_profile.compliant);
    assert!(
        any_profile
            .findings
            .iter()
            .any(|f| f.contains("anyExtendedKeyUsage"))
    );

    let tsa_profile =
        inspect_c2pa_cert_profile(&tsa_cert, C2paCertRole::TimestampAuthority).expect("tsa");
    assert!(tsa_profile.compliant);

    let cawg_profile =
        inspect_c2pa_cert_profile(&doc_only_signer, C2paCertRole::CawgIdentitySigner)
            .expect("cawg");
    assert!(cawg_profile.compliant);

    // 2. Load PEM C2PA Trust List + PEM C2PA TSA Trust List into TrustListPool
    let claim_pem = der_to_pem(&root_cert);
    let tsa_pem = der_to_pem(&tsa_root_cert);
    let mut pool = TrustListPool::new();
    load_c2pa_trust_lists_into_pool(
        &mut pool,
        claim_pem.as_bytes(),
        Some(tsa_pem.as_bytes()),
        eval_time,
        None,
    )
    .expect("load C2PA PEM lists");

    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time).with_c2pa_defaults();
    assert_eq!(opts.eku_policy, SigningEkuPolicy::C2paClaimSigning);
    let (signer_val, tsa_val) = opts.build_validators().expect("validators");
    let signer_val = signer_val.expect("signer validator");
    assert!(tsa_val.is_some());

    // Compliant C2PA signer validates; anyExtendedKeyUsage and documentSigning-only are rejected!
    assert_eq!(
        signer_val.validate_signer(&good_signer, &[]).status,
        CertificatePathStatus::Validated
    );
    assert_eq!(
        signer_val.validate_signer(&bad_any_eku_signer, &[]).status,
        CertificatePathStatus::Rejected
    );
    assert_eq!(
        signer_val.validate_signer(&doc_only_signer, &[]).status,
        CertificatePathStatus::Rejected
    );

    // 3. Parse ETSI TS 119 602 LoTE JSON C2PA-TRUST-LIST.json (trusted vs untrusted entries)
    let c2pa_json = serde_json::json!({
        "ListAndSchemeInformation": {
            "LoTEVersionIdentifier": 1,
            "LoTESequenceNumber": 3,
            "LoTEType": "http://c2pa.org/lote/C2PATrustList",
            "SchemeOperatorName": [{"lang": "en", "value": "C2PA"}],
            "ListIssueDateTime": "2026-08-05T00:00:00Z",
            "NextUpdate": "2027-08-05T00:00:00Z"
        },
        "TrustedEntitiesList": [
            {
                "TrustedEntityInformation": {"TEName": [{"lang": "en", "value": "Trusted C2PA CA"}]},
                "TrustedEntityServices": [{
                    "ServiceInformation": {
                        "ServiceName": [{"lang": "en", "value": "C2PA Claim Signing CA"}],
                        "ServiceTypeIdentifier": "http://c2pa.org/svctype/c2pa-claim-signing",
                        "ServiceStatus": "trusted",
                        "ServiceDigitalIdentity": {"X509Certificates": [{"val": base64_encode(&root_cert)}]}
                    }
                }]
            },
            {
                "TrustedEntityInformation": {"TEName": [{"lang": "en", "value": "Revoked C2PA CA"}]},
                "TrustedEntityServices": [{
                    "ServiceInformation": {
                        "ServiceName": [{"lang": "en", "value": "Old CA"}],
                        "ServiceTypeIdentifier": "http://c2pa.org/svctype/c2pa-claim-signing",
                        "ServiceStatus": "untrusted",
                        "ServiceDigitalIdentity": {"X509Certificates": [{"val": base64_encode(&tsa_root_cert)}]}
                    }
                }]
            }
        ]
    });
    let snap = parse_c2pa_trust_list_json(&serde_json::to_vec(&c2pa_json).expect("json"), false)
        .expect("parse C2PA JSON");
    assert_eq!(snap.services.len(), 2);
    assert_eq!(
        snap.services[0].category,
        TrustServiceCategory::C2paClaimSigningCa
    );
    assert_eq!(snap.services[0].state, TrustServiceState::Listed);
    assert_eq!(snap.services[1].state, TrustServiceState::Withdrawn);
    assert_eq!(snap.active_ca_ders(), vec![root_cert]);
}

#[test]
fn c2pa_cose_sign1_es256_detached_sigtst2_rvals_and_tamper_e2e() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let root_key = SigningKey::from_bytes(&[0x81u8; 32].into()).expect("root");
    let inter_key = SigningKey::from_bytes(&[0x82u8; 32].into()).expect("inter");
    let leaf_key = SigningKey::from_bytes(&[0x83u8; 32].into()).expect("leaf");
    let tsa_root_key = SigningKey::from_bytes(&[0x84u8; 32].into()).expect("tsa root");
    let tsa_key = SigningKey::from_bytes(&[0x85u8; 32].into()).expect("tsa");

    let root_cert = issue_p256_cert(
        1,
        "C2PA Production Root",
        "C2PA Production Root",
        &root_key,
        &root_key,
        true,
        vec![],
    );
    let inter_cert = issue_p256_cert(
        2,
        "C2PA Production Root",
        "C2PA Issuing CA",
        &inter_key,
        &root_key,
        true,
        vec![],
    );
    let leaf_cert = issue_p256_cert(
        3,
        "C2PA Issuing CA",
        "Sorane C2PA Generator",
        &leaf_key,
        &inter_key,
        false,
        build_c2pa_full_claim_signer_exts(),
    );
    let tsa_root_cert = issue_p256_cert(
        4,
        "C2PA TSA Root",
        "C2PA TSA Root",
        &tsa_root_key,
        &tsa_root_key,
        true,
        vec![],
    );
    let tsa_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
        ),
    ]);
    let tsa_cert = issue_p256_cert(
        5,
        "C2PA TSA Root",
        "C2PA TSA Unit",
        &tsa_key,
        &tsa_root_key,
        false,
        vec![tsa_eku],
    );

    // Load C2PA PEM trust lists into pool
    let mut pool = TrustListPool::new();
    load_c2pa_trust_lists_into_pool(
        &mut pool,
        der_to_pem(&root_cert).as_bytes(),
        Some(der_to_pem(&tsa_root_cert).as_bytes()),
        eval_time,
        None,
    )
    .expect("load C2PA trust lists");

    // Build protected header map: { 1: -7 (ES256), 33: [leaf_cert, inter_cert] }
    let mut protected_map = Vec::new();
    cbor_head(5, 2, &mut protected_map);
    cbor_head(0, 1, &mut protected_map);
    cbor_neg_int(-7, &mut protected_map);
    cbor_head(0, 33, &mut protected_map);
    cbor_head(4, 2, &mut protected_map);
    cbor_bstr(&leaf_cert, &mut protected_map);
    cbor_bstr(&inter_cert, &mut protected_map);

    // Detached C2PA claim payload signed via RFC 9052 Sig_structure
    let claim_payload = b"detached-c2pa-claim-v2-cbor-bytes";
    let sig_structure = build_cose_sign1_tbs(&protected_map, b"", claim_payload);
    let raw_sig: P1363Signature = leaf_key.sign(&sig_structure);
    let raw_sig_bytes = raw_sig.to_bytes();

    // C2PA v2 `sigTst2`: RFC 3161 timestamp over 4-element CounterSignature structure
    let countersign_tbs = build_c2pa_countersign_tbs(&protected_map, b"", &raw_sig_bytes);
    let sig_tst2_der =
        build_rfc3161_token(&countersign_tbs, &tsa_cert, &tsa_key, "C2PA TSA Root", 5);

    // Stapled CRLs for both leaf (from Issuing CA) and intermediate (from Root CA) inside `rVals.crlVals`
    let inter_crl = build_empty_p256_crl("C2PA Issuing CA", &inter_key);
    let root_crl = build_empty_p256_crl("C2PA Production Root", &root_key);

    // Build unprotected header map:
    // { "sigTst2": { "tstTokens": [ { "val": sig_tst2_der } ] }, "rVals": { "crlVals": [inter_crl, root_crl] } }
    let mut unprotected_map = Vec::new();
    cbor_head(5, 2, &mut unprotected_map);
    cbor_tstr("sigTst2", &mut unprotected_map);
    cbor_head(5, 1, &mut unprotected_map);
    cbor_tstr("tstTokens", &mut unprotected_map);
    cbor_head(4, 1, &mut unprotected_map);
    cbor_head(5, 1, &mut unprotected_map);
    cbor_tstr("val", &mut unprotected_map);
    cbor_bstr(&sig_tst2_der, &mut unprotected_map);
    cbor_tstr("rVals", &mut unprotected_map);
    cbor_head(5, 1, &mut unprotected_map);
    cbor_tstr("crlVals", &mut unprotected_map);
    cbor_head(4, 2, &mut unprotected_map);
    cbor_bstr(&inter_crl, &mut unprotected_map);
    cbor_bstr(&root_crl, &mut unprotected_map);

    // Assemble CBOR Tag 18 COSE_Sign1: Tag(18, [protected_bstr, unprotected_map, null, sig_bstr])
    let mut cose_bytes = Vec::new();
    cbor_head(6, 18, &mut cose_bytes);
    cbor_head(4, 4, &mut cose_bytes);
    cbor_bstr(&protected_map, &mut cose_bytes);
    cose_bytes.extend_from_slice(&unprotected_map);
    cose_bytes.push(0xF6); // null (detached payload)
    cbor_bstr(&raw_sig_bytes, &mut cose_bytes);

    // Structural parse check
    let parsed = parse_cose_sign1(&cose_bytes).expect("parse COSE_Sign1");
    assert_eq!(parsed.algorithm, CoseAlgorithm::Es256);
    assert_eq!(parsed.x5chain_ders.len(), 2);
    assert_eq!(parsed.sig_tst2_tokens.len(), 1);
    assert_eq!(parsed.stapled_crls.len(), 2);

    // Full cryptographic + C2PA EKU + TSA + stapled CRL revocation verification!
    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time)
        .with_c2pa_defaults()
        .with_require_revocation(true);
    let (signer_val, tsa_val) = opts.build_validators().expect("validators");
    let validation = SignatureValidation {
        signer: signer_val.as_ref(),
        tsa: tsa_val.as_ref(),
    };

    let report = verify_cose_sign1(
        &cose_bytes,
        Some(claim_payload),
        b"",
        validation,
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    )
    .expect("verify COSE_Sign1");
    assert_eq!(report.integrity, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(report.algorithm, CoseAlgorithm::Es256);
    assert_eq!(report.stapled_revocation_counts, (0, 2));
    assert_eq!(report.timestamps.len(), 1);
    assert_eq!(report.timestamps[0].check, SignatureCheck::Match);
    assert_eq!(
        report.timestamps[0]
            .certificate_path
            .as_ref()
            .expect("tsa path")
            .status,
        CertificatePathStatus::Validated
    );
    let cert_path = report.certificate_path.as_ref().expect("signer path");
    assert_eq!(cert_path.status, CertificatePathStatus::Validated);
    assert_eq!(cert_path.chain.len(), 3);
    assert_eq!(cert_path.revocation, RevocationStatus::Good);
    let profile = report.c2pa_profile.as_ref().expect("C2PA profile");
    assert!(profile.compliant);
    assert_eq!(profile.assurance_level, Some(C2paAssuranceLevel::Level2));
    assert_eq!(profile.cpl_record_id.as_deref(), Some("CPL-2026-00042"));

    // Tampered claim payload must fail cryptographic verification with Mismatch.
    let tampered = verify_cose_sign1(
        &cose_bytes,
        Some(b"tampered-claim-bytes"),
        b"",
        validation,
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    )
    .expect("tampered verify returns Mismatch report");
    assert_eq!(tampered.integrity, SignatureCheck::Mismatch);
    assert_eq!(tampered.signer_trust, SignerTrust::NotEvaluated);
}

#[test]
fn c2pa_cose_sigtst_rejects_raw_payload_timestamp_fallback() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let root_key = SigningKey::from_bytes(&[0x91u8; 32].into()).expect("root");
    let leaf_key = SigningKey::from_bytes(&[0x92u8; 32].into()).expect("leaf");
    let tsa_root_key = SigningKey::from_bytes(&[0x93u8; 32].into()).expect("tsa root");
    let tsa_key = SigningKey::from_bytes(&[0x94u8; 32].into()).expect("tsa");

    let root_cert = issue_p256_cert(
        1,
        "C2PA SigTst Root",
        "C2PA SigTst Root",
        &root_key,
        &root_key,
        true,
        vec![],
    );
    let leaf_cert = issue_p256_cert(
        2,
        "C2PA SigTst Root",
        "C2PA SigTst Leaf",
        &leaf_key,
        &root_key,
        false,
        build_c2pa_full_claim_signer_exts(),
    );
    let tsa_root_cert = issue_p256_cert(
        3,
        "C2PA SigTst TSA Root",
        "C2PA SigTst TSA Root",
        &tsa_root_key,
        &tsa_root_key,
        true,
        vec![],
    );
    let tsa_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
        ),
    ]);
    let tsa_cert = issue_p256_cert(
        4,
        "C2PA SigTst TSA Root",
        "C2PA SigTst TSU",
        &tsa_key,
        &tsa_root_key,
        false,
        vec![tsa_eku],
    );

    let mut pool = TrustListPool::new();
    load_c2pa_trust_lists_into_pool(
        &mut pool,
        der_to_pem(&root_cert).as_bytes(),
        Some(der_to_pem(&tsa_root_cert).as_bytes()),
        eval_time,
        None,
    )
    .expect("load lists");

    let mut protected_map = Vec::new();
    cbor_head(5, 2, &mut protected_map);
    cbor_head(0, 1, &mut protected_map);
    cbor_neg_int(-7, &mut protected_map);
    cbor_head(0, 33, &mut protected_map);
    cbor_bstr(&leaf_cert, &mut protected_map);

    let claim_payload = b"raw-claim-payload-bytes";
    let sig_structure = build_cose_sign1_tbs(&protected_map, b"", claim_payload);
    let raw_sig: P1363Signature = leaf_key.sign(&sig_structure);
    let raw_sig_bytes = raw_sig.to_bytes();

    let tsa_crl = build_empty_p256_crl("C2PA SigTst TSA Root", &tsa_root_key);
    let build_cose_with_sigtst = |tst_der: &[u8]| -> Vec<u8> {
        let mut unprot = Vec::new();
        cbor_head(5, 2, &mut unprot);
        cbor_tstr("sigTst", &mut unprot);
        cbor_head(5, 1, &mut unprot);
        cbor_tstr("tstTokens", &mut unprot);
        cbor_head(4, 1, &mut unprot);
        cbor_head(5, 1, &mut unprot);
        cbor_tstr("val", &mut unprot);
        cbor_bstr(tst_der, &mut unprot);
        cbor_tstr("rVals", &mut unprot);
        cbor_head(5, 1, &mut unprot);
        cbor_tstr("crlVals", &mut unprot);
        cbor_head(4, 1, &mut unprot);
        cbor_bstr(&tsa_crl, &mut unprot);

        let mut cose = Vec::new();
        cbor_head(6, 18, &mut cose);
        cbor_head(4, 4, &mut cose);
        cbor_bstr(&protected_map, &mut cose);
        cose.extend_from_slice(&unprot);
        cose.push(0xF6);
        cbor_bstr(&raw_sig_bytes, &mut cose);
        cose
    };

    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time).with_c2pa_defaults();
    let (signer_val, tsa_val) = opts.build_validators().expect("validators");
    let validation = SignatureValidation {
        signer: signer_val.as_ref(),
        tsa: tsa_val.as_ref(),
    };

    // 1. A sigTst timestamping only the raw payload (not Sig_structure) MUST fail with Mismatch
    //    and MUST NOT yield a trusted PoE interval.
    let payload_only_tst = build_rfc3161_token(
        claim_payload,
        &tsa_cert,
        &tsa_key,
        "C2PA SigTst TSA Root",
        4,
    );
    let rep_payload = verify_cose_sign1(
        &build_cose_with_sigtst(&payload_only_tst),
        Some(claim_payload),
        b"",
        validation,
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    )
    .expect("verify");
    assert_eq!(rep_payload.integrity, SignatureCheck::Match);
    assert_eq!(rep_payload.timestamps.len(), 1);
    assert_eq!(rep_payload.timestamps[0].check, SignatureCheck::Mismatch);
    assert!(rep_payload.timestamps[0].trusted_interval().is_none());
    assert!(rep_payload.historical_certificate_path.is_none());

    // 2. A sigTst timestamping Sig_structure verifies as Match.
    let sig_struct_tst = build_rfc3161_token(
        &sig_structure,
        &tsa_cert,
        &tsa_key,
        "C2PA SigTst TSA Root",
        4,
    );
    let rep_sig_struct = verify_cose_sign1(
        &build_cose_with_sigtst(&sig_struct_tst),
        Some(claim_payload),
        b"",
        validation,
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    )
    .expect("verify");
    assert_eq!(rep_sig_struct.timestamps[0].check, SignatureCheck::Match);
    assert!(rep_sig_struct.timestamps[0].trusted_interval().is_some());
}
