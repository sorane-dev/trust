// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end cryptographic round-trip tests for Sans-IO signing envelopes and pre-flight
//! eligibility checks:
//! - CAdES Baseline B-B -> B-T -> B-LT -> B-LTA (`prepare_detached_cms`, `finalize_cades`,
//!   `upgrade_cms_to_cades_lt_lta`, `build_cades_ats_v3_hash_index`) -> `verify_cades_detached`
//! - Compact JAdES Baseline B (`prepare_compact_jades`, `finalize_der_ecdsa`) ->
//!   `verify_compact_jades_with_validator` & `verify_and_parse_jades_lote_with_validator`
//! - C2PA `COSE_Sign1` (`prepare_cose_sign1`, `build_sig_tst2_request`, `finalize_der_ecdsa`) ->
//!   `verify_cose_sign1` with `sigTst2`, `rVals`, `pad`, and `C2paCertRole::ClaimSigner`
//! - Pre-flight eligibility checks (`check_signing_preflight`) across eIDAS QES, C2PA Claim
//!   Signing, expired certificates, CA certificates, and weak algorithms.

#![cfg(feature = "verification")]

use p256::ecdsa::{DerSignature, Signature as P1363Signature, SigningKey, signature::Signer};
use sorane_trust::{
    AdditionalServiceInfo, C2paCertRole, CadesLevel, CadesLtvAttachments, CadesSignaturePolicy,
    CertificateQualification, CmsSignOptions, CoseAlgorithm, CoseSign1Options, CryptoPolicy,
    DigestAlgorithm, EtsiMainIndication, JadesAlgorithm, JadesSignOptions, PreparedCmsSignature,
    SignatureAlgorithm, SignatureCheck, SignatureQualification, SignatureValidation, SignerTrust,
    SigningPreflightInput, SigningTargetProfile, TrustListPool, TrustListSnapshot,
    TrustListVerificationMeta, TrustServiceRecord, VerifiedTrustList, VerifyOptions, base64_encode,
    build_cades_ats_v3_hash_index, check_signing_preflight, der_ecdsa_sig_to_p1363,
    load_c2pa_trust_lists_into_pool, parse_iso8601_utc_unix, prepare_compact_jades,
    prepare_cose_sign1, prepare_detached_cms, sha256_bytes, sign_compact_jades_with,
    sign_cose_sign1_with, upgrade_cms_to_cades_lt_lta, verify_and_parse_jades_lote_with_validator,
    verify_cades_detached, verify_compact_jades, verify_compact_jades_with_validator,
    verify_cose_sign1,
};

// --- Minimal DER test builders for real P-256 X.509 certs, CRLs, and RFC 3161 TSTs ---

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

fn ecdsa_sha256_alg() -> Vec<u8> {
    der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])])
}

fn p256_spki(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let alg = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
        der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    der_seq(&[alg, der_bit_string(point.as_bytes())])
}

fn der_ext(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut items = vec![der_oid(oid_bytes)];
    if critical {
        items.push(der_tlv(0x01, &[0xFF]));
    }
    items.push(der_tlv(0x04, value));
    der_seq(&items)
}

#[allow(clippy::too_many_arguments)]
fn build_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    not_before_utc: &str,
    not_after_utc: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    exts: Vec<Vec<u8>>,
) -> Vec<u8> {
    let validity = der_seq(&[
        der_tlv(0x17, not_before_utc.as_bytes()),
        der_tlv(0x17, not_after_utc.as_bytes()),
    ]);
    let mut tbs_items = vec![
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
        der_tlv(0x02, &[serial]),
        ecdsa_sha256_alg(),
        der_name(issuer_cn),
        validity,
        der_name(subject_cn),
        p256_spki(subject_key),
    ];
    if !exts.is_empty() {
        tbs_items.push(der_tlv(0xA3, &der_seq(&exts)));
    }
    let tbs = der_seq(&tbs_items);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, ecdsa_sha256_alg(), der_bit_string(sig.as_bytes())])
}

fn build_qc_statements_ext() -> Vec<u8> {
    // QcCompliance (0.4.0.1862.1.1) + QcSSCD (0.4.0.1862.1.4) + QcType::ESign (0.4.0.1862.1.6 -> 0.4.0.1862.1.6.1)
    let qc_compliance = der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x01])]);
    let qc_sscd = der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x04])]);
    let qc_type = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06]),
        der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06, 0x01])]),
    ]);
    let val = der_seq(&[qc_compliance, qc_sscd, qc_type]);
    der_ext(
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03],
        false,
        &val,
    )
}

const C2PA_ARC: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE8, 0x5E];

fn c2pa_oid(suffix: &[u8]) -> Vec<u8> {
    let mut body = C2PA_ARC.to_vec();
    body.extend_from_slice(suffix);
    der_oid(&body)
}

fn build_aia_cdp_exts() -> Vec<Vec<u8>> {
    let ocsp = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
        der_tlv(0x86, b"https://ocsp.example.test"),
    ]);
    let aia = der_ext(
        &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01],
        false,
        &der_seq(&[ocsp]),
    );
    let dp = der_seq(&[der_tlv(
        0xA0,
        &der_tlv(0xA0, &der_tlv(0x86, b"https://crl.example.test/ca.crl")),
    )]);
    let cdp = der_ext(&[0x55, 0x1D, 0x1F], false, &der_seq(&[dp]));
    vec![aia, cdp]
}

fn build_empty_crl(
    issuer_cn: &str,
    this_update: &str,
    next_update: &str,
    issuer_key: &SigningKey,
) -> Vec<u8> {
    let tbs = der_seq(&[
        der_tlv(0x02, &[0x01]), // v2
        ecdsa_sha256_alg(),
        der_name(issuer_cn),
        der_tlv(0x17, this_update.as_bytes()),
        der_tlv(0x17, next_update.as_bytes()),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, ecdsa_sha256_alg(), der_bit_string(sig.as_bytes())])
}

fn build_rfc3161_tst_token(
    message: &[u8],
    gen_time_generalized: &str,
    tsa_cert_der: &[u8],
    tsa_issuer_cn: &str,
    tsa_serial: u8,
    tsa_key: &SigningKey,
) -> Vec<u8> {
    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        vec![0x05, 0x00],
    ]);
    let msg_hash = sha256_bytes(message);
    let msg_imprint = der_seq(&[sha256_alg.clone(), der_tlv(0x04, &msg_hash)]);
    let tst_info = der_seq(&[
        der_tlv(0x02, &[0x01]),
        der_oid(&[0x2A, 0x03, 0x04, 0x01]), // policy 1.2.3.4.1
        msg_imprint,
        der_tlv(0x02, &[0x2A]),
        der_tlv(0x18, gen_time_generalized.as_bytes()),
    ]);

    let oid_tst_info = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
    ]);
    let encap = der_seq(&[
        oid_tst_info.clone(),
        der_tlv(0xA0, &der_tlv(0x04, &tst_info)),
    ]);

    let tst_digest = sha256_bytes(&tst_info);
    let cert_hash = sha256_bytes(tsa_cert_der);
    let ess_cert_v2 = der_seq(&[der_tlv(0x04, &cert_hash)]);
    let signing_cert_v2 = der_seq(&[der_seq(&[ess_cert_v2])]);

    let attr_ct = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]),
        der_set(&[oid_tst_info]),
    ]);
    let attr_md = der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]),
        der_set(&[der_tlv(0x04, &tst_digest)]),
    ]);
    let attr_sc = der_seq(&[
        der_oid(&[
            0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
        ]),
        der_set(&[signing_cert_v2]),
    ]);
    let mut attrs = vec![attr_ct, attr_md, attr_sc];
    attrs.sort();
    let signed_attrs_set = der_set(&attrs);
    let sig: DerSignature = tsa_key.sign(&signed_attrs_set);
    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xA0;

    let sid = der_seq(&[der_name(tsa_issuer_cn), der_tlv(0x02, &[tsa_serial])]);
    let signer_info = der_seq(&[
        der_tlv(0x02, &[0x01]),
        sid,
        sha256_alg.clone(),
        signed_attrs_implicit,
        ecdsa_sha256_alg(),
        der_tlv(0x04, sig.as_bytes()),
    ]);
    let signed_data = der_seq(&[
        der_tlv(0x02, &[0x03]),
        der_set(&[sha256_alg]),
        encap,
        der_tlv(0xA0, tsa_cert_der),
        der_set(&[signer_info]),
    ]);
    der_seq(&[
        der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]),
        der_tlv(0xA0, &signed_data),
    ])
}

#[test]
fn cades_baseline_bb_to_lta_two_phase_and_upgrade_roundtrip() {
    let ca_key = SigningKey::from_bytes((&[0x11u8; 32]).into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes((&[0x22u8; 32]).into()).expect("leaf key");
    let tsa_key = SigningKey::from_bytes((&[0x33u8; 32]).into()).expect("tsa key");

    let ca_exts = vec![
        der_ext(
            &[0x55, 0x1D, 0x13],
            true,
            &der_seq(&[der_tlv(0x01, &[0xFF])]),
        ),
        der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])), // keyCertSign | cRLSign
    ];
    let ca_cert = build_cert(
        1,
        "Test EU QTSP CA",
        "Test EU QTSP CA",
        "250101000000Z",
        "300101000000Z",
        &ca_key,
        &ca_key,
        ca_exts,
    );

    let mut leaf_exts = vec![
        der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x06, 0xC0])), // digitalSignature | contentCommitment
        der_ext(
            &[0x55, 0x1D, 0x25],
            false,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24])]), // id-kp-documentSigning
        ),
        build_qc_statements_ext(),
    ];
    leaf_exts.extend(build_aia_cdp_exts());
    let leaf_cert = build_cert(
        2,
        "Test EU QTSP CA",
        "Alice QES Signer",
        "260101000000Z",
        "280101000000Z",
        &leaf_key,
        &ca_key,
        leaf_exts,
    );

    let tsa_exts = vec![
        der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
        der_ext(
            &[0x55, 0x1D, 0x25],
            true,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]), // timeStamping
        ),
    ];
    let tsa_cert = build_cert(
        3,
        "Test EU QTSP CA",
        "Test EU QTST TSA",
        "260101000000Z",
        "280101000000Z",
        &tsa_key,
        &ca_key,
        tsa_exts,
    );

    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("eval time");
    let crl_der = build_empty_crl("Test EU QTSP CA", "260601000000Z", "260602000000Z", &ca_key);

    // Build EU TrustListPool with CA/QC + TSA/QTST.
    let mut pool = TrustListPool::new();
    let mut snap = TrustListSnapshot::default();
    snap.tsl_version = Some("6".into());
    snap.territory = Some("DE".into());
    snap.tsl_type = Some(sorane_trust::ETSI_TSL_TYPE_EU_GENERIC.into());
    snap.sequence_number = Some(1);
    snap.issue_date = Some("2026-01-01T00:00:00Z".into());
    snap.next_update = Some("2027-01-01T00:00:00Z".into());

    let mut qca_rec = TrustServiceRecord::new(
        "Test EU QTSP",
        "QES CA",
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2025-01-01T00:00:00Z".into()),
        vec![ca_cert.clone()],
    );
    qca_rec
        .extensions
        .additional_service_information
        .push(AdditionalServiceInfo::ForESignatures);
    snap.services.push(qca_rec);
    snap.services.push(TrustServiceRecord::new(
        "Test EU QTSP",
        "QTST",
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2025-01-01T00:00:00Z".into()),
        vec![ca_cert.clone()],
    ));
    let vtl = VerifiedTrustList::from_verified_signature(
        snap,
        TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            verified_at_unix: eval_time,
            signer_cert_sha256: None,
            source_url: None,
        },
    )
    .expect("vtl");
    pool.insert_or_update(vtl).expect("insert");

    // 1. Pre-flight check BEFORE invoking the signer.
    let mut preflight_in = SigningPreflightInput::new(
        &leaf_cert,
        SigningTargetProfile::EidasQualifiedSignature,
        eval_time,
    );
    preflight_in.signature_algorithm = Some(SignatureAlgorithm::EcdsaSha256.policy_identifier());
    preflight_in.digest_algorithm = Some(DigestAlgorithm::Sha256.oid_str());
    preflight_in.trust_pool = Some(&pool);
    preflight_in.crls_der = std::slice::from_ref(&crl_der);
    let preflight = check_signing_preflight(&preflight_in).expect("preflight");
    assert!(preflight.ready, "preflight errors: {:?}", preflight.errors);
    let qual = preflight.qualification.as_ref().expect("qualification");
    assert_eq!(qual.qualification, CertificateQualification::QcForESig);
    assert!(qual.qscd.is_qscd());

    // 2. Two-phase CAdES-B-B creation with mimeType & sigPolicyId.
    let content = b"European Union qualified contract payload";
    let mut opts = CmsSignOptions::new(DigestAlgorithm::Sha256, SignatureAlgorithm::EcdsaSha256);
    opts.signing_time_unix_seconds = Some(eval_time);
    opts.content_mime_type = Some("application/pdf".into());
    opts.signature_policy = Some(CadesSignaturePolicy {
        policy_oid: "1.2.3.4.5.6".into(),
        hash_algorithm: DigestAlgorithm::Sha256,
        hash_value: sha256_bytes(b"policy-doc").to_vec(),
    });
    let prepared = prepare_detached_cms(content, &leaf_cert, &[], &opts).expect("prepare");
    let raw_sig: DerSignature = leaf_key.sign(prepared.signed_attrs_der());
    let cms_bb = prepared
        .clone()
        .finalize(raw_sig.as_bytes(), None)
        .expect("finalize B-B");

    let verify_opts =
        VerifyOptions::from_trust_list_pool(&pool, eval_time).with_jp_public_preset(false);
    let (signer_v, tsa_v) = verify_opts.build_validators().expect("validators");
    let rep_bb = verify_cades_detached(
        &cms_bb,
        content,
        SignatureValidation {
            signer: signer_v.as_ref(),
            tsa: tsa_v.as_ref(),
        },
        Some(&pool),
        None,
    );
    assert_eq!(rep_bb.integrity, SignatureCheck::Match);
    assert_eq!(rep_bb.level, CadesLevel::BaselineB);
    assert_eq!(
        rep_bb.signed_attributes.content_mime_type.as_deref(),
        Some("application/pdf")
    );
    assert_eq!(
        rep_bb.signed_attributes.signature_policy_oid.as_deref(),
        Some("1.2.3.4.5.6")
    );

    // 3. Build signature-time-stamp + ATSHashIndexV3 + archive-time-stamp-v3, then upgrade B-B -> B-LTA in place!
    let ts_req = PreparedCmsSignature::build_signature_timestamp_req(
        DigestAlgorithm::Sha256,
        raw_sig.as_bytes(),
    )
    .expect("ts req");
    assert_eq!(ts_req[0], 0x30);
    let sig_tst = build_rfc3161_tst_token(
        raw_sig.as_bytes(),
        "20260601120000Z",
        &tsa_cert,
        "Test EU QTSP CA",
        3,
        &tsa_key,
    );
    let ats_index = build_cades_ats_v3_hash_index(
        DigestAlgorithm::Sha256,
        &[leaf_cert.clone(), ca_cert.clone()],
        std::slice::from_ref(&crl_der),
        &[],
    )
    .expect("ats hash index");
    let ats_tok = build_rfc3161_tst_token(
        &ats_index,
        "20260601120500Z",
        &tsa_cert,
        "Test EU QTSP CA",
        3,
        &tsa_key,
    );

    let ltv = CadesLtvAttachments {
        extra_certificates_der: vec![tsa_cert.clone()],
        crls_der: vec![crl_der.clone()],
        ocsp_responses_der: Vec::new(),
        archive_timestamp_tokens_der: vec![ats_tok.clone()],
        include_legacy_ltv_unsigned_attrs: false,
    };

    // Upgrade existing B-B bytes without re-signing.
    let cms_lta_upgraded =
        upgrade_cms_to_cades_lt_lta(&cms_bb, Some(&sig_tst), &ltv).expect("upgrade to B-LTA");
    let rep_lta = verify_cades_detached(
        &cms_lta_upgraded,
        content,
        SignatureValidation {
            signer: signer_v.as_ref(),
            tsa: tsa_v.as_ref(),
        },
        Some(&pool),
        None,
    );
    assert_eq!(rep_lta.integrity, SignatureCheck::Match);
    assert_eq!(rep_lta.signer_trust, SignerTrust::PathValidated);
    assert_eq!(rep_lta.level, CadesLevel::BaselineLta);
    assert_eq!(rep_lta.archive_timestamp_count, 1);
    assert_eq!(rep_lta.embedded_ltv_counts.1, 1); // 1 embedded CRL
    let eidas = rep_lta.eidas.as_ref().expect("eidas report");
    assert_eq!(eidas.main_indication, EtsiMainIndication::TotalPassed);
    assert_eq!(eidas.signature_qualification, SignatureQualification::Qes);

    // Also verify single-shot finalize_cades produces an identical BaselineLta verification outcome.
    let cms_lta_direct = prepared
        .finalize_cades(raw_sig.as_bytes(), Some(&sig_tst), Some(&ltv))
        .expect("finalize_cades");
    let rep_direct = verify_cades_detached(
        &cms_lta_direct,
        content,
        SignatureValidation {
            signer: signer_v.as_ref(),
            tsa: tsa_v.as_ref(),
        },
        Some(&pool),
        None,
    );
    assert_eq!(rep_direct.level, CadesLevel::BaselineLta);
    assert_eq!(
        rep_direct.eidas.as_ref().map(|e| e.signature_qualification),
        Some(SignatureQualification::Qes)
    );
}

#[test]
fn jades_baseline_b_two_phase_and_lote_roundtrip() {
    let ca_key = SigningKey::from_bytes((&[0x41u8; 32]).into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes((&[0x42u8; 32]).into()).expect("leaf key");

    let ca_cert = build_cert(
        10,
        "LoTE Root CA",
        "LoTE Root CA",
        "250101000000Z",
        "300101000000Z",
        &ca_key,
        &ca_key,
        vec![
            der_ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ],
    );
    let leaf_cert = build_cert(
        11,
        "LoTE Root CA",
        "EU LoTE Signer",
        "260101000000Z",
        "280101000000Z",
        &leaf_key,
        &ca_key,
        vec![
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x06, 0xC0])),
            der_ext(
                &[0x55, 0x1D, 0x25],
                false,
                &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24])]),
            ),
        ],
    );

    let lote_json = br#"{
      "ListAndSchemeInformation": {
        "LoTEVersionIdentifier": 1,
        "LoTESequenceNumber": 7,
        "SchemeTerritory": "EU",
        "ListIssueDateTime": "2026-06-01T00:00:00Z",
        "NextUpdate": "2027-06-01T00:00:00Z"
      },
      "TrustedEntitiesList": []
    }"#;

    let signing_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("time");
    let mut opts = JadesSignOptions::new(JadesAlgorithm::Es256);
    opts.cty = Some("application/json".into());
    opts.signing_time_unix = Some(signing_time);

    // 1. Two-phase signing simulating an external KMS returning ASN.1 DER ECDSA.
    let prepared = prepare_compact_jades(lote_json, &leaf_cert, &[], &opts).expect("prepare jades");
    let der_sig: DerSignature = leaf_key.sign(prepared.signing_input_bytes());
    let compact = prepared
        .finalize_der_ecdsa(der_sig.as_bytes())
        .expect("finalize der ecdsa");

    // Verify against pinned cert.
    let pinned = verify_compact_jades(&compact, std::slice::from_ref(&leaf_cert)).expect("pinned");
    assert_eq!(pinned.payload, lote_json);
    assert_eq!(pinned.header.sig_t.as_deref(), Some("2026-06-01T12:00:00Z"));

    // Verify x5c PKI chain + parse LoTE in one shot!
    let verify_opts = VerifyOptions::default()
        .with_jp_public_preset(false)
        .with_trust_anchors(vec![ca_cert])
        .with_verification_time(signing_time);
    let (signer_v, _) = verify_opts.build_validators().expect("validators");
    let validator = signer_v.expect("validator");

    let path_res = verify_compact_jades_with_validator(&compact, &validator, None, None)
        .expect("jades path verify");
    assert!(path_res.certificate_path.meets_trust_requirements());

    let (verified_lote, verified_path) =
        verify_and_parse_jades_lote_with_validator(&compact, &validator, None)
            .expect("verify & parse lote");
    assert_eq!(verified_lote.snapshot().territory.as_deref(), Some("EU"));
    assert_eq!(verified_lote.snapshot().sequence_number, Some(7));
    assert!(verified_path.meets_trust_requirements());

    // 2. Synchronous closure helper with native IEEE P1363 signature.
    let compact_p1363 = sign_compact_jades_with(lote_json, &leaf_cert, &[], &opts, |tbs| {
        let sig: P1363Signature = leaf_key.sign(tbs);
        Ok(sig.to_bytes().to_vec())
    })
    .expect("sign_compact_jades_with");
    verify_compact_jades_with_validator(&compact_p1363, &validator, None, None)
        .expect("verify closure-signed jades");
}

#[test]
fn c2pa_cose_sign1_two_phase_sig_tst2_rvals_and_preflight_roundtrip() {
    let ca_key = SigningKey::from_bytes((&[0x51u8; 32]).into()).expect("ca key");
    let leaf_key = SigningKey::from_bytes((&[0x52u8; 32]).into()).expect("leaf key");
    let tsa_key = SigningKey::from_bytes((&[0x53u8; 32]).into()).expect("tsa key");

    let ca_cert = build_cert(
        20,
        "C2PA Test Root CA",
        "C2PA Test Root CA",
        "250101000000Z",
        "300101000000Z",
        &ca_key,
        &ca_key,
        vec![
            der_ext(
                &[0x55, 0x1D, 0x13],
                true,
                &der_seq(&[der_tlv(0x01, &[0xFF])]),
            ),
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x01, 0x06])),
        ],
    );

    let mut leaf_exts = vec![
        der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])), // digitalSignature
        der_ext(
            &[0x55, 0x1D, 0x25],
            false,
            &der_seq(&[c2pa_oid(&[0x02, 0x01])]), // c2pa-kp-claimSigning
        ),
        der_ext(
            &[0x55, 0x1D, 0x20],
            false,
            &der_seq(&[der_seq(&[c2pa_oid(&[0x01, 0x01])])]), // C2PA Cert Policy
        ),
        der_ext(
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE8, 0x5E, 0x03],
            false,
            &c2pa_oid(&[0x03, 0x14]),
        ), // Assurance Level 2
        der_ext(
            &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xE8, 0x5E, 0x04],
            false,
            &der_tlv(0x0C, b"CPL-2026-0001"),
        ),
    ];
    leaf_exts.extend(build_aia_cdp_exts());
    let leaf_cert = build_cert(
        21,
        "C2PA Test Root CA",
        "Sorane C2PA Claim Signer",
        "260101000000Z",
        "280101000000Z",
        &leaf_key,
        &ca_key,
        leaf_exts,
    );

    let tsa_cert = build_cert(
        22,
        "C2PA Test Root CA",
        "C2PA Test TSA",
        "260101000000Z",
        "280101000000Z",
        &tsa_key,
        &ca_key,
        vec![
            der_ext(&[0x55, 0x1D, 0x0F], true, &der_tlv(0x03, &[0x07, 0x80])),
            der_ext(
                &[0x55, 0x1D, 0x25],
                true,
                &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
            ),
        ],
    );

    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("time");
    let crl_der = build_empty_crl(
        "C2PA Test Root CA",
        "260601000000Z",
        "260602000000Z",
        &ca_key,
    );

    let pem = der_to_pem(&ca_cert);
    let mut pool = TrustListPool::new();
    load_c2pa_trust_lists_into_pool(
        &mut pool,
        pem.as_bytes(),
        Some(pem.as_bytes()),
        eval_time,
        None,
    )
    .expect("load c2pa trust lists");

    // 1. Pre-flight checks: valid C2PA cert passes; expired / weak hash / CA cert fail.
    let mut preflight_ok = SigningPreflightInput::new(
        &leaf_cert,
        SigningTargetProfile::C2paClaimSigning,
        eval_time,
    );
    preflight_ok.signature_algorithm = Some(CoseAlgorithm::Es256.as_str());
    preflight_ok.trust_pool = Some(&pool);
    preflight_ok.crls_der = std::slice::from_ref(&crl_der);
    let rep_ok = check_signing_preflight(&preflight_ok).expect("preflight c2pa");
    assert!(rep_ok.ready, "unexpected errors: {:?}", rep_ok.errors);
    assert!(rep_ok.c2pa_profile.as_ref().is_some_and(|p| p.compliant));

    // Expired timestamp must fail pre-flight.
    let expired_time = parse_iso8601_utc_unix("2029-01-01T00:00:00Z").expect("expired");
    let rep_exp = check_signing_preflight(&SigningPreflightInput::new(
        &leaf_cert,
        SigningTargetProfile::C2paClaimSigning,
        expired_time,
    ))
    .expect("preflight expired");
    assert!(!rep_exp.ready);
    assert!(rep_exp.errors.iter().any(|e| e.contains("expired")));

    // Weak hash SHA-1 must fail CryptoPolicy pre-flight.
    let mut weak_in = SigningPreflightInput::new(
        &leaf_cert,
        SigningTargetProfile::C2paClaimSigning,
        eval_time,
    );
    weak_in.digest_algorithm = Some("SHA-1");
    let policy = CryptoPolicy::default();
    weak_in.crypto_policy = Some(&policy);
    let rep_weak = check_signing_preflight(&weak_in).expect("preflight weak");
    assert!(!rep_weak.ready);
    assert!(!rep_weak.crypto_suitability.acceptable);

    // CA certificate must be rejected as an end-entity signer.
    let rep_ca = check_signing_preflight(&SigningPreflightInput::new(
        &ca_cert,
        SigningTargetProfile::DocumentSigning,
        eval_time,
    ))
    .expect("preflight ca");
    assert!(!rep_ca.ready);
    assert!(rep_ca.errors.iter().any(|e| e.contains("cA=TRUE")));

    // 2. Two-phase C2PA COSE_Sign1 signing with DER->P1363, sigTst2, rVals, and pad.
    let claim_cbor = b"c2pa-v2-claim-cbor-payload";
    let mut cose_opts = CoseSign1Options::new(CoseAlgorithm::Es256);
    cose_opts.stapled_crls = vec![crl_der.clone()];
    cose_opts.pad_size = Some(32);

    let prepared =
        prepare_cose_sign1(claim_cbor, &leaf_cert, &[], &cose_opts).expect("prepare cose");
    let der_sig: DerSignature = leaf_key.sign(prepared.tbs_bytes());
    let p1363_sig = der_ecdsa_sig_to_p1363(der_sig.as_bytes(), 32).expect("der to p1363");

    // Build C2PA v2 sigTst2 TimeStampReq & issue RFC 3161 TST over CounterSignature TBS.
    let tst2_req = prepared
        .build_sig_tst2_request(DigestAlgorithm::Sha256, &p1363_sig)
        .expect("sigTst2 req");
    assert_eq!(tst2_req[0], 0x30);
    let countersign_tbs = prepared.countersign_tbs(&p1363_sig);
    let tst2_der = build_rfc3161_tst_token(
        &countersign_tbs,
        "20260601120000Z",
        &tsa_cert,
        "C2PA Test Root CA",
        22,
        &tsa_key,
    );

    let cose_bytes = prepared
        .finalize_der_ecdsa(der_sig.as_bytes(), std::slice::from_ref(&tst2_der))
        .expect("finalize cose");

    // Verify with verify_cose_sign1 + C2PA trust pool + C2paCertRole::ClaimSigner!
    let verify_opts = VerifyOptions::from_trust_list_pool(&pool, eval_time)
        .with_jp_public_preset(false)
        .with_c2pa_defaults();
    let (signer_v, tsa_v) = verify_opts.build_validators().expect("validators");
    let report = verify_cose_sign1(
        &cose_bytes,
        Some(claim_cbor),
        b"",
        SignatureValidation {
            signer: signer_v.as_ref(),
            tsa: tsa_v.as_ref(),
        },
        Some(C2paCertRole::ClaimSigner),
        Some(&pool),
        None,
    )
    .expect("verify cose_sign1");

    assert_eq!(report.integrity, SignatureCheck::Match);
    assert_eq!(report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(report.algorithm, CoseAlgorithm::Es256);
    assert_eq!(report.stapled_revocation_counts, (0, 1));
    assert_eq!(report.timestamps.len(), 1);
    assert_eq!(report.timestamps[0].check, SignatureCheck::Match);
    assert!(report.c2pa_profile.as_ref().is_some_and(|p| p.compliant));

    // Also test synchronous sign_cose_sign1_with helper (attached payload mode).
    let mut attached_opts = CoseSign1Options::new(CoseAlgorithm::Es256);
    attached_opts.detached_payload = false;
    let cose_attached =
        sign_cose_sign1_with(claim_cbor, &leaf_cert, &[], &attached_opts, &[], |tbs| {
            let sig: P1363Signature = leaf_key.sign(tbs);
            Ok(sig.to_bytes().to_vec())
        })
        .expect("sign_cose_sign1_with");
    let attached_report = verify_cose_sign1(
        &cose_attached,
        None,
        b"",
        SignatureValidation {
            signer: signer_v.as_ref(),
            tsa: None,
        },
        Some(C2paCertRole::ClaimSigner),
        None,
        None,
    )
    .expect("verify attached cose_sign1");
    assert_eq!(attached_report.integrity, SignatureCheck::Match);
    assert_eq!(attached_report.signer_trust, SignerTrust::PathValidated);
}
