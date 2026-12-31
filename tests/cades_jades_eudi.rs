// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end cryptographic integration tests for:
//! - `VerifyOptions::from_trust_list_pool` / `with_eidas_defaults`
//! - CAdES Baseline B-B / B-T / B-LT / B-LTA detached verification (`ETSI EN 319 122-1`)
//! - Compact JAdES `x5c` PKI chain verification (`verify_compact_jades_with_validator` &
//!   `verify_and_parse_jades_lote_with_validator`)
//! - EUDI Wallet `ETSI TS 119 412-6` certificate profile inspection, `TrustListPool` LoTE
//!   JWK `kid` / SKI / category resolution, and SHA-256 pinning verification.

#![cfg(feature = "verification")]

use p256::ecdsa::{DerSignature, Signature as P1363Signature, SigningKey, signature::Signer};
use sorane_trust::{
    AdditionalServiceInfo, CadesLevel, CmsSignOptions, CmsSigner, CryptoPolicy, DigestAlgorithm,
    ETSI_TSL_TYPE_EU_GENERIC, EtsiMainIndication, EudiCertRole, PinningEntry, SignatureAlgorithm,
    SignatureCheck, SignatureQualification, SignerTrust, SigningEkuPolicy, TimestampQualification,
    TrustListPool, TrustListSnapshot, TrustListVerificationMeta, TrustServiceCategory,
    TrustServiceRecord, TrustServiceState, VerifiedTrustList, VerifyOptions, base64_encode,
    encode_base64url, inspect_eudi_wallet_cert_profile, parse_iso8601_utc_unix,
    pki::{
        CertificatePathStatus, CertificateValidationOptions, CertificateValidator, RevocationStatus,
    },
    sha256_bytes, sha256_hex, sign_detached_cms, verify_and_parse_jades_lote_with_validator,
    verify_cades_detached, verify_compact_jades_with_validator, verify_pinned_der_entries,
};

// --- Minimal DER test builders for real P-256 X.509 v3 certificates, CRLs, CMS & RFC 3161 ---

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

fn der_name(cn: &str, org_id: Option<&str>) -> Vec<u8> {
    let mut rdns = vec![der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]), // CN = 2.5.4.3
        der_tlv(0x0C, cn.as_bytes()),
    ])])];
    if let Some(id) = org_id {
        rdns.push(der_set(&[der_seq(&[
            der_oid(&[0x55, 0x04, 0x61]), // organizationIdentifier = 2.5.4.97
            der_tlv(0x0C, id.as_bytes()),
        ])]));
    }
    der_seq(&rdns)
}

fn build_qc_statements_ext(include_qscd: bool, qc_type_leaf: u8) -> Vec<u8> {
    let stmt_compliance = der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x01])]);
    let stmt_type = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06]),
        der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06, qc_type_leaf])]),
    ]);
    let mut stmts = vec![stmt_compliance, stmt_type];
    if include_qscd {
        stmts.push(der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x04])]));
    }
    der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03]),
        der_tlv(0x04, &der_seq(&stmts)),
    ])
}

fn build_aia_and_cdp_exts() -> Vec<Vec<u8>> {
    let ocsp_desc = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]),
        der_tlv(0x86, b"https://ocsp.example.eu"),
    ]);
    let ca_desc = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02]),
        der_tlv(0x86, b"https://ca.example.eu/issuer.cer"),
    ]);
    let aia = der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]),
        der_tlv(0x04, &der_seq(&[ocsp_desc, ca_desc])),
    ]);
    let dp = der_seq(&[der_tlv(
        0xA0,
        &der_tlv(0xA0, &der_tlv(0x86, b"https://crl.example.eu/qca.crl")),
    )]);
    let cdp = der_seq(&[der_oid(&[0x55, 0x1D, 0x1F]), der_tlv(0x04, &der_seq(&[dp]))]);
    vec![aia, cdp]
}

#[allow(clippy::too_many_arguments)]
fn issue_p256_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_org_id: Option<&str>,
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
        vec![0x06, 0xC0] // digitalSignature + contentCommitment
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
        der_name(issuer_cn, None),
        der_seq(&[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"301231235959Z"),
        ]),
        der_name(subject_cn, subject_org_id),
        spki,
        der_tlv(0xA3, &der_seq(&exts)),
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes())])
}

fn build_empty_p256_crl(issuer_cn: &str, issuer_key: &SigningKey) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    // RFC 5280 TBSCertList (version v2 = 1, fresh thisUpdate within 24h of 2026-06-01T12:00:00Z)
    let tbs = der_seq(&[
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        der_name(issuer_cn, None),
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
        der_tlv(0x02, &[42]),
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

    let sid = der_seq(&[der_name(tsa_issuer_cn, None), der_tlv(0x02, &[tsa_serial])]);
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

/// Build a real detached CAdES CMS `SignedData` with signed attributes
/// (`contentType`, `messageDigest`, `signingTime`, `signing-certificate-v2`,
/// `CMSAlgorithmProtection`, `sigPolicyId`, `etsi-mime-type`) plus caller-supplied
/// unsigned attributes and `SignedData.crls`. Returns `(cms_der, raw_signature_value)`.
#[allow(clippy::too_many_arguments)]
fn build_cades_detached_cms(
    content: &[u8],
    signer_cert: &[u8],
    signer_key: &SigningKey,
    issuer_cn: &str,
    serial: u8,
    unsigned_attrs: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
) -> (Vec<u8>, Vec<u8>) {
    let oid_signed_data = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
    let oid_data = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01]);
    let oid_content_type = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]);
    let oid_message_digest = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]);
    let oid_signing_time = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05]);
    let oid_signing_cert_v2 = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
    ]);
    let oid_alg_prot = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x34]);
    let oid_sig_policy_id = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0F,
    ]);
    let oid_mime_type = der_oid(&[0x04, 0x00, 0x8D, 0x45, 0x02, 0x01]);

    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        der_tlv(0x05, &[]),
    ]);
    let ecdsa_sha256_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);

    let attr_ct = der_seq(&[oid_content_type, der_set(std::slice::from_ref(&oid_data))]);
    let attr_md = der_seq(&[
        oid_message_digest,
        der_set(&[der_tlv(0x04, &sha256_bytes(content))]),
    ]);
    let attr_st = der_seq(&[
        oid_signing_time,
        der_set(&[der_tlv(0x17, b"260601093000Z")]),
    ]);
    let cert_hash = sha256_bytes(signer_cert);
    let scv2 = der_seq(&[der_seq(&[der_seq(&[der_tlv(0x04, &cert_hash)])])]);
    let attr_scv2 = der_seq(&[oid_signing_cert_v2, der_set(&[scv2])]);

    // RFC 6211 CMSAlgorithmProtection: SEQUENCE { digestAlgorithm, [1] IMPLICIT signatureAlgorithm }
    let mut sig_alg_tagged = ecdsa_sha256_alg.clone();
    sig_alg_tagged[0] = 0xA1;
    let alg_prot = der_seq(&[sha256_alg.clone(), sig_alg_tagged]);
    let attr_ap = der_seq(&[oid_alg_prot, der_set(&[alg_prot])]);

    // sigPolicyId: SEQUENCE { sigPolicyId OID(1.2.3.4.5), sigPolicyHash ... }
    let sig_pol = der_seq(&[der_oid(&[0x2A, 0x03, 0x04, 0x05])]);
    let attr_pol = der_seq(&[oid_sig_policy_id, der_set(&[sig_pol])]);
    let attr_mime = der_seq(&[oid_mime_type, der_set(&[der_tlv(0x0C, b"application/pdf")])]);

    let mut attr_list = vec![
        attr_ct, attr_md, attr_st, attr_scv2, attr_ap, attr_pol, attr_mime,
    ];
    attr_list.sort();
    let signed_attrs_set = der_set(&attr_list);
    let sig: DerSignature = signer_key.sign(&signed_attrs_set);
    let raw_sig = sig.as_bytes().to_vec();

    let mut signed_attrs_implicit = signed_attrs_set;
    signed_attrs_implicit[0] = 0xA0;

    let sid = der_seq(&[der_name(issuer_cn, None), der_tlv(0x02, &[serial])]);
    let mut si_fields = vec![
        der_tlv(0x02, &[1]),
        sid,
        sha256_alg.clone(),
        signed_attrs_implicit,
        ecdsa_sha256_alg,
        der_tlv(0x04, &raw_sig),
    ];
    if !unsigned_attrs.is_empty() {
        let mut sorted_unsigned = unsigned_attrs;
        sorted_unsigned.sort();
        let mut unsigned_set = der_set(&sorted_unsigned);
        unsigned_set[0] = 0xA1; // [1] IMPLICIT UnsignedAttributes
        si_fields.push(unsigned_set);
    }
    let signer_info = der_seq(&si_fields);

    let encap = der_seq(&[oid_data]);
    let mut sd_fields = vec![
        der_tlv(0x02, &[1]),
        der_set(&[sha256_alg]),
        encap,
        der_tlv(0xA0, signer_cert),
    ];
    if !crls.is_empty() {
        let mut crl_body = Vec::new();
        for crl in &crls {
            crl_body.extend_from_slice(crl);
        }
        sd_fields.push(der_tlv(0xA1, &crl_body));
    }
    sd_fields.push(der_set(&[signer_info]));
    let signed_data = der_seq(&sd_fields);
    let cms_der = der_seq(&[oid_signed_data, der_tlv(0xA0, &signed_data)]);
    (cms_der, raw_sig)
}

struct TestP256CmsSigner {
    key: SigningKey,
    cert: Vec<u8>,
}

impl CmsSigner for TestP256CmsSigner {
    fn certificate_der(&self) -> &[u8] {
        &self.cert
    }
    fn digest_algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Sha256
    }
    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::EcdsaSha256
    }
    fn sign_signed_attrs(
        &self,
        signed_attrs_der: &[u8],
    ) -> Result<Vec<u8>, sorane_trust::TrustError> {
        let sig: DerSignature = self.key.sign(signed_attrs_der);
        Ok(sig.as_bytes().to_vec())
    }
}

fn build_eidas_pool(eval_time: u64, qca_cert: &[u8], tsa_cert: &[u8]) -> TrustListPool {
    let mut snap = TrustListSnapshot::default();
    snap.tsl_version = Some("6".into());
    snap.sequence_number = Some(100);
    snap.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
    snap.territory = Some("DE".into());
    snap.issue_date = Some("2026-05-01T00:00:00Z".into());
    snap.next_update = Some("2026-11-01T00:00:00Z".into());

    let mut qca_rec = TrustServiceRecord::new(
        "Example German QTSP",
        "Qualified eSig CA",
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2024-01-01T00:00:00Z".into()),
        vec![qca_cert.to_vec()],
    );
    qca_rec
        .extensions
        .additional_service_information
        .push(AdditionalServiceInfo::ForESignatures);
    snap.services.push(qca_rec);

    snap.services.push(TrustServiceRecord::new(
        "Example German QTSP",
        "Qualified TSA",
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2024-01-01T00:00:00Z".into()),
        vec![tsa_cert.to_vec()],
    ));

    let vtl = VerifiedTrustList::from_verified_signature(
        snap,
        TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: None,
            verified_at_unix: eval_time,
            source_url: None,
        },
    )
    .expect("verified trust list");
    let mut pool = TrustListPool::new();
    pool.insert_or_update(vtl).expect("insert pool");
    pool
}

#[test]
fn verify_options_from_trust_list_pool_builds_eidas_signer_and_tsa_validators() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let qca_key = SigningKey::from_bytes(&[0x11u8; 32].into()).expect("qca");
    let signer_key = SigningKey::from_bytes(&[0x12u8; 32].into()).expect("signer");
    let tsa_key = SigningKey::from_bytes(&[0x13u8; 32].into()).expect("tsa");

    let qca_cert = issue_p256_cert(
        1,
        "DE QCA Root",
        "DE QCA Root",
        None,
        &qca_key,
        &qca_key,
        true,
        vec![],
    );
    // Real EU QES certs often carry emailProtection EKU rather than id-kp-documentSigning.
    let email_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04])]),
        ),
    ]);
    let signer_cert = issue_p256_cert(
        2,
        "DE QCA Root",
        "Erika Mustermann",
        Some("VATDE-111222333"),
        &signer_key,
        &qca_key,
        false,
        vec![email_eku, build_qc_statements_ext(true, 1)],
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
        3,
        "DE Direct QTST",
        "DE Direct QTST",
        None,
        &tsa_key,
        &tsa_key,
        false,
        vec![tsa_eku],
    );

    let pool = build_eidas_pool(eval_time, &qca_cert, &tsa_cert);
    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time);
    assert_eq!(opts.eku_policy, SigningEkuPolicy::EidasQualified);
    assert!(opts.allow_end_entity_trust_anchors);
    assert_eq!(opts.revocation_freshness_max_age_seconds, Some(86_400));

    let (signer_val, tsa_val) = opts.build_validators().expect("build validators");
    let signer_val = signer_val.expect("signer validator");
    let tsa_val = tsa_val.expect("tsa validator");

    let signer_report = signer_val.validate_signer(&signer_cert, &[]);
    assert_eq!(signer_report.status, CertificatePathStatus::Validated);
    assert_eq!(
        signer_report.matched_anchor_sha256.as_deref(),
        Some(sha256_hex(&qca_cert).as_str())
    );

    let tst_token =
        build_rfc3161_token(b"hello timestamp", &tsa_cert, &tsa_key, "DE Direct QTST", 3);
    let ts_evidence = sorane_trust::timestamp::verify_timestamp_token(
        &tst_token,
        b"hello timestamp",
        Some(&tsa_val),
    );
    assert_eq!(ts_evidence.check, SignatureCheck::Match);
    let tsa_report = ts_evidence.certificate_path.as_ref().expect("tsa path");
    assert_eq!(tsa_report.status, CertificatePathStatus::Validated);
    assert!(tsa_report.direct_trust_anchor);
}

#[test]
fn cades_baseline_bb_bt_blt_blta_real_p256_e2e_and_tamper_rejection() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let qca_key = SigningKey::from_bytes(&[0x21u8; 32].into()).expect("qca");
    let signer_key = SigningKey::from_bytes(&[0x22u8; 32].into()).expect("signer");
    let tsa_key = SigningKey::from_bytes(&[0x23u8; 32].into()).expect("tsa");

    let qca_cert = issue_p256_cert(
        1,
        "DE CAdES QCA",
        "DE CAdES QCA",
        None,
        &qca_key,
        &qca_key,
        true,
        vec![],
    );
    let signer_cert = issue_p256_cert(
        2,
        "DE CAdES QCA",
        "CAdES QES Signer",
        Some("NTRDE-HRB99999"),
        &signer_key,
        &qca_key,
        false,
        vec![build_qc_statements_ext(true, 1)],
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
        3,
        "DE CAdES QTST",
        "DE CAdES QTST",
        None,
        &tsa_key,
        &tsa_key,
        false,
        vec![tsa_eku],
    );

    let pool = build_eidas_pool(eval_time, &qca_cert, &tsa_cert);
    let payload = b"ETSI EN 319 122-1 detached CAdES payload";
    let crypto_policy = CryptoPolicy::default();

    // 1. CAdES-B-B produced directly by sorane_trust::sign_detached_cms
    let cms_signer = TestP256CmsSigner {
        key: signer_key.clone(),
        cert: signer_cert.clone(),
    };
    let mut sign_opts =
        CmsSignOptions::new(DigestAlgorithm::Sha256, SignatureAlgorithm::EcdsaSha256);
    sign_opts.signing_time_unix_seconds = Some(eval_time - 3600);
    let bb_cms = sign_detached_cms(payload, &cms_signer, &sign_opts, None).expect("sign B-B");

    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time);
    let (signer_val, tsa_val) = opts.build_validators().expect("validators");
    let validation = sorane_trust::SignatureValidation {
        signer: signer_val.as_ref(),
        tsa: tsa_val.as_ref(),
    };

    let bb_report = verify_cades_detached(
        &bb_cms,
        payload,
        validation,
        Some(&pool),
        Some(&crypto_policy),
    );
    assert_eq!(bb_report.integrity, SignatureCheck::Match);
    assert_eq!(bb_report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(bb_report.level, CadesLevel::BaselineB);
    assert!(bb_report.signed_attributes.has_signing_certificate_v2);
    assert!(bb_report.signed_attributes.has_algorithm_protection);
    let bb_eidas = bb_report.eidas.as_ref().expect("eIDAS report");
    // Without revocation evidence, CIR (EU) 2025/1945 REQ-4.2-03 keeps QES Indeterminate.
    assert_eq!(bb_eidas.main_indication, EtsiMainIndication::Indeterminate);
    assert_eq!(
        bb_eidas.sub_indication,
        Some(sorane_trust::EtsiSubIndication::RevocationOutOfBoundsNoPoe)
    );
    assert_eq!(
        bb_eidas
            .certificate_qualification
            .as_ref()
            .expect("cert qual")
            .qualification,
        sorane_trust::CertificateQualification::QcForESig
    );

    // 2. CAdES-B-T: add real RFC 3161 signature-time-stamp over raw signature value
    let (_, raw_sig) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "DE CAdES QCA",
        2,
        vec![],
        vec![],
    );
    let sig_tst = build_rfc3161_token(&raw_sig, &tsa_cert, &tsa_key, "DE CAdES QTST", 3);
    let oid_sig_tst = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
    ]);
    let attr_sig_tst = der_seq(&[oid_sig_tst, der_set(std::slice::from_ref(&sig_tst))]);

    let (bt_cms, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "DE CAdES QCA",
        2,
        vec![attr_sig_tst.clone()],
        vec![],
    );
    let bt_report = verify_cades_detached(
        &bt_cms,
        payload,
        validation,
        Some(&pool),
        Some(&crypto_policy),
    );
    assert_eq!(bt_report.integrity, SignatureCheck::Match);
    assert_eq!(bt_report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(bt_report.level, CadesLevel::BaselineT);
    assert_eq!(bt_report.signature_timestamps.len(), 1);
    assert_eq!(
        bt_report.signed_attributes.signature_policy_oid.as_deref(),
        Some("1.2.3.4.5")
    );
    assert_eq!(
        bt_report.signed_attributes.content_mime_type.as_deref(),
        Some("application/pdf")
    );
    let bt_eidas = bt_report.eidas.as_ref().expect("B-T eIDAS");
    assert_eq!(
        bt_eidas.timestamp_qualification,
        Some(TimestampQualification::Qtst)
    );
    assert_eq!(bt_eidas.main_indication, EtsiMainIndication::Indeterminate);

    // 3. CAdES-B-LT: embed signed QCA CRL in SignedData.crls + certificate-values and enforce revocation!
    let fresh_crl = build_empty_p256_crl("DE CAdES QCA", &qca_key);
    let oid_cert_values = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x17,
    ]);
    let attr_cert_values = der_seq(&[
        oid_cert_values,
        der_set(&[der_seq(std::slice::from_ref(&qca_cert))]),
    ]);
    let (blt_cms, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "DE CAdES QCA",
        2,
        vec![attr_sig_tst.clone(), attr_cert_values.clone()],
        vec![fresh_crl.clone()],
    );
    let rev_opts =
        VerifyOptions::from_trust_list_pool(&pool, eval_time).with_require_revocation(true);
    let (rev_signer_val, rev_tsa_val) = rev_opts.build_validators().expect("rev validators");
    let rev_validation = sorane_trust::SignatureValidation {
        signer: rev_signer_val.as_ref(),
        tsa: rev_tsa_val.as_ref(),
    };

    let blt_report = verify_cades_detached(
        &blt_cms,
        payload,
        rev_validation,
        Some(&pool),
        Some(&crypto_policy),
    );
    assert_eq!(blt_report.integrity, SignatureCheck::Match);
    assert_eq!(blt_report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(blt_report.level, CadesLevel::BaselineLt);
    assert_eq!(blt_report.embedded_ltv_counts.0, 1);
    assert_eq!(blt_report.embedded_ltv_counts.1, 1);
    assert_eq!(
        blt_report
            .certificate_path
            .as_ref()
            .expect("path")
            .revocation,
        RevocationStatus::Good
    );
    // With fresh embedded CRL satisfied, CIR (EU) 2025/1945 promotes to TotalPassed + QES!
    let blt_eidas = blt_report.eidas.as_ref().expect("B-LT eIDAS");
    assert_eq!(blt_eidas.main_indication, EtsiMainIndication::TotalPassed);
    assert_eq!(
        blt_eidas.signature_qualification,
        SignatureQualification::Qes
    );
    assert_eq!(
        blt_eidas.timestamp_qualification,
        Some(TimestampQualification::Qtst)
    );

    // 4. CAdES-B-LTA: add archive-time-stamp-v3 (0.4.0.1733.2.4)
    let oid_ats_v3 = der_oid(&[0x04, 0x00, 0x8D, 0x45, 0x02, 0x04]);
    let attr_ats_v3 = der_seq(&[oid_ats_v3, der_set(&[sig_tst])]);
    let (blta_cms, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "DE CAdES QCA",
        2,
        vec![attr_sig_tst, attr_cert_values, attr_ats_v3],
        vec![fresh_crl],
    );
    let blta_report = verify_cades_detached(
        &blta_cms,
        payload,
        rev_validation,
        Some(&pool),
        Some(&crypto_policy),
    );
    assert_eq!(blta_report.integrity, SignatureCheck::Match);
    assert_eq!(blta_report.signer_trust, SignerTrust::PathValidated);
    assert_eq!(blta_report.level, CadesLevel::BaselineLta);
    assert_eq!(blta_report.archive_timestamp_count, 1);
    let blta_eidas = blta_report.eidas.as_ref().expect("B-LTA eIDAS");
    assert_eq!(blta_eidas.main_indication, EtsiMainIndication::TotalPassed);
    assert_eq!(
        blta_eidas.signature_qualification,
        SignatureQualification::Qes
    );

    // 5. Tampered payload must fail integrity and mark eIDAS report TotalFailed.
    let tampered_report = verify_cades_detached(
        &blta_cms,
        b"tampered payload",
        rev_validation,
        Some(&pool),
        Some(&crypto_policy),
    );
    assert_eq!(tampered_report.integrity, SignatureCheck::Mismatch);
    assert_eq!(
        tampered_report
            .eidas
            .as_ref()
            .expect("eidas")
            .main_indication,
        EtsiMainIndication::TotalFailed
    );
}

#[test]
fn jades_x5c_pki_chain_and_lote_validator_e2e() {
    let eval_time = parse_iso8601_utc_unix("2026-06-15T00:00:00Z").expect("ts");
    let root_key = SigningKey::from_bytes(&[0x31u8; 32].into()).expect("root");
    let inter_key = SigningKey::from_bytes(&[0x32u8; 32].into()).expect("inter");
    let leaf_key = SigningKey::from_bytes(&[0x33u8; 32].into()).expect("leaf");
    let untrusted_key = SigningKey::from_bytes(&[0x34u8; 32].into()).expect("untrusted");

    let root_cert = issue_p256_cert(
        1,
        "EU LoTE Root CA",
        "EU LoTE Root CA",
        None,
        &root_key,
        &root_key,
        true,
        vec![],
    );
    let inter_cert = issue_p256_cert(
        2,
        "EU LoTE Root CA",
        "EU LoTE Intermediate CA",
        None,
        &inter_key,
        &root_key,
        true,
        vec![],
    );
    let leaf_cert = issue_p256_cert(
        3,
        "EU LoTE Intermediate CA",
        "EC LoTE JAdES Signer",
        Some("GOVEU-EC-LOTE"),
        &leaf_key,
        &inter_key,
        false,
        vec![],
    );
    let untrusted_root = issue_p256_cert(
        9,
        "Untrusted Root CA",
        "Untrusted Root CA",
        None,
        &untrusted_key,
        &untrusted_key,
        true,
        vec![],
    );

    let lote_payload = serde_json::json!({
        "ListAndSchemeInformation": {
            "LoTEVersionIdentifier": 1,
            "LoTESequenceNumber": 42,
            "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
            "SchemeOperatorName": [{"lang": "en", "value": "European Commission"}],
            "SchemeTerritory": "EU",
            "ListIssueDateTime": "2026-06-01T00:00:00Z",
            "NextUpdate": "2026-12-01T00:00:00Z"
        },
        "TrustedEntitiesList": [
            {
                "TrustedEntityInformation": {
                    "TEName": [{"lang": "en", "value": "EU National PID Provider"}]
                },
                "TrustedEntityServices": [
                    {
                        "ServiceInformation": {
                            "ServiceName": [{"lang": "en", "value": "PID Issuance"}],
                            "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                            "ServiceDigitalIdentity": {
                                "X509SKI": "aa:bb:cc:dd:ee:ff",
                                "PublicKeyValues": [
                                    {"kty": "EC", "crv": "P-256", "kid": "eu-pid-key-2026"}
                                ]
                            }
                        }
                    }
                ]
            }
        ]
    });

    let header_json = serde_json::json!({
        "alg": "ES256",
        "typ": "JAdES",
        "cty": "application/json",
        "x5c": [base64_encode(&leaf_cert), base64_encode(&inter_cert)],
        "x5t#S256": encode_base64url(&sha256_bytes(&leaf_cert)),
        "sigT": "2026-06-01T00:00:00Z",
        "crit": ["sigT"]
    });
    let hdr_b64 = encode_base64url(&serde_json::to_vec(&header_json).expect("hdr"));
    let pay_b64 = encode_base64url(&serde_json::to_vec(&lote_payload).expect("pay"));
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    let sig: P1363Signature = leaf_key.sign(signing_input.as_bytes());
    let sig_b64 = encode_base64url(&sig.to_bytes());
    let compact_jades = format!("{signing_input}.{sig_b64}");

    // Validate full x5c chain (leaf -> intermediate -> pinned root CA)
    let mut val_opts = CertificateValidationOptions::new(eval_time, vec![root_cert]);
    val_opts.eku_policy = SigningEkuPolicy::EidasQualified;
    let validator = CertificateValidator::new(&val_opts).expect("validator");

    let path_res = verify_compact_jades_with_validator(&compact_jades, &validator, None, None)
        .expect("x5c chain must validate");
    assert_eq!(
        path_res.certificate_path.status,
        CertificatePathStatus::Validated
    );
    assert_eq!(path_res.certificate_path.chain.len(), 3);

    // Verify & parse LoTE via CA validator
    let (vtl, path_report) = verify_and_parse_jades_lote_with_validator(
        &compact_jades,
        &validator,
        Some("https://eidas.ec.europa.eu/efda/wallet/lote.json".into()),
    )
    .expect("LoTE must verify via CA");
    assert_eq!(path_report.status, CertificatePathStatus::Validated);
    assert_eq!(vtl.snapshot().services.len(), 1);
    assert_eq!(
        vtl.snapshot().services[0].category,
        TrustServiceCategory::PidIssuance
    );
    assert_eq!(vtl.snapshot().services[0].state, TrustServiceState::Listed);

    // Pool LoTE lookup helpers: category, SKI (case/colon-insensitive), and JWK kid
    let mut pool = TrustListPool::new();
    pool.insert_or_update(vtl).expect("insert LoTE");
    let pid_svcs = pool.find_services_by_category_at(&TrustServiceCategory::PidIssuance, eval_time);
    assert_eq!(pid_svcs.len(), 1);
    let ski_hits = pool.find_services_by_ski("AABBCCDDEEFF");
    assert_eq!(ski_hits.len(), 1);
    let jwk_hits = pool.find_jwks_by_kid(
        "eu-pid-key-2026",
        Some(&TrustServiceCategory::PidIssuance),
        eval_time,
    );
    assert_eq!(jwk_hits.len(), 1);
    assert_eq!(jwk_hits[0].2["crv"], "P-256");
    assert!(
        pool.find_jwks_by_kid(
            "eu-pid-key-2026",
            Some(&TrustServiceCategory::Qeaa),
            eval_time
        )
        .is_empty()
    );

    // Reject untrusted CA
    let untrusted_val = CertificateValidator::new(&CertificateValidationOptions::new(
        eval_time,
        vec![untrusted_root],
    ))
    .expect("untrusted validator");
    assert!(
        verify_and_parse_jades_lote_with_validator(&compact_jades, &untrusted_val, None).is_err()
    );

    // Reject tampered payload
    let tampered = format!("{hdr_b64}.{}.{sig_b64}", encode_base64url(b"{}"));
    assert!(verify_compact_jades_with_validator(&tampered, &validator, None, None).is_err());

    // Reject JAdES missing x5c when CA validator is used
    let no_x5c_hdr = encode_base64url(br#"{"alg":"ES256","typ":"JAdES"}"#);
    let no_x5c_input = format!("{no_x5c_hdr}.{pay_b64}");
    let no_x5c_sig: P1363Signature = leaf_key.sign(no_x5c_input.as_bytes());
    let no_x5c_token = format!(
        "{no_x5c_input}.{}",
        encode_base64url(&no_x5c_sig.to_bytes())
    );
    assert!(verify_compact_jades_with_validator(&no_x5c_token, &validator, None, None).is_err());
}

#[test]
fn eudi_ts_119_412_6_profile_and_sha256_pinning_helpers_work_end_to_end() {
    let ca_key = SigningKey::from_bytes(&[0x51u8; 32].into()).expect("ca");
    let qeaa_key = SigningKey::from_bytes(&[0x52u8; 32].into()).expect("qeaa");

    let ca_cert = issue_p256_cert(
        1,
        "EU EUDI Root CA",
        "EU EUDI Root CA",
        None,
        &ca_key,
        &ca_key,
        true,
        vec![],
    );

    // Compliant QEAA Provider cert: organizationIdentifier + QCStatements(QcCompliance, ESeal) + AIA/CDP + non-CA + signing KU
    let mut good_exts = vec![build_qc_statements_ext(true, 2)]; // 2 = id-etsi-qct-eseal
    good_exts.extend(build_aia_and_cdp_exts());
    let compliant_qeaa_cert = issue_p256_cert(
        2,
        "EU EUDI Root CA",
        "Trusted QEAA Issuer",
        Some("NTRDE-HRB12345"),
        &qeaa_key,
        &ca_key,
        false,
        good_exts,
    );

    let ok_report =
        inspect_eudi_wallet_cert_profile(&compliant_qeaa_cert, EudiCertRole::QeaaProvider)
            .expect("inspect compliant QEAA");
    assert!(ok_report.compliant, "findings: {:?}", ok_report.findings);
    assert!(ok_report.findings.is_empty());
    assert!(ok_report.advisories.is_empty());
    assert!(ok_report.has_qc_compliance);
    assert_eq!(ok_report.subject_semantic_identifiers.len(), 1);
    assert_eq!(ok_report.subject_semantic_identifiers[0].prefix, "NTR");
    assert_eq!(
        EudiCertRole::QeaaProvider.expected_service_categories(),
        &[TrustServiceCategory::Qeaa, TrustServiceCategory::CaQc]
    );

    // Non-compliant QEAA cert: missing organizationIdentifier and QCStatements
    let bad_qeaa_cert = issue_p256_cert(
        3,
        "EU EUDI Root CA",
        "Bare Issuer",
        None,
        &qeaa_key,
        &ca_key,
        false,
        vec![],
    );
    let bad_report = inspect_eudi_wallet_cert_profile(&bad_qeaa_cert, EudiCertRole::QeaaProvider)
        .expect("inspect non-compliant QEAA");
    assert!(!bad_report.compliant);
    assert!(bad_report.findings.len() >= 2);
    assert!(!bad_report.advisories.is_empty());

    // CA certificate must fail non-CA check for EUDI end-entity role
    let ca_as_pid = inspect_eudi_wallet_cert_profile(&ca_cert, EudiCertRole::PidProvider)
        .expect("inspect CA as PID");
    assert!(!ca_as_pid.compliant);
    assert!(
        ca_as_pid
            .findings
            .iter()
            .any(|f| f.contains("BasicConstraints"))
    );

    // Governance SHA-256 pinning verification helper (accepts colon-separated uppercase hex)
    let raw_hash = sha256_hex(&ca_cert).to_ascii_uppercase();
    let colon_hash = raw_hash
        .as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).expect("utf8"))
        .collect::<Vec<_>>()
        .join(":");
    let good_pin = PinningEntry {
        id: "eu-oj-lotl-test".into(),
        label: "Test EU OJ LOTL Signer".into(),
        sha256: colon_hash,
        source_url: Some("https://eur-lex.europa.eu/".into()),
    };
    let verified_ders =
        verify_pinned_der_entries(&[(&good_pin, &ca_cert)]).expect("pin must match");
    assert_eq!(verified_ders, vec![ca_cert.clone()]);

    // Mismatched DER must be rejected
    assert!(verify_pinned_der_entries(&[(&good_pin, &compliant_qeaa_cert)]).is_err());

    // Malformed pin digest must be rejected
    let bad_pin = PinningEntry {
        id: "bad".into(),
        label: "Bad".into(),
        sha256: "not-a-sha256".into(),
        source_url: None,
    };
    assert!(verify_pinned_der_entries(&[(&bad_pin, &ca_cert)]).is_err());
}

#[test]
fn cades_level_spoofing_resistance_rejects_forged_ats_garbage_ltv_and_untrusted_tsa() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let qca_key = SigningKey::from_bytes(&[0x51u8; 32].into()).expect("qca");
    let signer_key = SigningKey::from_bytes(&[0x52u8; 32].into()).expect("signer");
    let tsa_key = SigningKey::from_bytes(&[0x53u8; 32].into()).expect("tsa");
    let rogue_tsa_key = SigningKey::from_bytes(&[0x54u8; 32].into()).expect("rogue tsa");

    let qca_cert = issue_p256_cert(
        1,
        "SpoofTest QCA",
        "SpoofTest QCA",
        None,
        &qca_key,
        &qca_key,
        true,
        vec![],
    );
    let signer_cert = issue_p256_cert(
        2,
        "SpoofTest QCA",
        "SpoofTest Signer",
        Some("NTRDE-HRB12345"),
        &signer_key,
        &qca_key,
        false,
        vec![build_qc_statements_ext(true, 1)],
    );
    let tsa_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
        ),
    ]);
    let trusted_tsa_cert = issue_p256_cert(
        3,
        "SpoofTest Trusted QTST",
        "SpoofTest Trusted QTST",
        None,
        &tsa_key,
        &tsa_key,
        false,
        vec![tsa_eku.clone()],
    );
    let rogue_tsa_cert = issue_p256_cert(
        4,
        "SpoofTest Rogue TSA",
        "SpoofTest Rogue TSA",
        None,
        &rogue_tsa_key,
        &rogue_tsa_key,
        false,
        vec![tsa_eku],
    );

    let pool = build_eidas_pool(eval_time, &qca_cert, &trusted_tsa_cert);
    let payload = b"CAdES level spoofing regression payload";

    let opts = VerifyOptions::from_trust_list_pool(&pool, eval_time);
    let (signer_val, tsa_val) = opts.build_validators().expect("validators");
    let validation = sorane_trust::SignatureValidation {
        signer: signer_val.as_ref(),
        tsa: tsa_val.as_ref(),
    };

    let (_, raw_sig) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![],
        vec![],
    );

    let oid_sig_tst = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x0E,
    ]);
    let oid_cert_values = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x17,
    ]);
    let oid_ats_v3 = der_oid(&[0x04, 0x00, 0x8D, 0x45, 0x02, 0x04]);

    // 1. Appending arbitrary/forged archive-time-stamp-v3 bytes to a B-B signature MUST NOT promote to BaselineLta.
    let forged_ats_attr = der_seq(&[
        oid_ats_v3.clone(),
        der_set(&[der_tlv(0x04, b"forged-archive-timestamp-bytes")]),
    ]);
    let (bb_with_forged_ats, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![forged_ats_attr.clone()],
        vec![],
    );
    let rep_bb_forged = verify_cades_detached(&bb_with_forged_ats, payload, validation, None, None);
    assert_eq!(rep_bb_forged.integrity, SignatureCheck::Match);
    assert_eq!(rep_bb_forged.level, CadesLevel::BaselineB);

    // 2. An untrusted (rogue) TSA signature-time-stamp MUST NOT promote to BaselineT when TSA trust is configured.
    let rogue_sig_tst = build_rfc3161_token(
        &raw_sig,
        &rogue_tsa_cert,
        &rogue_tsa_key,
        "SpoofTest Rogue TSA",
        4,
    );
    let attr_rogue_sig_tst = der_seq(&[
        oid_sig_tst.clone(),
        der_set(std::slice::from_ref(&rogue_sig_tst)),
    ]);
    let (untrusted_bt_cms, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![attr_rogue_sig_tst],
        vec![],
    );
    let rep_untrusted_bt =
        verify_cades_detached(&untrusted_bt_cms, payload, validation, None, None);
    assert_eq!(rep_untrusted_bt.integrity, SignatureCheck::Match);
    assert_eq!(rep_untrusted_bt.signature_timestamps.len(), 1);
    assert_eq!(
        rep_untrusted_bt.signature_timestamps[0].check,
        SignatureCheck::Match
    );
    assert!(
        rep_untrusted_bt.signature_timestamps[0]
            .trusted_interval()
            .is_none()
    );
    assert_eq!(rep_untrusted_bt.level, CadesLevel::BaselineB);

    // 3. Garbage certificate-values on a valid B-T signature MUST NOT promote to BaselineLt.
    let trusted_sig_tst = build_rfc3161_token(
        &raw_sig,
        &trusted_tsa_cert,
        &tsa_key,
        "SpoofTest Trusted QTST",
        3,
    );
    let attr_trusted_sig_tst =
        der_seq(&[oid_sig_tst, der_set(std::slice::from_ref(&trusted_sig_tst))]);
    let garbage_cert_values = der_seq(&[
        oid_cert_values.clone(),
        der_set(&[der_seq(&[der_tlv(0x04, b"not-an-x509-cert")])]),
    ]);
    let (bt_with_garbage_ltv, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![attr_trusted_sig_tst.clone(), garbage_cert_values],
        vec![],
    );
    let rep_garbage_ltv =
        verify_cades_detached(&bt_with_garbage_ltv, payload, validation, None, None);
    assert_eq!(rep_garbage_ltv.integrity, SignatureCheck::Match);
    assert_eq!(rep_garbage_ltv.level, CadesLevel::BaselineT);

    // 4. Forged archive-time-stamp-v3 bytes (or untrusted TSA ATS) on a valid B-LT signature MUST NOT promote to BaselineLta.
    let fresh_crl = build_empty_p256_crl("SpoofTest QCA", &qca_key);
    let valid_cert_values = der_seq(&[
        oid_cert_values,
        der_set(&[der_seq(std::slice::from_ref(&qca_cert))]),
    ]);
    let (blt_with_forged_ats, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![
            attr_trusted_sig_tst.clone(),
            valid_cert_values.clone(),
            forged_ats_attr,
        ],
        vec![fresh_crl.clone()],
    );
    let rep_forged_lta =
        verify_cades_detached(&blt_with_forged_ats, payload, validation, None, None);
    assert_eq!(rep_forged_lta.integrity, SignatureCheck::Match);
    assert_eq!(rep_forged_lta.level, CadesLevel::BaselineLt);

    let rogue_ats_attr = der_seq(&[oid_ats_v3, der_set(&[rogue_sig_tst])]);
    let (blt_with_rogue_ats, _) = build_cades_detached_cms(
        payload,
        &signer_cert,
        &signer_key,
        "SpoofTest QCA",
        2,
        vec![attr_trusted_sig_tst, valid_cert_values, rogue_ats_attr],
        vec![fresh_crl],
    );
    let rep_rogue_lta = verify_cades_detached(&blt_with_rogue_ats, payload, validation, None, None);
    assert_eq!(rep_rogue_lta.integrity, SignatureCheck::Match);
    assert_eq!(rep_rogue_lta.level, CadesLevel::BaselineLt);
}
