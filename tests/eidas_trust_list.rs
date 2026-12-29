// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end integration tests for EU Trust List v6 (ETSI TS 119 612 v2.4.1),
//! ETSI TS 119 602 JSON LoTE + Compact JAdES Baseline B, X.509 QCStatements / AIA / CDP /
//! semantic identifiers, large trust-anchor pools, direct end-entity TSA anchors, and
//! eIDAS qualification determination (ETSI TS 119 615 / EN 319 102-1 / CIR (EU) 2025/1945).

#![cfg(feature = "verification")]

use p256::ecdsa::{DerSignature, Signature as P1363Signature, SigningKey, signature::Signer};
use sorane_trust::{
    AdditionalServiceInfo, CertificateQualification, CertificateQualificationInput, CmsSignOptions,
    CmsSigner, CriteriaCombinator, CryptoPolicy, DigestAlgorithm, ETSI_TSL_TYPE_EU_GENERIC,
    EtsiMainIndication, EtsiSubIndication, QcType, QscdStatus, QualificationCriteria,
    QualificationQualifier, QualificationRule, ServiceHistoryEntry, SignatureAlgorithm,
    SignatureCheck, SignatureQualification, SigningEkuPolicy, TimestampQualification,
    TrustListPool, TrustListSnapshot, TrustListVerificationMeta, TrustServiceCategory,
    TrustServiceRecord, TrustServiceState, VerifiedTrustList, base64_encode,
    certificate::EmbeddedCertificate,
    cms, determine_certificate_qualification, determine_timestamp_qualification, encode_base64url,
    evaluate_eidas_signature, extract_subject_semantic_identifiers_from_der,
    parse_authority_access_from_der, parse_iso8601_utc_unix, parse_qc_statements_from_der,
    pki::{
        CertificatePathStatus, CertificateValidationOptions, CertificateValidator,
        RevocationStatus, TimestampValidator,
    },
    sha256_bytes, sha256_hex, sign_detached_cms,
    timestamp::verify_timestamp_token,
    verify_and_parse_jades_lote,
};

// --- Minimal DER test builders for real P-256 X.509 v3 certificates & RFC 3161 tokens ---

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
    // 0.4.0.1862.1.* => first byte = 0*40+4 = 0x04, 0x00, 1862 = (0x8E, 0x46), 0x01, ...
    let stmt_compliance = der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x01])]);
    let stmt_limit = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x02]),
        der_seq(&[
            der_tlv(0x13, b"EUR"),
            der_tlv(0x02, &[0x13, 0x88]), // 5000
            der_tlv(0x02, &[0x00]),       // exponent 0
        ]),
    ]);
    let stmt_retention = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x03]),
        der_tlv(0x02, &[10]),
    ]);
    let stmt_pds = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x05]),
        der_seq(&[der_seq(&[
            der_tlv(0x16, b"https://tsp.example.eu/pds.pdf"),
            der_tlv(0x13, b"en"),
        ])]),
    ]);
    let stmt_type = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06]),
        der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x06, qc_type_leaf])]),
    ]);
    let stmt_cc = der_seq(&[
        der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x07]),
        der_seq(&[der_tlv(0x13, b"DE")]),
    ]);
    let mut stmts = vec![
        stmt_compliance,
        stmt_limit,
        stmt_retention,
        stmt_pds,
        stmt_type,
        stmt_cc,
    ];
    if include_qscd {
        stmts.push(der_seq(&[der_oid(&[0x04, 0x00, 0x8E, 0x46, 0x01, 0x04])]));
    }
    let val = der_seq(&stmts);
    // QCStatements OID: 1.3.6.1.5.5.7.1.3
    der_seq(&[
        der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03]),
        der_tlv(0x04, &val),
    ])
}

fn build_aia_and_cdp_exts() -> Vec<Vec<u8>> {
    // AIA: 1.3.6.1.5.5.7.1.1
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
    // CDP: 2.5.29.31
    let dp = der_seq(&[der_tlv(
        0xA0,
        &der_tlv(0xA0, &der_tlv(0x86, b"https://crl.example.eu/qca.crl")),
    )]);
    let cdp = der_seq(&[der_oid(&[0x55, 0x1D, 0x1F]), der_tlv(0x04, &der_seq(&[dp]))]);
    vec![aia, cdp]
}

#[allow(clippy::too_many_arguments)]
fn issue_custom_p256_cert(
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

#[test]
fn parses_qc_statements_aia_cdp_and_semantic_ids_end_to_end() {
    let ca_key = SigningKey::from_bytes(&[0x41u8; 32].into()).expect("ca");
    let leaf_key = SigningKey::from_bytes(&[0x42u8; 32].into()).expect("leaf");

    // EmailProtection EKU (1.3.6.1.5.5.7.3.4) — common on real EU QCerts!
    let email_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04])]),
        ),
    ]);
    let mut exts = vec![email_eku, build_qc_statements_ext(true, 1)];
    exts.extend(build_aia_and_cdp_exts());

    let ca_cert = issue_custom_p256_cert(
        1,
        "EU Test QCA",
        "EU Test QCA",
        None,
        &ca_key,
        &ca_key,
        true,
        vec![],
    );
    let leaf_cert = issue_custom_p256_cert(
        2,
        "EU Test QCA",
        "Max Mustermann",
        Some("VATDE-123456789"),
        &leaf_key,
        &ca_key,
        false,
        exts,
    );

    let qc = parse_qc_statements_from_der(&leaf_cert).expect("QCStatements");
    assert!(qc.qc_compliance);
    assert!(qc.qc_sscd);
    assert_eq!(qc.qc_types, vec![QcType::ESign]);
    assert_eq!(qc.qc_retention_period, Some(10));
    assert_eq!(qc.qc_cc_legislation, vec!["DE"]);
    assert_eq!(qc.qc_limit_value.as_ref().expect("limit").currency, "EUR");
    assert_eq!(qc.qc_limit_value.as_ref().expect("limit").amount, 5000);
    assert_eq!(qc.qc_pds_locations[0].url, "https://tsp.example.eu/pds.pdf");

    let aia_cdp = parse_authority_access_from_der(&leaf_cert).expect("AIA/CDP");
    assert_eq!(aia_cdp.ocsp_urls, vec!["https://ocsp.example.eu"]);
    assert_eq!(
        aia_cdp.ca_issuers_urls,
        vec!["https://ca.example.eu/issuer.cer"]
    );
    assert_eq!(
        aia_cdp.crl_distribution_points,
        vec!["https://crl.example.eu/qca.crl"]
    );

    let sem = extract_subject_semantic_identifiers_from_der(&leaf_cert);
    assert_eq!(sem.len(), 1);
    assert_eq!(sem[0].prefix, "VAT");
    assert_eq!(sem[0].country_code, "DE");
    assert_eq!(sem[0].value, "123456789");

    let embedded = EmbeddedCertificate::from_der(&leaf_cert, true).expect("EmbeddedCertificate");
    assert!(embedded.qc_statements.is_some());
    assert_eq!(embedded.semantic_identifiers.len(), 1);
    assert!(embedded.authority_access.is_some());

    // StrictDocumentSigning rejects emailProtection EKU; EidasQualified accepts it!
    let eval_time = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");
    let strict_opts = CertificateValidationOptions::new(eval_time, vec![ca_cert.clone()]);
    let strict_val = CertificateValidator::new(&strict_opts).expect("strict validator");
    assert_eq!(
        strict_val.validate_signer(&leaf_cert, &[]).status,
        CertificatePathStatus::Rejected
    );

    let mut eidas_opts = CertificateValidationOptions::new(eval_time, vec![ca_cert]);
    eidas_opts.eku_policy = SigningEkuPolicy::EidasQualified;
    let eidas_val = CertificateValidator::new(&eidas_opts).expect("eidas validator");
    let report = eidas_val.validate_signer(&leaf_cert, &[]);
    assert_eq!(report.status, CertificatePathStatus::Validated);
    assert!(report.matched_anchor_sha256.is_some());
}

#[test]
fn large_eu_trust_list_pool_exceeding_32_anchors_and_eidas_qualification_work_end_to_end() {
    let eval_time = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");
    let mut snap = TrustListSnapshot::default();
    snap.tsl_version = Some("6".into());
    snap.sequence_number = Some(50);
    snap.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
    snap.territory = Some("DE".into());
    snap.issue_date = Some("2026-05-01T00:00:00Z".into());
    snap.next_update = Some("2026-11-01T00:00:00Z".into());

    // Populate 45 distinct CA trust anchors (exceeding legacy MAX_TRUST_INPUTS_PER_TYPE = 32).
    let mut target_ca_key = None;
    let mut target_ca_cert = None;
    for i in 1u8..=45 {
        let mut seed = [0u8; 32];
        seed[0] = i;
        seed[31] = 0x5A;
        let key = SigningKey::from_bytes(&seed.into()).expect("ca key");
        let cn = format!("EU Qualified CA #{i}");
        let cert = issue_custom_p256_cert(i, &cn, &cn, None, &key, &key, true, vec![]);
        let mut rec = TrustServiceRecord::new(
            format!("TSP #{i}"),
            cn,
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
            Some("2024-01-01T00:00:00Z".into()),
            vec![cert.clone()],
        );
        rec.extensions
            .additional_service_information
            .push(AdditionalServiceInfo::ForESignatures);
        if i == 40 {
            target_ca_key = Some(key);
            target_ca_cert = Some(cert);
        }
        snap.services.push(rec);
    }

    let vtl = VerifiedTrustList::from_verified_signature(
        snap,
        TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: Some("cc".repeat(32)),
            verified_at_unix: eval_time,
            source_url: Some("https://example.eu/tl-de.xml".into()),
        },
    )
    .expect("verified DE TL");

    let mut pool = TrustListPool::new();
    pool.insert_or_update(vtl).expect("insert DE");
    // Also combine Japanese bundled presets into the exact same pool.
    pool.insert_or_update(VerifiedTrustList::from_jp_bundled_presets(eval_time))
        .expect("insert JP");

    let opts = pool.document_validation_options(eval_time);
    assert!(opts.trust_anchors.len() >= 45);
    let validator = CertificateValidator::new(&opts).expect("large pool validator");

    let leaf_key = SigningKey::from_bytes(&[0x77u8; 32].into()).expect("leaf");
    let doc_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x24])]),
        ),
    ]);
    let leaf_cert = issue_custom_p256_cert(
        99,
        "EU Qualified CA #40",
        "Alice EU Signer",
        None,
        &leaf_key,
        target_ca_key.as_ref().expect("ca40"),
        false,
        vec![doc_eku, build_qc_statements_ext(true, 1)],
    );

    let mut path_report = validator.validate_signer(&leaf_cert, &[]);
    assert_eq!(path_report.status, CertificatePathStatus::Validated);
    assert_eq!(
        path_report.matched_anchor_sha256.as_deref(),
        Some(sha256_hex(target_ca_cert.as_ref().expect("ca40")).as_str())
    );

    // Without revocation checked, CIR (EU) 2025/1945 yields Indeterminate for QES.
    let report_no_rev = evaluate_eidas_signature(
        &SignatureCheck::Match,
        &path_report,
        &leaf_cert,
        None,
        &pool,
        Some(&CryptoPolicy::default()),
    );
    assert_eq!(
        report_no_rev.main_indication,
        EtsiMainIndication::Indeterminate
    );
    assert_eq!(
        report_no_rev.sub_indication,
        Some(EtsiSubIndication::RevocationOutOfBoundsNoPoe)
    );

    // Once revocation is confirmed Good, the signature evaluates as TOTAL_PASSED + QES!
    path_report.revocation = RevocationStatus::Good;
    let report_qes = evaluate_eidas_signature(
        &SignatureCheck::Match,
        &path_report,
        &leaf_cert,
        None,
        &pool,
        Some(&CryptoPolicy::default()),
    );
    assert_eq!(report_qes.main_indication, EtsiMainIndication::TotalPassed);
    assert_eq!(
        report_qes.signature_qualification,
        SignatureQualification::Qes
    );
    let cert_q = report_qes.certificate_qualification.expect("cert qual");
    assert_eq!(cert_q.qualification, CertificateQualification::QcForESig);
    assert_eq!(cert_q.qscd, QscdStatus::WithQscd);
    assert_eq!(cert_q.territory.as_deref(), Some("DE"));

    // Also verify a TL Qualifications override (QCNoQSCD) downgrades QES to AdESig-QC.
    let mut override_pool = TrustListPool::new();
    let mut ov_snap = TrustListSnapshot::default();
    ov_snap.tsl_version = Some("6".into());
    ov_snap.sequence_number = Some(51);
    ov_snap.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
    ov_snap.territory = Some("DE".into());
    ov_snap.issue_date = Some("2026-05-01T00:00:00Z".into());
    ov_snap.next_update = Some("2026-11-01T00:00:00Z".into());
    let mut ov_rec = TrustServiceRecord::new(
        "TSP #40",
        "EU Qualified CA #40",
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2024-01-01T00:00:00Z".into()),
        vec![target_ca_cert.expect("ca40")],
    );
    ov_rec.extensions.qualifications.push(QualificationRule {
        qualifiers: vec![QualificationQualifier::QcNoQscd],
        criteria: QualificationCriteria {
            combinator: CriteriaCombinator::All,
            key_usage_bits: vec![("nonRepudiation".into(), true)],
            ..QualificationCriteria::default()
        },
    });
    ov_rec.history.push(ServiceHistoryEntry::new(
        "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
        "2023-01-01T00:00:00Z",
    ));
    ov_snap.services.push(ov_rec);
    override_pool
        .insert_or_update(
            VerifiedTrustList::from_verified_signature(
                ov_snap,
                TrustListVerificationMeta {
                    signature_format: "xades-enveloped-b-b".into(),
                    signer_cert_sha256: None,
                    verified_at_unix: eval_time,
                    source_url: None,
                },
            )
            .expect("ov"),
        )
        .expect("insert");

    let ov_report = evaluate_eidas_signature(
        &SignatureCheck::Match,
        &path_report,
        &leaf_cert,
        None,
        &override_pool,
        None,
    );
    assert_eq!(
        ov_report.signature_qualification,
        SignatureQualification::AdesQcESig
    );
    assert_eq!(
        determine_certificate_qualification(
            &override_pool,
            &CertificateQualificationInput {
                cert_der: &leaf_cert,
                matched_anchor_sha256: path_report.matched_anchor_sha256.as_deref().expect("sha"),
                best_signature_time_unix: eval_time,
                cert_policies: &[],
                cert_key_usages: &["contentCommitment".into()],
                cert_ekus: &[],
            }
        )
        .qscd,
        QscdStatus::NoQscd
    );
}

#[test]
fn direct_end_entity_tsa_trust_anchor_validates_as_qtst() {
    let tsa_key = SigningKey::from_bytes(&[0x61u8; 32].into()).expect("tsa key");
    // Critical exclusive id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8)
    let tsa_eku = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x25]),
        der_tlv(0x01, &[0xFF]), // critical = TRUE
        der_tlv(
            0x04,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08])]),
        ),
    ]);
    // Non-CA end-entity TSA certificate directly listed as ServiceDigitalIdentity in EU TL!
    let tsa_cert = issue_custom_p256_cert(
        5,
        "EU Direct QTST Signer",
        "EU Direct QTST Signer",
        None,
        &tsa_key,
        &tsa_key,
        false,
        vec![tsa_eku],
    );

    let eval_time = parse_iso8601_utc_unix("2026-06-01T12:00:00Z").expect("ts");
    let mut snap = TrustListSnapshot::default();
    snap.tsl_version = Some("6".into());
    snap.sequence_number = Some(12);
    snap.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
    snap.territory = Some("SE".into());
    snap.issue_date = Some("2026-05-01T00:00:00Z".into());
    snap.next_update = Some("2026-11-01T00:00:00Z".into());
    snap.services.push(TrustServiceRecord::new(
        "Nordic QTSP",
        "Qualified TSA",
        "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
        "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
        Some("2025-01-01T00:00:00Z".into()),
        vec![tsa_cert.clone()],
    ));
    let mut pool = TrustListPool::new();
    pool.insert_or_update(
        VerifiedTrustList::from_verified_signature(
            snap,
            TrustListVerificationMeta {
                signature_format: "xades-enveloped-b-b".into(),
                signer_cert_sha256: None,
                verified_at_unix: eval_time,
                source_url: None,
            },
        )
        .expect("vtl"),
    )
    .expect("insert");

    // Build a real RFC 3161 TSTInfo wrapped in CMS SignedData signed by `tsa_cert`.
    let stamped_bytes = b"document bytes to timestamp";
    let digest = sha256_bytes(stamped_bytes);
    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        der_tlv(0x05, &[]),
    ]);
    let tst_info = der_seq(&[
        der_tlv(0x02, &[1]),                            // version = 1
        der_oid(&[0x2A, 0x03, 0x04, 0x01]),             // policy OID
        der_seq(&[sha256_alg, der_tlv(0x04, &digest)]), // messageImprint
        der_tlv(0x02, &[42]),                           // serialNumber
        der_tlv(0x18, b"20260601100000Z"),              // genTime
    ]);

    struct TsaSigner {
        key: SigningKey,
        cert: Vec<u8>,
    }
    impl CmsSigner for TsaSigner {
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

    // Wrap TSTInfo into an encapsulated CMS SignedData (id-ct-TSTInfo = 1.2.840.113549.1.9.16.1.4)
    let signer = TsaSigner {
        key: tsa_key.clone(),
        cert: tsa_cert.clone(),
    };
    let mut cms_opts =
        CmsSignOptions::new(DigestAlgorithm::Sha256, SignatureAlgorithm::EcdsaSha256);
    cms_opts.signing_time_unix_seconds = Some(eval_time);
    let detached = sign_detached_cms(&tst_info, &signer, &cms_opts, None).expect("cms");
    // Re-wrap detached SignedData by replacing eContentType id-data with id-ct-TSTInfo + eContent!
    // Even simpler: build RFC 3161 TimeStampToken directly using cms::verify_signer-compatible encoding.
    let decoded = cms::decode_signed_data(&detached, false).expect("decode");
    assert_eq!(decoded.signer_infos.0.len(), 1);

    // Build a valid RFC 3161 TimeStampToken with id-ct-TSTInfo encapsulated content.
    let tst_token = build_rfc3161_token(&tst_info, &tsa_cert, &tsa_key);
    let tsa_validator =
        TimestampValidator::new(&pool.tsa_validation_options(eval_time)).expect("tsa validator");
    let evidence = verify_timestamp_token(&tst_token, stamped_bytes, Some(&tsa_validator));
    assert_eq!(evidence.check, SignatureCheck::Match);
    assert!(evidence.trusted_interval().is_some());
    assert!(
        evidence
            .certificate_path
            .as_ref()
            .expect("path")
            .direct_trust_anchor
    );
    assert_eq!(
        determine_timestamp_qualification(&evidence, &pool),
        TimestampQualification::Qtst
    );
}

fn build_rfc3161_token(tst_info: &[u8], tsa_cert: &[u8], tsa_key: &SigningKey) -> Vec<u8> {
    let oid_signed_data = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
    let oid_tst_info = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
    ]);
    let oid_content_type = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03]);
    let oid_message_digest = der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04]);
    let oid_signing_cert_v2 = der_oid(&[
        0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x02, 0x2F,
    ]);
    let sha256_alg = der_seq(&[
        der_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
        der_tlv(0x05, &[]),
    ]);
    let ecdsa_sha256_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);

    let attr_ct = der_seq(&[
        oid_content_type,
        der_set(std::slice::from_ref(&oid_tst_info)),
    ]);
    let attr_md = der_seq(&[
        oid_message_digest,
        der_set(&[der_tlv(0x04, &sha256_bytes(tst_info))]),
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

    let sid = der_seq(&[der_name("EU Direct QTST Signer", None), der_tlv(0x02, &[5])]);
    let signer_info = der_seq(&[
        der_tlv(0x02, &[1]),
        sid,
        sha256_alg.clone(),
        signed_attrs_implicit,
        ecdsa_sha256_alg,
        der_tlv(0x04, sig.as_bytes()),
    ]);

    let encap = der_seq(&[oid_tst_info, der_tlv(0xA0, &der_tlv(0x04, tst_info))]);
    let signed_data = der_seq(&[
        der_tlv(0x02, &[3]),
        der_set(&[sha256_alg]),
        encap,
        der_tlv(0xA0, tsa_cert),
        der_set(&[signer_info]),
    ]);
    der_seq(&[oid_signed_data, der_tlv(0xA0, &signed_data)])
}

#[test]
fn verifies_compact_jades_es256_signed_json_lote_end_to_end() {
    let lote_signer_key = SigningKey::from_bytes(&[0x88u8; 32].into()).expect("lote key");
    let lote_signer_cert = issue_custom_p256_cert(
        1,
        "EC LoTE Signer",
        "EC LoTE Signer",
        None,
        &lote_signer_key,
        &lote_signer_key,
        false,
        vec![],
    );
    let pid_issuer_key = SigningKey::from_bytes(&[0x99u8; 32].into()).expect("pid key");
    let pid_issuer_cert = issue_custom_p256_cert(
        2,
        "DE PID Provider",
        "DE PID Provider",
        None,
        &pid_issuer_key,
        &pid_issuer_key,
        false,
        vec![],
    );

    let lote_payload = serde_json::json!({
        "ListAndSchemeInformation": {
            "LoTEVersionIdentifier": 1,
            "LoTESequenceNumber": 3,
            "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
            "SchemeOperatorName": [{"lang": "en", "value": "European Commission"}],
            "SchemeTerritory": "EU",
            "ListIssueDateTime": "2026-06-01T00:00:00Z",
            "NextUpdate": "2026-12-01T00:00:00Z"
        },
        "TrustedEntitiesList": [
            {
                "TrustedEntityInformation": {
                    "TEName": [{"lang": "en", "value": "German Federal PID Provider"}]
                },
                "TrustedEntityServices": [
                    {
                        "ServiceInformation": {
                            "ServiceName": [{"lang": "en", "value": "PID Issuance"}],
                            "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                            "ServiceDigitalIdentity": {
                                "X509Certificates": [base64_encode(&pid_issuer_cert)]
                            }
                        }
                    }
                ]
            }
        ]
    });

    let x5t_s256 = encode_base64url(&sha256_bytes(&lote_signer_cert));
    let header_json = serde_json::json!({
        "alg": "ES256",
        "typ": "JAdES",
        "cty": "application/json",
        "x5c": [base64_encode(&lote_signer_cert)],
        "x5t#S256": x5t_s256,
        "sigT": "2026-06-01T00:00:00Z",
        "crit": ["sigT"]
    });
    let hdr_b64 = encode_base64url(&serde_json::to_vec(&header_json).expect("hdr"));
    let pay_b64 = encode_base64url(&serde_json::to_vec(&lote_payload).expect("pay"));
    let signing_input = format!("{hdr_b64}.{pay_b64}");

    // JWS ES256 uses raw IEEE P1363 64-byte (r || s) signature.
    let sig: P1363Signature = lote_signer_key.sign(signing_input.as_bytes());
    let sig_b64 = encode_base64url(&sig.to_bytes());
    let compact_jades = format!("{signing_input}.{sig_b64}");

    let verified_at = parse_iso8601_utc_unix("2026-06-15T00:00:00Z").expect("ts");
    let vtl = verify_and_parse_jades_lote(
        &compact_jades,
        std::slice::from_ref(&lote_signer_cert),
        verified_at,
        Some(
            "https://eidas.ec.europa.eu/efda/wallet/lists-of-trusted-entities/pid-providers".into(),
        ),
    )
    .expect("valid Compact JAdES LoTE must verify");

    assert_eq!(
        vtl.verification_meta().signature_format,
        "jades-compact-ES256"
    );
    assert_eq!(vtl.snapshot().services.len(), 1);
    assert_eq!(
        vtl.snapshot().services[0].category,
        TrustServiceCategory::PidIssuance
    );
    assert_eq!(vtl.snapshot().services[0].state, TrustServiceState::Listed);

    let mut pool = TrustListPool::new();
    pool.insert_or_update(vtl).expect("insert LoTE");
    let hits = pool.find_services_by_cert_sha256(&sha256_hex(&pid_issuer_cert));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].1.tsp_name, "German Federal PID Provider");

    // Tampered payload must be rejected.
    let tampered = format!("{hdr_b64}.{}.{sig_b64}", encode_base64url(b"{}"));
    assert!(
        verify_and_parse_jades_lote(&tampered, &[lote_signer_cert], verified_at, None).is_err()
    );

    // Unrecognized signer certificate must be rejected.
    assert!(
        verify_and_parse_jades_lote(&compact_jades, &[pid_issuer_cert], verified_at, None).is_err()
    );
}
