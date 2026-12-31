// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO CAdES Baseline (B-B / B-T / B-LT / B-LTA, `ETSI EN 319 122-1`) detached signature
//! verifier with embedded LTV extraction, RFC 3161 `signature-time-stamp` PoE validation,
//! and optional eIDAS qualification evaluation.

use ::cms::{
    revocation::RevocationInfoChoice,
    signed_data::{SignedData, SignerInfo},
};
use der::{Decode, Encode, asn1::ObjectIdentifier};
use serde::{Deserialize, Serialize};
use x509_cert::{attr::Attributes, time::Time};

use crate::{
    certificate::EmbeddedCertificate,
    cms::{self, oid},
    eidas::{CryptoPolicy, EidasValidationReport, evaluate_eidas_signature},
    pki::{
        CertificatePathReport, MAX_CERTIFICATE_BYTES, MAX_REVOCATION_EVIDENCE_BYTES,
        MAX_TRUST_INPUTS_PER_TYPE,
    },
    timestamp::{self, TimestampEvidence},
    trust_list::TrustListPool,
    validation::{SignatureCheck, SignatureValidation, SignerTrust},
};

const OID_SIGNING_TIME: ObjectIdentifier = oid("1.2.840.113549.1.9.5");
const OID_ALGORITHM_PROTECTION: ObjectIdentifier = oid("1.2.840.113549.1.9.52");
const OID_SIGNATURE_POLICY_ID: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.15");
const OID_SIGNATURE_TIMESTAMP: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.14");
const OID_CERTIFICATE_VALUES: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.23");
const OID_REVOCATION_VALUES: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.24");
const OID_ARCHIVE_TIMESTAMP_V2: ObjectIdentifier = oid("1.2.840.113549.1.9.16.2.48");
const OID_ARCHIVE_TIMESTAMP_V3: ObjectIdentifier = oid("0.4.0.1733.2.4");
const OID_ETSI_MIME_TYPE: ObjectIdentifier = oid("0.4.0.1733.2.1");
const OID_RI_OCSP_RESPONSE: ObjectIdentifier = oid("1.3.6.1.5.5.7.16.2");
const OID_OCSP_BASIC: ObjectIdentifier = oid("1.3.6.1.5.5.7.48.1.1");

/// Detected CAdES Baseline conformance level (`ETSI EN 319 122-1`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CadesLevel {
    /// Plain CMS `SignedData` without ESS `signing-certificate-v2` binding.
    BasicCms,
    /// CAdES-B-B: includes ESS `signing-certificate-v2` signed attribute binding.
    BaselineB,
    /// CAdES-B-T: includes at least one verified RFC 3161 `signature-time-stamp`.
    BaselineT,
    /// CAdES-B-LT: includes embedded long-term validation material (CRLs / OCSP / cert values).
    BaselineLt,
    /// CAdES-B-LTA: includes one or more `archive-time-stamp-v3` (or v2) unsigned attributes.
    BaselineLta,
}

/// Extracted CAdES signed attributes from `SignerInfo.signedAttrs`.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CadesSignedAttributes {
    /// Claimed `signing-time` attribute (`1.2.840.113549.1.9.5`) in UTC Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_time_unix: Option<u64>,
    /// Whether ESS `signing-certificate-v2` matched the signing certificate.
    pub has_signing_certificate_v2: bool,
    /// Whether RFC 6211 `CMSAlgorithmProtection` was present and verified.
    pub has_algorithm_protection: bool,
    /// Declared `sigPolicyId` OID from `id-aa-ets-sigPolicyId` (`1.2.840.113549.1.9.16.2.15`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_policy_oid: Option<String>,
    /// Declared MIME type from `id-aa-ets-mimeType` (`0.4.0.1733.2.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_mime_type: Option<String>,
}

/// Extracted unsigned CAdES LTV & timestamp artifacts (DER blobs).
#[derive(Debug, Clone, Default)]
pub struct CadesUnsignedArtifacts {
    /// RFC 3161 `signature-time-stamp` DER `ContentInfo` tokens (`1.2.840.113549.1.9.16.2.14`).
    pub signature_timestamps: Vec<Vec<u8>>,
    /// Embedded `certificate-values` DER certificates (`1.2.840.113549.1.9.16.2.23`).
    pub certificate_values: Vec<Vec<u8>>,
    /// Embedded X.509 CRL DER blobs from `SignedData.crls` and `revocation-values`.
    pub crl_values: Vec<Vec<u8>>,
    /// Embedded RFC 6960 `OCSPResponse` DER blobs from `SignedData.crls` and `revocation-values`.
    pub ocsp_values: Vec<Vec<u8>>,
    /// RFC 3161 `archive-time-stamp-v3` / `v2` DER tokens.
    pub archive_timestamps: Vec<Vec<u8>>,
}

/// Complete verification report for a detached CAdES (`ETSI EN 319 122-1`) signature.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CadesVerificationReport {
    /// Cryptographic integrity of the CMS signature over the supplied content.
    pub integrity: SignatureCheck,
    /// Signer certificate trust outcome, separate from signature integrity.
    pub signer_trust: SignerTrust,
    /// Detected CAdES Baseline level (`basic-cms`, `baseline-b`, `baseline-t`, `baseline-lt`, `baseline-lta`).
    pub level: CadesLevel,
    /// Extracted CAdES signed attributes.
    pub signed_attributes: CadesSignedAttributes,
    /// Selected signer certificate-path validation report, if a signer validator was configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
    /// Historical signer certificate-path report at the signature-timestamp PoE, if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_certificate_path: Option<CertificatePathReport>,
    /// Verification reports for embedded RFC 3161 `signature-time-stamp` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_timestamps: Vec<TimestampEvidence>,
    /// Count of embedded `archive-time-stamp-v3` / `v2` tokens detected.
    pub archive_timestamp_count: usize,
    /// Count of embedded LTV certificates, CRLs, and OCSP responses extracted.
    pub embedded_ltv_counts: (usize, usize, usize),
    /// Display attributes of the signer and auxiliary embedded certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
    /// Optional eIDAS qualification & ETSI EN 319 102-1 report when a [`TrustListPool`] is supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eidas: Option<EidasValidationReport>,
}

/// Verify a detached CAdES (`CMS SignedData`) signature over a single content byte slice.
pub fn verify_cades_detached(
    cms_der: &[u8],
    content: &[u8],
    validation: SignatureValidation<'_>,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
) -> CadesVerificationReport {
    verify_cades_detached_slices(cms_der, &[content], validation, trust_pool, crypto_policy)
}

/// Verify a detached CAdES (`CMS SignedData`) signature over one or more content byte slices.
pub fn verify_cades_detached_slices(
    cms_der: &[u8],
    content: &[&[u8]],
    validation: SignatureValidation<'_>,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
) -> CadesVerificationReport {
    let failed = |integrity: SignatureCheck| {
        let eidas = trust_pool.map(|pool| {
            let stub_path = CertificatePathReport {
                verification_time_unix_seconds: validation
                    .signer
                    .map(|v| v.verification_time())
                    .unwrap_or(0),
                status: crate::pki::CertificatePathStatus::Indeterminate,
                chain: Vec::new(),
                revocation: crate::pki::RevocationStatus::NotChecked,
                reason: None,
                matched_anchor_sha256: None,
                direct_trust_anchor: false,
            };
            evaluate_eidas_signature(&integrity, &stub_path, &[], None, pool, crypto_policy)
        });
        CadesVerificationReport {
            integrity,
            signer_trust: SignerTrust::NotEvaluated,
            level: CadesLevel::BasicCms,
            signed_attributes: CadesSignedAttributes::default(),
            certificate_path: None,
            historical_certificate_path: None,
            signature_timestamps: Vec::new(),
            archive_timestamp_count: 0,
            embedded_ltv_counts: (0, 0, 0),
            embedded_certificates: Vec::new(),
            eidas,
        }
    };

    let decoded = match cms::decode_signed_data(cms_der, false) {
        Ok(d) => d,
        Err(check) => return failed(check),
    };
    let Some(signer_info) = decoded
        .signer_infos
        .0
        .get(0)
        .filter(|_| decoded.signer_infos.0.len() == 1)
    else {
        return failed(SignatureCheck::Unsupported(
            "expected exactly one CMS SignerInfo".into(),
        ));
    };

    let verified = match cms::verify_signer(&decoded, signer_info, content) {
        Ok(v) => v,
        Err(check) => return failed(check),
    };

    let signed_attributes = signer_info
        .signed_attrs
        .as_ref()
        .map(|attrs| extract_signed_attributes(attrs, verified.has_certificate_binding))
        .unwrap_or_default();

    let artifacts = extract_unsigned_artifacts(&decoded.data, signer_info);
    let embedded_ltv_counts = (
        artifacts.certificate_values.len(),
        artifacts.crl_values.len(),
        artifacts.ocsp_values.len(),
    );

    // Augment configured validators with bounded embedded LTV material (CRLs/OCSP/extra certs).
    let augmented_signer = validation.signer.map(|v| {
        v.with_embedded_ltv(
            &artifacts.certificate_values,
            &artifacts.crl_values,
            &artifacts.ocsp_values,
        )
    });
    let augmented_tsa = validation.tsa.map(|v| {
        v.with_embedded_ltv(
            &artifacts.certificate_values,
            &artifacts.crl_values,
            &artifacts.ocsp_values,
        )
    });

    // Verify all embedded RFC 3161 signature-time-stamp tokens over the raw signature value.
    let sig_bytes = signer_info.signature.as_bytes();
    let signature_timestamps: Vec<TimestampEvidence> = artifacts
        .signature_timestamps
        .iter()
        .map(|tok| timestamp::verify_timestamp_token(tok, sig_bytes, augmented_tsa.as_ref()))
        .collect();

    // Pick the earliest authenticated timestamp interval as Proof of Existence (PoE).
    let best_ts = signature_timestamps
        .iter()
        .filter(|ev| ev.trusted_interval().is_some())
        .min_by_key(|ev| ev.latest_unix_seconds.unwrap_or(u64::MAX));
    let poe_interval = best_ts.and_then(TimestampEvidence::trusted_interval);

    let (certificate_path, historical_certificate_path) = match augmented_signer.as_ref() {
        Some(validator) => {
            let (selected, historical) = timestamp::signer_paths(
                validator,
                &verified.certificate,
                &verified.intermediates,
                poe_interval,
            );
            (Some(selected), historical)
        }
        None => (None, None),
    };

    let signer_trust = certificate_path
        .as_ref()
        .map(SignerTrust::from_path)
        .unwrap_or(SignerTrust::NotEvaluated);

    // Classify CAdES Baseline level.
    let has_valid_sig_ts = signature_timestamps.iter().any(|ev| {
        ev.check == SignatureCheck::Match
            && (augmented_tsa.is_none() || ev.trusted_interval().is_some())
    });
    let has_valid_ltv_evidence = artifacts.crl_values.iter().any(|der| {
        x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(der).is_ok()
    }) || artifacts
        .ocsp_values
        .iter()
        .any(|der| is_structurally_valid_ocsp_response(der))
        || artifacts
            .certificate_values
            .iter()
            .any(|der| x509_cert::Certificate::from_der(der).is_ok());
    let has_ltv = has_valid_ltv_evidence
        && (augmented_signer.is_none() || signer_trust == SignerTrust::PathValidated);
    let has_archive_ts = has_valid_sig_ts
        && has_ltv
        && artifacts.archive_timestamps.iter().any(|tok| {
            let ev = timestamp::verify_archive_timestamp_token(tok, augmented_tsa.as_ref());
            ev.check == SignatureCheck::Match
                && (augmented_tsa.is_none() || ev.trusted_interval().is_some())
        });

    let level = if !verified.has_certificate_binding {
        CadesLevel::BasicCms
    } else if has_valid_sig_ts && has_ltv && has_archive_ts {
        CadesLevel::BaselineLta
    } else if has_valid_sig_ts && has_ltv {
        CadesLevel::BaselineLt
    } else if has_valid_sig_ts {
        CadesLevel::BaselineT
    } else {
        CadesLevel::BaselineB
    };

    let sig_alg_oid = signer_info.signature_algorithm.oid.to_string();
    let digest_alg_oid = signer_info.digest_alg.oid.to_string();
    let eidas = match (trust_pool, certificate_path.as_ref()) {
        (Some(pool), Some(path)) => Some(crate::eidas::evaluate_eidas_signature_with_algs(
            &SignatureCheck::Match,
            path,
            &verified.certificate,
            best_ts,
            pool,
            crypto_policy,
            &[sig_alg_oid.as_str(), digest_alg_oid.as_str()],
        )),
        _ => None,
    };

    let embedded_certificates = EmbeddedCertificate::for_signers(
        std::slice::from_ref(&verified.certificate),
        &verified.intermediates,
    );

    CadesVerificationReport {
        integrity: SignatureCheck::Match,
        signer_trust,
        level,
        signed_attributes,
        certificate_path,
        historical_certificate_path,
        signature_timestamps,
        archive_timestamp_count: artifacts.archive_timestamps.len(),
        embedded_ltv_counts,
        embedded_certificates,
        eidas,
    }
}

fn extract_signed_attributes(
    attrs: &Attributes,
    has_signing_certificate_v2: bool,
) -> CadesSignedAttributes {
    let signing_time_unix = cms::attribute(attrs, OID_SIGNING_TIME)
        .ok()
        .flatten()
        .and_then(|any| any.decode_as::<Time>().ok())
        .map(|t| t.to_unix_duration().as_secs());

    let has_algorithm_protection = cms::attribute(attrs, OID_ALGORITHM_PROTECTION)
        .ok()
        .flatten()
        .is_some();

    let signature_policy_oid = cms::attribute(attrs, OID_SIGNATURE_POLICY_ID)
        .ok()
        .flatten()
        .and_then(|any| {
            let der = any.to_der().ok()?;
            extract_first_oid_in_sequence(&der)
        });

    let content_mime_type = cms::attribute(attrs, OID_ETSI_MIME_TYPE)
        .ok()
        .flatten()
        .and_then(|any| std::str::from_utf8(any.value()).ok().map(str::to_owned));

    CadesSignedAttributes {
        signing_time_unix,
        has_signing_certificate_v2,
        has_algorithm_protection,
        signature_policy_oid,
        content_mime_type,
    }
}

fn extract_unsigned_artifacts(
    signed_data: &SignedData,
    signer_info: &SignerInfo,
) -> CadesUnsignedArtifacts {
    let mut out = CadesUnsignedArtifacts::default();

    // 1. Extract CRLs and OCSP responses from SignedData.crls (CAdES-B-LT standard placement).
    if let Some(ref crls) = signed_data.crls {
        for choice in crls.0.iter() {
            match choice {
                RevocationInfoChoice::Crl(crl) => {
                    if out.crl_values.len() < MAX_TRUST_INPUTS_PER_TYPE
                        && let Ok(der) = crl.to_der()
                        && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
                        && !out.crl_values.contains(&der)
                    {
                        out.crl_values.push(der);
                    }
                }
                RevocationInfoChoice::Other(other) => {
                    if out.ocsp_values.len() < MAX_TRUST_INPUTS_PER_TYPE {
                        if other.other_format.oid == OID_RI_OCSP_RESPONSE {
                            if let Ok(der) = other.other.to_der()
                                && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
                                && !out.ocsp_values.contains(&der)
                            {
                                out.ocsp_values.push(der);
                            }
                        } else if other.other_format.oid == OID_OCSP_BASIC
                            && let Ok(basic_der) = other.other.to_der()
                            && basic_der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
                        {
                            let wrapped = wrap_basic_ocsp_response(&basic_der);
                            if !out.ocsp_values.contains(&wrapped) {
                                out.ocsp_values.push(wrapped);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Extract unsigned attributes from SignerInfo.unsignedAttrs.
    let Some(ref unsigned) = signer_info.unsigned_attrs else {
        return out;
    };

    for val in cms::attribute_values(unsigned, OID_SIGNATURE_TIMESTAMP) {
        if out.signature_timestamps.len() >= MAX_TRUST_INPUTS_PER_TYPE {
            break;
        }
        if let Ok(der) = val.to_der()
            && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
        {
            out.signature_timestamps.push(der);
        }
    }

    for oid_ats in [OID_ARCHIVE_TIMESTAMP_V3, OID_ARCHIVE_TIMESTAMP_V2] {
        for val in cms::attribute_values(unsigned, oid_ats) {
            if out.archive_timestamps.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                break;
            }
            if let Ok(der) = val.to_der()
                && der.len() <= MAX_REVOCATION_EVIDENCE_BYTES
            {
                out.archive_timestamps.push(der);
            }
        }
    }

    for val in cms::attribute_values(unsigned, OID_CERTIFICATE_VALUES) {
        if let Ok(seq_der) = val.to_der() {
            for cert_der in extract_sequence_elements(&seq_der) {
                if out.certificate_values.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    break;
                }
                if cert_der.len() <= MAX_CERTIFICATE_BYTES
                    && !out.certificate_values.contains(&cert_der)
                {
                    out.certificate_values.push(cert_der);
                }
            }
        }
    }

    for val in cms::attribute_values(unsigned, OID_REVOCATION_VALUES) {
        if let Ok(rev_der) = val.to_der() {
            extract_revocation_values_attr(&rev_der, &mut out.crl_values, &mut out.ocsp_values);
        }
    }

    out
}

fn extract_first_oid_in_sequence(der: &[u8]) -> Option<String> {
    let (0x30, body, _) = read_der_tlv(der)? else {
        return None;
    };
    let (0x06, _, end_slice) = read_der_tlv_with_full(body)? else {
        return None;
    };
    ObjectIdentifier::from_der(end_slice)
        .ok()
        .map(|o: ObjectIdentifier| o.to_string())
}

fn extract_sequence_elements(seq_der: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some((0x30, mut body, _)) = read_der_tlv(seq_der) else {
        return out;
    };
    while !body.is_empty() {
        let Some((_, _, full)) = read_der_tlv_with_full(body) else {
            break;
        };
        out.push(full.to_vec());
        body = &body[full.len()..];
    }
    out
}

/// Parse `RevocationValues ::= SEQUENCE { crlVals [0] EXPLICIT SEQUENCE OF CertificateList OPTIONAL,
/// ocspVals [1] EXPLICIT SEQUENCE OF BasicOCSPResponse OPTIONAL, ... }`.
fn extract_revocation_values_attr(
    rev_der: &[u8],
    crl_out: &mut Vec<Vec<u8>>,
    ocsp_out: &mut Vec<Vec<u8>>,
) {
    let Some((0x30, mut body, _)) = read_der_tlv(rev_der) else {
        return;
    };
    while !body.is_empty() {
        let Some((tag, inner, rest)) = read_der_tlv(body) else {
            break;
        };
        body = rest;
        if tag == 0xA0 {
            for crl_der in extract_sequence_elements(inner) {
                if crl_out.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    break;
                }
                if crl_der.len() <= MAX_REVOCATION_EVIDENCE_BYTES && !crl_out.contains(&crl_der) {
                    crl_out.push(crl_der);
                }
            }
        } else if tag == 0xA1 {
            for basic_der in extract_sequence_elements(inner) {
                if ocsp_out.len() >= MAX_TRUST_INPUTS_PER_TYPE {
                    break;
                }
                if basic_der.len() <= MAX_REVOCATION_EVIDENCE_BYTES {
                    let wrapped = wrap_basic_ocsp_response(&basic_der);
                    if !ocsp_out.contains(&wrapped) {
                        ocsp_out.push(wrapped);
                    }
                }
            }
        }
    }
}

/// Wrap a DER `BasicOCSPResponse` into an RFC 6960 `OCSPResponse` (`successful`).
fn wrap_basic_ocsp_response(basic_der: &[u8]) -> Vec<u8> {
    // OCSPResponse ::= SEQUENCE {
    //   responseStatus ENUMERATED (0),
    //   responseBytes [0] EXPLICIT SEQUENCE {
    //     responseType OBJECT IDENTIFIER (1.3.6.1.5.5.7.48.1.1),
    //     response OCTET STRING (basic_der)
    //   }
    // }
    const STATUS_SUCCESSFUL: &[u8] = &[0x0A, 0x01, 0x00];
    const OID_BASIC_TLV: &[u8] = &[
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ];

    let resp_octets = encode_der_tlv(0x04, basic_der);
    let mut rb_body = Vec::with_capacity(OID_BASIC_TLV.len() + resp_octets.len());
    rb_body.extend_from_slice(OID_BASIC_TLV);
    rb_body.extend_from_slice(&resp_octets);
    let rb_seq = encode_der_tlv(0x30, &rb_body);
    let ctx0 = encode_der_tlv(0xA0, &rb_seq);

    let mut outer = Vec::with_capacity(STATUS_SUCCESSFUL.len() + ctx0.len());
    outer.extend_from_slice(STATUS_SUCCESSFUL);
    outer.extend_from_slice(&ctx0);
    encode_der_tlv(0x30, &outer)
}

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let bytes = (len as u32).to_be_bytes();
        out.extend_from_slice(&bytes[1..]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let mut val = 0usize;
        for &b in data.get(2..2 + count)? {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    Some((tag, data.get(header_len..end)?, data.get(end..)?))
}

fn read_der_tlv_with_full(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, body, rest) = read_der_tlv(data)?;
    let used = data.len().checked_sub(rest.len())?;
    Some((tag, body, data.get(..used)?))
}

/// Verify that `der` is a structurally well-formed RFC 6960 `OCSPResponse`
/// with `responseStatus == successful (0)` and a `BasicOCSPResponse` payload.
fn is_structurally_valid_ocsp_response(der: &[u8]) -> bool {
    let Some((0x30, body, rest)) = read_der_tlv(der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Some((0x0A, status_val, after_status)) = read_der_tlv(body) else {
        return false;
    };
    if status_val != [0x00] {
        return false;
    }
    let Some((0xA0, ctx_body, after_ctx)) = read_der_tlv(after_status) else {
        return false;
    };
    if !after_ctx.is_empty() {
        return false;
    }
    let Some((0x30, rb_body, rb_rest)) = read_der_tlv(ctx_body) else {
        return false;
    };
    if !rb_rest.is_empty() {
        return false;
    }
    let Some((0x06, _, oid_full)) = read_der_tlv_with_full(rb_body) else {
        return false;
    };
    if ObjectIdentifier::from_der(oid_full).ok() != Some(OID_OCSP_BASIC) {
        return false;
    }
    let Some((0x04, basic_der, after_resp)) = read_der_tlv(&rb_body[oid_full.len()..]) else {
        return false;
    };
    if !after_resp.is_empty() {
        return false;
    }
    let Some((0x30, basic_body, basic_rest)) = read_der_tlv(basic_der) else {
        return false;
    };
    if !basic_rest.is_empty() {
        return false;
    }
    let Some((0x30, _, after_tbs)) = read_der_tlv(basic_body) else {
        return false;
    };
    let Some((0x30, _, after_alg)) = read_der_tlv(after_tbs) else {
        return false;
    };
    let Some((0x03, sig_bits, _)) = read_der_tlv(after_alg) else {
        return false;
    };
    !sig_bits.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_three_byte_der_length_with_0x83() {
        let body = vec![0xAAu8; 0x01_2345];
        let encoded = encode_der_tlv(0x04, &body);
        assert_eq!(&encoded[..5], &[0x04, 0x83, 0x01, 0x23, 0x45]);
        assert_eq!(encoded.len(), 5 + body.len());
        let (tag, decoded_body, rest) = read_der_tlv(&encoded).expect("read tlv");
        assert_eq!(tag, 0x04);
        assert_eq!(decoded_body.len(), body.len());
        assert!(rest.is_empty());
    }
}
