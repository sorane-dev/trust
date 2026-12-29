// SPDX-License-Identifier: MIT OR Apache-2.0

//! C2PA Content Credentials (`C2PA Technical Specification 2.2–2.5` & `C2PA Certificate Policy v0.2`)
//! trust-list ingestion and X.509 certificate profile inspection.
//!
//! Per `sorane-trust`'s Sans-IO, format-agnostic scope, this module covers **PKI trust lists
//! and X.509 certificate profiles** (`C2PA-TRUST-LIST.pem` / `.json`, `C2PA-TSA-TRUST-LIST.pem`
//! / `.json`, CAWG identity signers, `c2pa-kp-claimSigning` EKU, Assurance Level, and CPL Record ID)
//! without pulling in media container, JUMBF, or assertion-schema parsers.

use serde::{Deserialize, Serialize};

use crate::{
    error::TrustError,
    lote::parse_lote_json,
    trust_list::{
        TrustListPool, TrustListSnapshot, TrustListVerificationMeta, TrustServiceCategory,
        TrustServiceRecord, VerifiedTrustList, parse_iso8601_utc_unix, parse_pem_certificates,
    },
    x509::{
        AuthorityAccessInfo, decode_asn1_string, decode_oid, find_x509_extension_value,
        find_x509_extension_with_critical, parse_authority_access_from_der, parse_x509_der,
        read_tlv,
    },
};

/// C2PA Certificate Policy OID (`1.3.6.1.4.1.62558.1.1`).
pub const C2PA_OID_CERT_POLICY: &str = "1.3.6.1.4.1.62558.1.1";

/// C2PA Claim Signing Extended Key Usage OID (`c2pa-kp-claimSigning`, `1.3.6.1.4.1.62558.2.1`).
pub const C2PA_OID_EKU_CLAIM_SIGNING: &str = "1.3.6.1.4.1.62558.2.1";

/// C2PA Assurance Level Extension OID (`1.3.6.1.4.1.62558.3`).
pub const C2PA_OID_ASSURANCE_LEVEL_EXT: &str = "1.3.6.1.4.1.62558.3";

/// C2PA Assurance Level 1 OID (`1.3.6.1.4.1.62558.3.10`).
pub const C2PA_OID_ASSURANCE_LEVEL_1: &str = "1.3.6.1.4.1.62558.3.10";

/// C2PA Assurance Level 2 OID (`1.3.6.1.4.1.62558.3.20`).
pub const C2PA_OID_ASSURANCE_LEVEL_2: &str = "1.3.6.1.4.1.62558.3.20";

/// C2PA Compliant Product List (CPL) Record ID Extension OID (`1.3.6.1.4.1.62558.4`).
pub const C2PA_OID_CPL_RECORD_ID_EXT: &str = "1.3.6.1.4.1.62558.4";

/// Official C2PA Conformance Program Claim-Signing Trust List (PEM) URL (metadata reference).
pub const C2PA_TRUST_LIST_PEM_URL: &str = "https://raw.githubusercontent.com/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TRUST-LIST.pem";

/// Official C2PA Conformance Program TSA Trust List (PEM) URL (metadata reference).
pub const C2PA_TSA_TRUST_LIST_PEM_URL: &str = "https://raw.githubusercontent.com/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TSA-TRUST-LIST.pem";

/// Official C2PA Conformance Program Claim-Signing Trust List (ETSI TS 119 602 LoTE JSON) URL.
pub const C2PA_TRUST_LIST_JSON_URL: &str = "https://raw.githubusercontent.com/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TRUST-LIST.json";

/// Official C2PA Conformance Program TSA Trust List (ETSI TS 119 602 LoTE JSON) URL.
pub const C2PA_TSA_TRUST_LIST_JSON_URL: &str = "https://raw.githubusercontent.com/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TSA-TRUST-LIST.json";

const OID_ANY_EKU: &str = "2.5.29.37.0";
const OID_EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
const OID_EKU_DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
const OID_EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";

/// C2PA Generator Product Assurance Level declared in a C2PA Claim Signing certificate.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum C2paAssuranceLevel {
    /// Assurance Level 1 (`1.3.6.1.4.1.62558.3.10`).
    Level1,
    /// Assurance Level 2 (`1.3.6.1.4.1.62558.3.20`).
    Level2,
    /// Unrecognized assurance level OID or value.
    Other(String),
}

/// Target role for [`inspect_c2pa_cert_profile`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum C2paCertRole {
    /// C2PA Claim Signing end-entity certificate (`c2pa-kp-claimSigning`).
    ClaimSigner,
    /// C2PA RFC 3161 Timestamp Authority end-entity certificate (`id-kp-timeStamping`).
    TimestampAuthority,
    /// Creator Assertions Working Group (CAWG) X.509 identity assertion signer certificate.
    CawgIdentitySigner,
}

impl C2paCertRole {
    /// Human-readable label for audit reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ClaimSigner => "C2PA Claim Signer",
            Self::TimestampAuthority => "C2PA Timestamp Authority",
            Self::CawgIdentitySigner => "CAWG Identity Signer",
        }
    }
}

/// Compliance inspection report produced by [`inspect_c2pa_cert_profile`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2paCertProfileReport {
    /// Target C2PA certificate role inspected against.
    pub role: C2paCertRole,
    /// True when no mandatory C2PA certificate profile violations were detected.
    pub compliant: bool,
    /// Mandatory profile violations (`compliant == findings.is_empty()`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    /// Non-fatal recommendations or informational observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
    /// True if EKU includes `c2pa-kp-claimSigning` (`1.3.6.1.4.1.62558.2.1`).
    pub has_c2pa_claim_signing_eku: bool,
    /// True if Certificate Policies includes `1.3.6.1.4.1.62558.1.1`.
    pub has_c2pa_certificate_policy: bool,
    /// Extracted C2PA Assurance Level, if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_level: Option<C2paAssuranceLevel>,
    /// Extracted C2PA Compliant Product List (CPL) Record ID, if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpl_record_id: Option<String>,
    /// Extracted AIA / CDP revocation and issuer endpoints.
    pub authority_access: AuthorityAccessInfo,
}

/// Inspect a DER-encoded X.509 certificate against `C2PA Technical Specification 2.2–2.5`
/// and `C2PA Certificate Policy v0.2` certificate profile essentials.
///
/// Works in pure Rust with zero external crypto dependencies (including `--no-default-features`).
pub fn inspect_c2pa_cert_profile(
    cert_der: &[u8],
    role: C2paCertRole,
) -> Result<C2paCertProfileReport, TrustError> {
    let summary = parse_x509_der(cert_der).ok_or_else(|| {
        TrustError::CertificateValidation("invalid or oversized X.509 DER certificate".into())
    })?;

    let mut findings = Vec::new();
    let mut advisories = Vec::new();

    match (
        summary
            .not_before
            .as_deref()
            .and_then(parse_iso8601_utc_unix),
        summary
            .not_after
            .as_deref()
            .and_then(parse_iso8601_utc_unix),
    ) {
        (Some(nb), Some(na)) if nb <= na => {}
        (Some(_), Some(_)) => {
            findings.push("certificate validity window is inverted (notBefore > notAfter)".into());
        }
        _ => {
            findings.push("certificate is missing a parseable validity period".into());
        }
    }

    // BasicConstraints (2.5.29.19): end-entity required (cA must not be TRUE).
    if is_ca_basic_constraints(cert_der) {
        findings.push(format!(
            "{} certificate must be an end-entity certificate (BasicConstraints cA=true)",
            role.label()
        ));
    }

    // KeyUsage (2.5.29.15): digitalSignature required for signing roles.
    if let Some(has_digital_sig) = parse_key_usage_digital_signature(cert_der) {
        if !has_digital_sig {
            findings.push(format!(
                "{} certificate KeyUsage must assert digitalSignature",
                role.label()
            ));
        }
    } else if role == C2paCertRole::ClaimSigner {
        findings.push("C2PA Claim Signer certificate is missing KeyUsage extension".into());
    }

    // ExtendedKeyUsage (2.5.29.37)
    let (eku_critical, ekus) = parse_eku_oids(cert_der);
    let has_any_eku = ekus.iter().any(|oid| oid == OID_ANY_EKU);
    let has_c2pa_claim_signing_eku = ekus.iter().any(|oid| oid == C2PA_OID_EKU_CLAIM_SIGNING);

    match role {
        C2paCertRole::ClaimSigner => {
            if ekus.is_empty() {
                findings.push("C2PA Claim Signer certificate is missing EKU extension".into());
            } else {
                if has_any_eku {
                    findings.push(
                        "C2PA Claim Signer certificate MUST NOT assert anyExtendedKeyUsage (2.5.29.37.0)"
                            .into(),
                    );
                }
                if !has_c2pa_claim_signing_eku {
                    findings.push(format!(
                        "C2PA Claim Signer certificate EKU is missing c2pa-kp-claimSigning ({C2PA_OID_EKU_CLAIM_SIGNING})"
                    ));
                }
            }
        }
        C2paCertRole::TimestampAuthority => {
            if !eku_critical || ekus.as_slice() != [OID_EKU_TIME_STAMPING] {
                findings.push(
                    "C2PA TSA certificate MUST have a critical EKU exclusively equal to id-kp-timeStamping (1.3.6.1.5.5.7.3.8)"
                        .into(),
                );
            }
        }
        C2paCertRole::CawgIdentitySigner => {
            if ekus.is_empty() {
                findings.push("CAWG Identity Signer certificate is missing EKU extension".into());
            } else {
                if has_any_eku {
                    findings.push(
                        "CAWG Identity Signer certificate MUST NOT assert anyExtendedKeyUsage"
                            .into(),
                    );
                }
                let allowed = ekus.iter().any(|oid| {
                    matches!(
                        oid.as_str(),
                        C2PA_OID_EKU_CLAIM_SIGNING
                            | OID_EKU_DOCUMENT_SIGNING
                            | OID_EKU_EMAIL_PROTECTION
                    )
                });
                if !allowed {
                    findings.push(
                        "CAWG Identity Signer EKU must include documentSigning, emailProtection, or c2pa-kp-claimSigning"
                            .into(),
                    );
                }
            }
        }
    }

    // CertificatePolicies (2.5.29.32)
    let policies = parse_certificate_policy_oids(cert_der);
    let has_c2pa_certificate_policy = policies.iter().any(|oid| oid == C2PA_OID_CERT_POLICY);

    // Assurance Level (extension 1.3.6.1.4.1.62558.3 or policy OID .3.10 / .3.20)
    let assurance_level = parse_c2pa_assurance_level(cert_der).or_else(|| {
        if policies.iter().any(|oid| oid == C2PA_OID_ASSURANCE_LEVEL_2) {
            Some(C2paAssuranceLevel::Level2)
        } else if policies.iter().any(|oid| oid == C2PA_OID_ASSURANCE_LEVEL_1) {
            Some(C2paAssuranceLevel::Level1)
        } else {
            None
        }
    });

    // CPL Record ID (extension 1.3.6.1.4.1.62558.4)
    let cpl_record_id = parse_c2pa_cpl_record_id(cert_der);

    if role == C2paCertRole::ClaimSigner {
        if !has_c2pa_certificate_policy {
            advisories.push(format!(
                "certificate does not declare C2PA Certificate Policy OID ({C2PA_OID_CERT_POLICY})"
            ));
        }
        if assurance_level.is_none() {
            advisories.push(format!(
                "certificate does not declare a C2PA Assurance Level ({C2PA_OID_ASSURANCE_LEVEL_EXT})"
            ));
        }
        if cpl_record_id.is_none() {
            advisories.push(format!(
                "certificate does not declare a C2PA CPL Record ID ({C2PA_OID_CPL_RECORD_ID_EXT})"
            ));
        }
    }

    let authority_access = parse_authority_access_from_der(cert_der).unwrap_or_default();
    if authority_access.ocsp_urls.is_empty() && authority_access.crl_distribution_points.is_empty()
    {
        advisories.push(
            "certificate contains neither OCSP AIA nor CRL Distribution Points for revocation checking"
                .into(),
        );
    }

    Ok(C2paCertProfileReport {
        role,
        compliant: findings.is_empty(),
        findings,
        advisories,
        has_c2pa_claim_signing_eku,
        has_c2pa_certificate_policy,
        assurance_level,
        cpl_record_id,
        authority_access,
    })
}

/// Parse a PEM-encoded C2PA trust anchor bundle (`C2PA-TRUST-LIST.pem` or
/// `C2PA-TSA-TRUST-LIST.pem`, or a CAWG PEM anchor bundle) into a [`TrustListSnapshot`].
pub fn parse_c2pa_trust_list_pem(pem: &str, is_tsa: bool) -> Result<TrustListSnapshot, TrustError> {
    let ders = parse_pem_certificates(pem)?;
    let (tsl_type, svc_type_uri, category) = if is_tsa {
        (
            "urn:c2pa:trust-list:tsa",
            "urn:c2pa:svctype:tsa",
            TrustServiceCategory::C2paTsa,
        )
    } else {
        (
            "urn:c2pa:trust-list:claim-signing",
            "urn:c2pa:svctype:claim-signing-ca",
            TrustServiceCategory::C2paClaimSigningCa,
        )
    };

    let mut services = Vec::with_capacity(ders.len());
    for der in ders {
        let summary = parse_x509_der(&der);
        let org = summary
            .as_ref()
            .and_then(|s| s.subject_org.clone().or_else(|| s.subject_cn.clone()))
            .unwrap_or_else(|| "C2PA Trust Anchor".to_owned());
        let name = summary
            .as_ref()
            .and_then(|s| s.subject_cn.clone().or_else(|| s.subject.clone()))
            .unwrap_or_else(|| org.clone());
        let mut rec = TrustServiceRecord::new_lote(
            org,
            name,
            svc_type_uri,
            Some("trusted".to_owned()),
            None,
            vec![der],
            Vec::new(),
        );
        rec.category = category.clone();
        services.push(rec);
    }

    Ok(TrustListSnapshot {
        tsl_version: Some("1".to_owned()),
        tsl_type: Some(tsl_type.to_owned()),
        scheme_operator: Some(
            "Coalition for Content Provenance and Authenticity (C2PA)".to_owned(),
        ),
        territory: Some("C2PA".to_owned()),
        services,
        ..TrustListSnapshot::default()
    })
}

/// Parse an official C2PA Conformance Trust List JSON file (`C2PA-TRUST-LIST.json` or
/// `C2PA-TSA-TRUST-LIST.json`, which follows the ETSI TS 119 602 LoTE JSON schema)
/// into a [`TrustListSnapshot`].
pub fn parse_c2pa_trust_list_json(
    json_bytes: &[u8],
    is_tsa: bool,
) -> Result<TrustListSnapshot, TrustError> {
    let mut snapshot = parse_lote_json(json_bytes)?;
    let default_category = if is_tsa {
        TrustServiceCategory::C2paTsa
    } else {
        TrustServiceCategory::C2paClaimSigningCa
    };
    if snapshot.territory.is_none() {
        snapshot.territory = Some("C2PA".to_owned());
    }
    if snapshot.tsl_type.is_none() {
        snapshot.tsl_type = Some(if is_tsa {
            "urn:c2pa:trust-list:tsa".to_owned()
        } else {
            "urn:c2pa:trust-list:claim-signing".to_owned()
        });
    }
    for svc in &mut snapshot.services {
        if svc.category == TrustServiceCategory::Other
            || (is_tsa && !svc.category.is_tsa())
            || (!is_tsa && !svc.category.is_ca())
        {
            svc.category = default_category.clone();
        }
    }
    Ok(snapshot)
}

/// Convenience loader that parses C2PA Claim-Signing and optional C2PA TSA trust lists
/// (each auto-detected as PEM or ETSI TS 119 602 LoTE JSON) and inserts them into a
/// [`TrustListPool`].
///
/// Note: Official C2PA Conformance trust lists are distributed over HTTPS as unsigned
/// PEM/JSON files; callers should verify transport integrity or pin digests via
/// [`crate::trust_list::verify_pinned_der_entries`] before calling this helper.
pub fn load_c2pa_trust_lists_into_pool(
    pool: &mut TrustListPool,
    claim_trust_list: &[u8],
    tsa_trust_list: Option<&[u8]>,
    verified_at_unix: u64,
    source_url: Option<String>,
) -> Result<(), TrustError> {
    let (claim_snap, claim_fmt) = parse_c2pa_auto(claim_trust_list, false)?;
    let claim_vtl = VerifiedTrustList::from_verified_signature(
        claim_snap,
        TrustListVerificationMeta {
            signature_format: claim_fmt.to_owned(),
            signer_cert_sha256: None,
            verified_at_unix,
            source_url: source_url.clone(),
        },
    )?;
    pool.insert_or_update(claim_vtl)?;

    if let Some(tsa_bytes) = tsa_trust_list {
        let (tsa_snap, tsa_fmt) = parse_c2pa_auto(tsa_bytes, true)?;
        let tsa_vtl = VerifiedTrustList::from_verified_signature(
            tsa_snap,
            TrustListVerificationMeta {
                signature_format: tsa_fmt.to_owned(),
                signer_cert_sha256: None,
                verified_at_unix,
                source_url,
            },
        )?;
        pool.insert_or_update(tsa_vtl)?;
    }

    Ok(())
}

fn parse_c2pa_auto(
    bytes: &[u8],
    is_tsa: bool,
) -> Result<(TrustListSnapshot, &'static str), TrustError> {
    let trimmed = std::str::from_utf8(bytes)
        .map(str::trim_start)
        .unwrap_or("");
    if trimmed.starts_with('{') {
        Ok((
            parse_c2pa_trust_list_json(bytes, is_tsa)?,
            "c2pa-trust-list-json",
        ))
    } else if let Ok(text) = std::str::from_utf8(bytes) {
        Ok((
            parse_c2pa_trust_list_pem(text, is_tsa)?,
            "c2pa-trust-list-pem",
        ))
    } else {
        Err(TrustError::CertificateValidation(
            "C2PA trust list must be UTF-8 PEM or ETSI TS 119 602 LoTE JSON".into(),
        ))
    }
}

fn is_ca_basic_constraints(cert_der: &[u8]) -> bool {
    let Some(val) = find_x509_extension_value(cert_der, "2.5.29.19") else {
        return false;
    };
    let Some((0x30, body, _)) = read_tlv(val) else {
        return false;
    };
    if let Some((0x01, bool_bytes, _)) = read_tlv(body) {
        return bool_bytes.first().copied().unwrap_or(0) != 0;
    }
    false
}

fn parse_key_usage_digital_signature(cert_der: &[u8]) -> Option<bool> {
    let val = find_x509_extension_value(cert_der, "2.5.29.15")?;
    let (0x03, bits, _) = read_tlv(val)? else {
        return None;
    };
    // BIT STRING: first octet is unused-bits count, second octet bit 0 (0x80) is digitalSignature.
    let first_byte = bits.get(1).copied()?;
    Some((first_byte & 0x80) != 0)
}

fn parse_eku_oids(cert_der: &[u8]) -> (bool, Vec<String>) {
    let Some((critical, val)) = find_x509_extension_with_critical(cert_der, "2.5.29.37") else {
        return (false, Vec::new());
    };
    let Some((0x30, mut seq, _)) = read_tlv(val) else {
        return (critical, Vec::new());
    };
    let mut out = Vec::new();
    while !seq.is_empty() {
        let Some((0x06, oid_bytes, rest)) = read_tlv(seq) else {
            break;
        };
        seq = rest;
        if let Some(oid) = decode_oid(oid_bytes) {
            out.push(oid);
        }
    }
    (critical, out)
}

fn parse_certificate_policy_oids(cert_der: &[u8]) -> Vec<String> {
    let Some(val) = find_x509_extension_value(cert_der, "2.5.29.32") else {
        return Vec::new();
    };
    let Some((0x30, mut seq, _)) = read_tlv(val) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while !seq.is_empty() {
        let Some((0x30, pi_body, rest)) = read_tlv(seq) else {
            break;
        };
        seq = rest;
        if let Some((0x06, oid_bytes, _)) = read_tlv(pi_body)
            && let Some(oid) = decode_oid(oid_bytes)
        {
            out.push(oid);
        }
    }
    out
}

fn parse_c2pa_assurance_level(cert_der: &[u8]) -> Option<C2paAssuranceLevel> {
    let val = find_x509_extension_value(cert_der, C2PA_OID_ASSURANCE_LEVEL_EXT)?;
    if let Some((tag, body, _)) = read_tlv(val) {
        match tag {
            0x06 => {
                let oid = decode_oid(body)?;
                return Some(classify_assurance_level(&oid));
            }
            0x02 => {
                let n = body.last().copied()?;
                return Some(match n {
                    1 | 10 => C2paAssuranceLevel::Level1,
                    2 | 20 => C2paAssuranceLevel::Level2,
                    other => C2paAssuranceLevel::Other(other.to_string()),
                });
            }
            0x0C | 0x13 | 0x16 => {
                let s = decode_asn1_string(tag, body)?;
                return Some(classify_assurance_level(&s));
            }
            0x30 => {
                if let Some((0x06, oid_bytes, _)) = read_tlv(body)
                    && let Some(oid) = decode_oid(oid_bytes)
                {
                    return Some(classify_assurance_level(&oid));
                }
            }
            _ => {}
        }
    }
    std::str::from_utf8(val)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(classify_assurance_level)
}

fn classify_assurance_level(raw: &str) -> C2paAssuranceLevel {
    let trimmed = raw.trim();
    match trimmed {
        C2PA_OID_ASSURANCE_LEVEL_1 | "1" | "10" | "AL1" | "al1" => C2paAssuranceLevel::Level1,
        C2PA_OID_ASSURANCE_LEVEL_2 | "2" | "20" | "AL2" | "al2" => C2paAssuranceLevel::Level2,
        other => C2paAssuranceLevel::Other(other.to_owned()),
    }
}

fn parse_c2pa_cpl_record_id(cert_der: &[u8]) -> Option<String> {
    let val = find_x509_extension_value(cert_der, C2PA_OID_CPL_RECORD_ID_EXT)?;
    if let Some((tag, body, _)) = read_tlv(val)
        && matches!(tag, 0x0C | 0x13 | 0x16 | 0x14 | 0x1E)
    {
        return decode_asn1_string(tag, body)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
    }
    std::str::from_utf8(val)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
