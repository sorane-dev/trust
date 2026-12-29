// SPDX-License-Identifier: MIT OR Apache-2.0

//! EUDI Wallet (`ETSI TS 119 412-6`) certificate profile inspection.
//!
//! Inspects X.509 certificates issued to EU Digital Identity Wallet ecosystem entities
//! (PID Providers, Wallet Providers, QEAA / PuB-EAA / EAA Providers, and Wallet Relying
//! Parties) without external I/O or extra crate dependencies.

use serde::{Deserialize, Serialize};

use crate::{
    error::TrustError,
    trust_list::{TrustServiceCategory, parse_iso8601_utc_unix},
    x509::{
        AuthorityAccessInfo, QcType, SemanticIdentifier,
        extract_subject_semantic_identifiers_from_der, parse_authority_access_from_der,
        parse_qc_statements_from_der, parse_x509_der,
    },
};

/// EUDI Wallet ecosystem entity role per `ETSI TS 119 412-6` and `ETSI TS 119 602`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EudiCertRole {
    /// Person Identification Data (PID) Provider certificate.
    PidProvider,
    /// EUDI Wallet Provider certificate.
    WalletProvider,
    /// Qualified Electronic Attestation of Attributes (QEAA) Provider certificate.
    QeaaProvider,
    /// Public-sector-body EAA (PuB-EAA) Provider certificate.
    PubEaaProvider,
    /// Non-qualified Electronic Attestation of Attributes (EAA) Provider certificate.
    EaaProvider,
    /// Wallet Relying Party Access Certificate (WRPAC).
    WrpAccess,
    /// Wallet Relying Party Registration Certificate (WRPRC).
    WrpRegistration,
}

impl EudiCertRole {
    /// Return the expected [`TrustServiceCategory`] values in an ETSI TS 119 602 LoTE
    /// or ETSI TS 119 612 TLv6 trusted list for this EUDI Wallet role.
    pub const fn expected_service_categories(self) -> &'static [TrustServiceCategory] {
        match self {
            Self::PidProvider => &[TrustServiceCategory::PidIssuance],
            Self::WalletProvider => &[TrustServiceCategory::WalletProvider],
            Self::QeaaProvider => &[TrustServiceCategory::Qeaa, TrustServiceCategory::CaQc],
            Self::PubEaaProvider => &[TrustServiceCategory::PubEaa],
            Self::EaaProvider => &[TrustServiceCategory::Eaa],
            Self::WrpAccess => &[TrustServiceCategory::WrpAccessCa],
            Self::WrpRegistration => &[
                TrustServiceCategory::WrpRegistrationProvider,
                TrustServiceCategory::Registrar,
            ],
        }
    }

    /// Human-readable label for audit reports and UI.
    pub const fn label(self) -> &'static str {
        match self {
            Self::PidProvider => "PID Provider",
            Self::WalletProvider => "Wallet Provider",
            Self::QeaaProvider => "QEAA Provider",
            Self::PubEaaProvider => "PuB-EAA Provider",
            Self::EaaProvider => "EAA Provider",
            Self::WrpAccess => "Wallet Relying Party Access (WRPAC)",
            Self::WrpRegistration => "Wallet Relying Party Registration (WRPRC)",
        }
    }
}

/// Compliance inspection report produced by [`inspect_eudi_wallet_cert_profile`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EudiCertProfileReport {
    /// Target EUDI Wallet role inspected against.
    pub role: EudiCertRole,
    /// True when no mandatory `ETSI TS 119 412-6` profile violations were detected.
    pub compliant: bool,
    /// Mandatory profile violations (`compliant == findings.is_empty()`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    /// Non-fatal recommendations or informational observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
    /// ETSI EN 319 412-1 semantic identifiers extracted from the certificate Subject DN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_semantic_identifiers: Vec<SemanticIdentifier>,
    /// True if `QCStatements` asserts `id-etsi-qcs-QcCompliance` (`0.4.0.1862.1.1`).
    pub has_qc_compliance: bool,
    /// Authority Information Access (AIA) and CRL Distribution Points (CDP) URIs.
    pub authority_access: AuthorityAccessInfo,
}

/// Inspect a DER-encoded X.509 certificate against `ETSI TS 119 412-6` EUDI Wallet entity
/// certificate profile essentials.
///
/// Checks:
/// - Structural X.509 DER validity and parseable `notBefore`/`notAfter` validity window.
/// - Presence of an `ETSI EN 319 412-1` semantic `organizationIdentifier` (`2.5.4.97`)
///   in the Subject DN for legal-entity accountability.
/// - Presence of `QCStatements` `id-etsi-qcs-QcCompliance` for [`EudiCertRole::QeaaProvider`].
/// - Non-CA `BasicConstraints` and signing `KeyUsage` (`digitalSignature` or
///   `contentCommitment`) when the `verification` feature is enabled.
/// - Advisories for missing AIA / CDP revocation endpoints.
pub fn inspect_eudi_wallet_cert_profile(
    cert_der: &[u8],
    role: EudiCertRole,
) -> Result<EudiCertProfileReport, TrustError> {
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

    let subject_semantic_identifiers = extract_subject_semantic_identifiers_from_der(cert_der);
    let has_org_semantic_id = subject_semantic_identifiers
        .iter()
        .any(|id| id.attribute == "organizationIdentifier");
    if !has_org_semantic_id {
        findings.push(format!(
            "{} certificate is missing an ETSI EN 319 412-1 semantic organizationIdentifier (2.5.4.97)",
            role.label()
        ));
    }

    let qc = parse_qc_statements_from_der(cert_der);
    let has_qc_compliance = qc.as_ref().is_some_and(|q| q.qc_compliance);
    if role == EudiCertRole::QeaaProvider && !has_qc_compliance {
        findings.push(
            "QEAA Provider certificate is missing QCStatements id-etsi-qcs-QcCompliance (0.4.0.1862.1.1)"
                .into(),
        );
    }
    if role == EudiCertRole::QeaaProvider
        && let Some(ref q) = qc
        && !q.qc_types.is_empty()
        && !q.qc_types.contains(&QcType::ESeal)
    {
        advisories.push(
            "QEAA Provider certificate declares QcType without id-etsi-qct-eseal (0.4.0.1862.1.6.2)"
                .into(),
        );
    }

    let authority_access = parse_authority_access_from_der(cert_der).unwrap_or_default();
    if authority_access.ocsp_urls.is_empty() && authority_access.crl_distribution_points.is_empty()
    {
        advisories.push(
            "certificate contains neither OCSP AIA nor CRL Distribution Points for revocation checking"
                .into(),
        );
    }
    if authority_access.ca_issuers_urls.is_empty() {
        advisories.push("certificate does not advertise an AIA caIssuers URI".into());
    }

    #[cfg(feature = "verification")]
    check_x509_extensions_for_eudi(cert_der, role, &mut findings)?;

    let compliant = findings.is_empty();
    Ok(EudiCertProfileReport {
        role,
        compliant,
        findings,
        advisories,
        subject_semantic_identifiers,
        has_qc_compliance,
        authority_access,
    })
}

#[cfg(feature = "verification")]
fn check_x509_extensions_for_eudi(
    cert_der: &[u8],
    role: EudiCertRole,
    findings: &mut Vec<String>,
) -> Result<(), TrustError> {
    use x509_cert::{
        Certificate,
        der::{Decode, asn1::ObjectIdentifier},
        ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    };

    const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
    const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

    let cert = Certificate::from_der(cert_der).map_err(|err| {
        TrustError::CertificateValidation(format!("X.509 DER decode failed: {err}"))
    })?;
    let Some(exts) = cert.tbs_certificate().extensions() else {
        return Ok(());
    };
    for ext in exts {
        if ext.extn_id == OID_BASIC_CONSTRAINTS
            && let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes())
            && bc.ca
        {
            findings.push(format!(
                "{} certificate must be an end-entity certificate (BasicConstraints cA=true)",
                role.label()
            ));
        }
        if ext.extn_id == OID_KEY_USAGE
            && let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes())
        {
            let has_signing = ku.0.contains(KeyUsages::DigitalSignature)
                || ku.0.contains(KeyUsages::NonRepudiation);
            if !has_signing {
                findings.push(format!(
                    "{} certificate KeyUsage must assert digitalSignature or contentCommitment",
                    role.label()
                ));
            }
        }
    }
    Ok(())
}
