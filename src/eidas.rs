// SPDX-License-Identifier: MIT OR Apache-2.0

//! eIDAS qualification determination (`ETSI TS 119 615`, `ETSI TS 119 172-4`, CIR (EU) 2025/1945),
//! `ETSI EN 319 102-1` / `ETSI TS 119 102-2` validation report IR, and `ETSI TS 119 312`
//! cryptographic algorithm suitability policy.

use serde::{Deserialize, Serialize};

use crate::{
    trust_list::{
        AdditionalServiceInfo, EIDAS_ENFORCEMENT_UNIX_SECONDS, QualificationQualifier,
        TrustListPool, TrustServiceCategory, parse_iso8601_utc_unix,
    },
    x509::{QcStatements, QcType, parse_qc_statements_from_der, parse_x509_der},
};

#[cfg(feature = "verification")]
use crate::{
    certificate::EmbeddedCertificate,
    pki::{CertificatePathReport, CertificatePathStatus, RevocationStatus},
    timestamp::TimestampEvidence,
    validation::SignatureCheck,
};

const OID_QCP: &str = "0.4.0.1456.1.2";
const OID_QCP_PLUS: &str = "0.4.0.1456.1.1";

/// Top-level validation conclusion per `ETSI EN 319 102-1 v1.4.1` §5.1.3.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EtsiMainIndication {
    /// All validation constraints passed (`TOTAL-PASSED`).
    TotalPassed,
    /// A cryptographic, revocation, or structural check definitively failed (`TOTAL-FAILED`).
    TotalFailed,
    /// Available evidence did not conclusively prove validity or invalidity (`INDETERMINATE`).
    Indeterminate,
}

/// Detailed validation sub-indication per `ETSI EN 319 102-1 v1.4.1` §5.1.3.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EtsiSubIndication {
    /// Malformed signature or input format (`FORMAT_FAILURE`).
    FormatFailure,
    /// Document or attribute hash mismatch (`HASH_FAILURE`).
    HashFailure,
    /// Signature cryptographic verification failed (`SIG_CRYPTO_FAILURE`).
    SigCryptoFailure,
    /// Certificate was revoked (`REVOKED`).
    Revoked,
    /// Certificate expired without sufficient Proof of Existence (`OUT_OF_BOUNDS_NO_POE`).
    OutOfBoundsNoPoe,
    /// Certificate was not yet valid (`NOT_YET_VALID`).
    NotYetValid,
    /// No chain could be built to a trusted anchor (`NO_CERTIFICATE_CHAIN_FOUND`).
    NoCertificateChainFound,
    /// General certificate chain validation failure (`CERTIFICATE_CHAIN_GENERAL_FAILURE`).
    CertificateChainGeneralFailure,
    /// Revocation information is missing or stale relative to freshness policy (`REVOCATION_OUT_OF_BOUNDS_NO_POE`).
    RevocationOutOfBoundsNoPoe,
    /// Required cryptographic constraints (algorithm / key size) were violated (`CRYPTO_CONSTRAINTS_FAILURE`).
    CryptoConstraintsFailure,
    /// Cryptographic algorithm validity expired without earlier PoE (`CRYPTO_CONSTRAINTS_FAILURE_NO_POE`).
    CryptoConstraintsFailureNoPoe,
    /// Required Proof of Existence (trusted timestamp) is missing (`NO_POE`).
    NoPoe,
    /// Validation could not complete with the supplied offline evidence (`TRY_LATER`).
    TryLater,
    /// Other policy or qualification failure (`GENERIC`).
    Generic,
}

/// QSCD (Qualified Signature/Seal Creation Device) determination status.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QscdStatus {
    /// Private key resides in a QSCD (`QCWithQSCD` or certificate `QcQSCD`).
    WithQscd,
    /// Private key is generated and managed in a remote QSCD on behalf of the holder (`QCQSCDManagedOnBehalf`).
    ManagedOnBehalf,
    /// Private key is NOT protected by a QSCD (`QCNoQSCD` or absent `QcQSCD`).
    NoQscd,
    /// Conflicting or insufficient data prevented QSCD determination.
    Unknown,
}

impl QscdStatus {
    /// Return true when the key is backed by either a local or remote-managed QSCD.
    pub const fn is_qscd(self) -> bool {
        matches!(self, Self::WithQscd | Self::ManagedOnBehalf)
    }
}

/// Qualified status of an end-entity certificate per `ETSI TS 119 615`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateQualification {
    /// EU Qualified Certificate for electronic signatures (`QC for ESig`).
    QcForESig,
    /// EU Qualified Certificate for electronic seals (`QC for ESeal`).
    QcForESeal,
    /// EU Qualified Certificate for website authentication (`QWAC`).
    Qwac,
    /// Not a qualified certificate under the supplied trusted list pool.
    NotQualified,
    /// Qualification could not be determined (missing anchor match or conflicting rules).
    Indeterminate,
}

impl CertificateQualification {
    /// Return true when the certificate is determined to be EU qualified.
    pub const fn is_qualified(self) -> bool {
        matches!(self, Self::QcForESig | Self::QcForESeal | Self::Qwac)
    }
}

/// eIDAS legal signature/seal qualification level per `ETSI TS 119 172-4` and CIR (EU) 2025/1945.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureQualification {
    /// Qualified Electronic Signature (`QES`: AdES + QC for ESig + QSCD).
    Qes,
    /// Qualified Electronic Seal (`QESeal`: AdES + QC for ESeal + QSCD).
    Qeseal,
    /// Advanced Electronic Signature supported by a Qualified Certificate (`AdESig-QC`).
    AdesQcESig,
    /// Advanced Electronic Seal supported by a Qualified Certificate (`AdESeal-QC`).
    AdesQcESeal,
    /// Advanced Electronic Signature with a non-qualified certificate (`AdESig`).
    AdesESig,
    /// Advanced Electronic Seal with a non-qualified certificate (`AdESeal`).
    AdesESeal,
    /// Validated Advanced Electronic Signature/Seal whose type could not be narrowed (`AdES`).
    Ades,
    /// Cryptographically or structurally invalid (`Not AdES`).
    NotAdes,
    /// Qualification could not be conclusively determined (`Indeterminate`).
    Indeterminate,
}

impl SignatureQualification {
    /// Human-readable Japanese label for UI / audit reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Qes => "適格電子署名 (QES)",
            Self::Qeseal => "適格電子シール (QESeal)",
            Self::AdesQcESig => "適格証明書ベース高度電子署名 (AdESig-QC)",
            Self::AdesQcESeal => "適格証明書ベース高度電子シール (AdESeal-QC)",
            Self::AdesESig => "高度電子署名 (AdESig)",
            Self::AdesESeal => "高度電子シール (AdESeal)",
            Self::Ades => "高度電子署名/シール (AdES)",
            Self::NotAdes => "非適合 (Not AdES)",
            Self::Indeterminate => "判定不能 (Indeterminate)",
        }
    }
}

/// eIDAS qualification level for an RFC 3161 timestamp token.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimestampQualification {
    /// Qualified Electronic Time Stamp (`QTST`: `TSA/QTST` service with `granted` status).
    Qtst,
    /// Validated non-qualified electronic timestamp (`TST`).
    Tst,
    /// Timestamp validity or qualification could not be determined.
    Indeterminate,
}

/// Detailed certificate qualification assessment returned by [`determine_certificate_qualification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateQualificationReport {
    /// Determined qualified certificate classification.
    pub qualification: CertificateQualification,
    /// Determined QSCD backing status.
    pub qscd: QscdStatus,
    /// Territory code of the matching trusted list, if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub territory: Option<String>,
    /// Name of the matching Trust Service Provider, if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsp_name: Option<String>,
    /// Name of the matching trust service, if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// True if a Trusted List `Qualifications` extension overruled certificate-internal statements.
    pub overruled_by_trust_list: bool,
    /// Diagnostic notes or conflict explanations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Inputs for [`determine_certificate_qualification`].
#[derive(Debug, Clone)]
pub struct CertificateQualificationInput<'a> {
    /// Raw DER bytes of the end-entity signing certificate.
    pub cert_der: &'a [u8],
    /// Lowercase hex SHA-256 of the validated trust anchor that anchored the certificate chain.
    pub matched_anchor_sha256: &'a str,
    /// Evaluation timestamp in UTC Unix seconds (best signature time / PoE).
    pub best_signature_time_unix: u64,
    /// Certificate policy OIDs extracted from the end-entity certificate.
    pub cert_policies: &'a [String],
    /// KeyUsage bit names extracted from the end-entity certificate.
    pub cert_key_usages: &'a [String],
    /// Extended Key Usage OIDs extracted from the end-entity certificate.
    pub cert_ekus: &'a [String],
}

/// Evaluate EU qualified certificate status and QSCD backing per `ETSI TS 119 615` and
/// `ETSI TS 119 172-4` by combining certificate `QCStatements` (`EN 319 412-5`) with the
/// matching `CA/QC` trust service's `ServiceHistory`, `AdditionalServiceInformation`, and
/// `Qualifications` override rules in `pool`.
pub fn determine_certificate_qualification(
    pool: &TrustListPool,
    input: &CertificateQualificationInput<'_>,
) -> CertificateQualificationReport {
    let mut notes = Vec::new();
    let qc_statements = parse_qc_statements_from_der(input.cert_der).unwrap_or_default();
    let cert_summary = parse_x509_der(input.cert_der);
    let cert_issuance_unix = cert_summary
        .as_ref()
        .and_then(|s| s.not_before.as_deref())
        .and_then(parse_iso8601_utc_unix);

    let matches = pool.find_services_by_cert_sha256(input.matched_anchor_sha256);
    if matches.is_empty() {
        notes.push("matched trust anchor was not found in the supplied TrustListPool".into());
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: None,
            tsp_name: None,
            service_name: None,
            overruled_by_trust_list: false,
            notes,
        };
    }

    // Look for a matching CA/QC service in the TrustListPool.
    let mut best_ca_qc: Option<(
        &crate::trust_list::VerifiedTrustList,
        &crate::trust_list::TrustServiceRecord,
    )> = None;
    for (list, svc) in &matches {
        if let Some(eff) = svc.status_at(input.best_signature_time_unix)
            && *eff.category == TrustServiceCategory::CaQc
        {
            best_ca_qc = Some((*list, *svc));
            if eff.state.is_qualified_granted() {
                break;
            }
        }
    }

    let Some((list, svc)) = best_ca_qc else {
        let first = matches[0];
        notes.push(format!(
            "matched trust service '{}' is {:?} rather than CA/QC at evaluation time",
            first.1.service_name, first.1.category
        ));
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: first.0.snapshot().territory.clone(),
            tsp_name: Some(first.1.tsp_name.clone()),
            service_name: Some(first.1.service_name.clone()),
            overruled_by_trust_list: false,
            notes,
        };
    };

    let Some(eff_at_sig) = svc.status_at(input.best_signature_time_unix) else {
        notes.push("CA/QC service had no recorded status at best signature time".into());
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: list.snapshot().territory.clone(),
            tsp_name: Some(svc.tsp_name.clone()),
            service_name: Some(svc.service_name.clone()),
            overruled_by_trust_list: false,
            notes,
        };
    };

    // Per ETSI TS 119 615: if the CA/QC service lost `granted` status at the evaluation time,
    // certificates issued under it do not hold qualified status at that time.
    if !eff_at_sig.state.is_qualified_granted() {
        notes.push(format!(
            "CA/QC service status at evaluation time {} was {:?} (not granted)",
            input.best_signature_time_unix, eff_at_sig.state
        ));
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: list.snapshot().territory.clone(),
            tsp_name: Some(svc.tsp_name.clone()),
            service_name: Some(svc.service_name.clone()),
            overruled_by_trust_list: false,
            notes,
        };
    }

    // Also warn/reject if certificate issuance predated the CA/QC service being granted.
    if let Some(issued) = cert_issuance_unix
        && let Some(eff_at_issue) = svc.status_at(issued)
        && !eff_at_issue.state.is_qualified_granted()
    {
        notes.push(format!(
            "CA/QC service was {:?} at certificate issuance time ({issued})",
            eff_at_issue.state
        ));
    }

    // Evaluate Trusted List `Qualifications` rules against this certificate.
    let mut matched_qualifiers: Vec<&QualificationQualifier> = Vec::new();
    for rule in &eff_at_sig.extensions.qualifications {
        if rule.criteria.matches_certificate(
            input.cert_policies,
            input.cert_key_usages,
            input.cert_ekus,
            &qc_statements.raw_statement_oids,
        ) {
            matched_qualifiers.extend(rule.qualifiers.iter());
        }
    }
    let overruled_by_trust_list = !matched_qualifiers.is_empty();

    let has_qual = |q: &QualificationQualifier| matched_qualifiers.contains(&q);

    // 1. Qualified vs NotQualified determination
    let tl_not_qualified = has_qual(&QualificationQualifier::NotQualified);
    let tl_qc_statement = has_qual(&QualificationQualifier::QcStatement);
    if tl_not_qualified && tl_qc_statement {
        notes.push("conflicting TL qualifiers: both QCStatement and NotQualified matched".into());
        return CertificateQualificationReport {
            qualification: CertificateQualification::Indeterminate,
            qscd: QscdStatus::Unknown,
            territory: list.snapshot().territory.clone(),
            tsp_name: Some(svc.tsp_name.clone()),
            service_name: Some(svc.service_name.clone()),
            overruled_by_trust_list,
            notes,
        };
    }
    if tl_not_qualified {
        notes.push(
            "TL Qualifications rule explicitly marks matching certificates as NotQualified".into(),
        );
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: list.snapshot().territory.clone(),
            tsp_name: Some(svc.tsp_name.clone()),
            service_name: Some(svc.service_name.clone()),
            overruled_by_trust_list,
            notes,
        };
    }

    let pre_eidas = input.best_signature_time_unix < EIDAS_ENFORCEMENT_UNIX_SECONDS;
    let has_qcp = input.cert_policies.iter().any(|p| p == OID_QCP);
    let has_qcp_plus = input.cert_policies.iter().any(|p| p == OID_QCP_PLUS);

    let cert_asserts_qc = qc_statements.qc_compliance || (pre_eidas && (has_qcp || has_qcp_plus));
    if !tl_qc_statement && !cert_asserts_qc {
        notes.push(
            "certificate lacks id-etsi-qcs-QcCompliance and no TL QCStatement override matched"
                .into(),
        );
        return CertificateQualificationReport {
            qualification: CertificateQualification::NotQualified,
            qscd: QscdStatus::NoQscd,
            territory: list.snapshot().territory.clone(),
            tsp_name: Some(svc.tsp_name.clone()),
            service_name: Some(svc.service_name.clone()),
            overruled_by_trust_list,
            notes,
        };
    }

    // 2. Certificate Type determination (ESig / ESeal / WSA)
    let qualification = resolve_qc_type(
        &matched_qualifiers,
        &eff_at_sig.extensions.additional_service_information,
        &qc_statements,
        &mut notes,
    );

    // 3. QSCD determination (TL overrules certificate per ETSI TS 119 615)
    let qscd = resolve_qscd_status(
        &matched_qualifiers,
        &qc_statements,
        pre_eidas,
        has_qcp_plus,
        &mut notes,
    );

    CertificateQualificationReport {
        qualification,
        qscd,
        territory: list.snapshot().territory.clone(),
        tsp_name: Some(svc.tsp_name.clone()),
        service_name: Some(svc.service_name.clone()),
        overruled_by_trust_list,
        notes,
    }
}

fn resolve_qc_type(
    qualifiers: &[&QualificationQualifier],
    asis: &[AdditionalServiceInfo],
    qc: &QcStatements,
    notes: &mut Vec<String>,
) -> CertificateQualification {
    let has_q = |target: &QualificationQualifier| qualifiers.contains(&target);
    let q_esig = has_q(&QualificationQualifier::QcForESig);
    let q_eseal = has_q(&QualificationQualifier::QcForESeal)
        || has_q(&QualificationQualifier::QcForLegalPerson);
    let q_wsa = has_q(&QualificationQualifier::QcForWsa);

    let qualifier_type_count = usize::from(q_esig) + usize::from(q_eseal) + usize::from(q_wsa);
    if qualifier_type_count > 1 {
        notes.push("conflicting TL certificate-type qualifiers matched".into());
        return CertificateQualification::Indeterminate;
    }
    if qualifier_type_count == 1 {
        return if q_esig {
            CertificateQualification::QcForESig
        } else if q_eseal {
            CertificateQualification::QcForESeal
        } else {
            CertificateQualification::Qwac
        };
    }

    // Check AdditionalServiceInformation scope on the CA/QC service.
    let asi_esig = asis.contains(&AdditionalServiceInfo::ForESignatures);
    let asi_eseal = asis.contains(&AdditionalServiceInfo::ForESeals);
    let asi_wsa = asis.contains(&AdditionalServiceInfo::ForWebSiteAuthentication);
    let has_any_asi = asi_esig || asi_eseal || asi_wsa;

    // Certificate QcType statement(s).
    let cert_esig = qc.qc_types.contains(&QcType::ESign);
    let cert_eseal = qc.qc_types.contains(&QcType::ESeal);
    let cert_web = qc.qc_types.contains(&QcType::Web);
    let cert_type_count = usize::from(cert_esig) + usize::from(cert_eseal) + usize::from(cert_web);
    if cert_type_count > 1 {
        notes.push("certificate declares multiple conflicting QcType OIDs".into());
        return CertificateQualification::Indeterminate;
    }

    let cert_resolved = if cert_esig {
        Some(CertificateQualification::QcForESig)
    } else if cert_eseal {
        Some(CertificateQualification::QcForESeal)
    } else if cert_web {
        Some(CertificateQualification::Qwac)
    } else {
        None
    };

    if has_any_asi {
        if let Some(c_type) = cert_resolved {
            let permitted = match c_type {
                CertificateQualification::QcForESig => asi_esig,
                CertificateQualification::QcForESeal => asi_eseal,
                CertificateQualification::Qwac => asi_wsa,
                _ => false,
            };
            if permitted {
                return c_type;
            }
            notes.push("certificate QcType conflicts with TL AdditionalServiceInformation".into());
            return CertificateQualification::Indeterminate;
        }
        // No QcType in certificate: narrow by ASI if unambiguous.
        let asi_count = usize::from(asi_esig) + usize::from(asi_eseal) + usize::from(asi_wsa);
        if asi_count == 1 {
            return if asi_esig {
                CertificateQualification::QcForESig
            } else if asi_eseal {
                CertificateQualification::QcForESeal
            } else {
                CertificateQualification::Qwac
            };
        }
        if asi_esig {
            return CertificateQualification::QcForESig;
        }
        notes.push(
            "ambiguous certificate type with multiple TL AdditionalServiceInformation entries"
                .into(),
        );
        return CertificateQualification::Indeterminate;
    }

    // Per ETSI EN 319 412-5 §4.2.3: when QcCompliance is present without QcType or ASI,
    // default is QC for electronic signatures.
    cert_resolved.unwrap_or(CertificateQualification::QcForESig)
}

fn resolve_qscd_status(
    qualifiers: &[&QualificationQualifier],
    qc: &QcStatements,
    pre_eidas: bool,
    has_qcp_plus: bool,
    notes: &mut Vec<String>,
) -> QscdStatus {
    let has_q = |target: &QualificationQualifier| qualifiers.contains(&target);
    let q_with = has_q(&QualificationQualifier::QcWithQscd);
    let q_managed = has_q(&QualificationQualifier::QcQscdManagedOnBehalf);
    let q_no = has_q(&QualificationQualifier::QcNoQscd);
    let q_as_in_cert = has_q(&QualificationQualifier::QcQscdStatusAsInCert);

    if q_no && (q_with || q_managed) {
        notes.push("conflicting TL QSCD qualifiers matched (both with-QSCD and no-QSCD)".into());
        return QscdStatus::Unknown;
    }
    if q_no {
        return QscdStatus::NoQscd;
    }
    if q_managed {
        return QscdStatus::ManagedOnBehalf;
    }
    if q_with {
        return QscdStatus::WithQscd;
    }
    let _ = q_as_in_cert;
    if qc.qc_sscd || (pre_eidas && has_qcp_plus) {
        QscdStatus::WithQscd
    } else {
        QscdStatus::NoQscd
    }
}

/// Cryptographic algorithm suitability policy modeled on `ETSI TS 119 312`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoPolicy {
    /// Minimum RSA modulus size in bits (default: `2048`).
    pub min_rsa_bits: u32,
    /// Optional UTC Unix timestamp after which RSA keys below 3072 bits are rejected
    /// (e.g. `Some(1_924_992_000)` = `2031-01-01T00:00:00Z`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_3072_cutoff_unix: Option<u64>,
    /// Reject SHA-1 and MD5 unconditionally (default: `true`).
    pub forbid_legacy_hashes: bool,
    /// Permit NIST FIPS 204/205 & RFC 10073 post-quantum algorithms (default: `true`).
    pub allow_pqc_algorithms: bool,
}

impl Default for CryptoPolicy {
    fn default() -> Self {
        Self {
            min_rsa_bits: 2048,
            rsa_3072_cutoff_unix: Some(1_924_992_000), // 2031-01-01T00:00:00Z
            forbid_legacy_hashes: true,
            allow_pqc_algorithms: true,
        }
    }
}

/// Result of checking a cryptographic algorithm against [`CryptoPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoSuitability {
    /// True if the algorithm satisfies the policy at the evaluation time.
    pub acceptable: bool,
    /// Explanation when `acceptable == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Default crypto-agility profile identifier aligned with `SORANE-SEC-GL` Appendix B.
pub const PROFILE_PQC_HYBRID_2026_12: &str = "pqc-hybrid-2026.12";
/// Target migration sunset for quantum-vulnerable classical KEM / key-agreement (`2031-12-31T23:59:59Z`).
pub const KEM_SUNSET_UNIX: u64 = 1_956_527_999;
/// Target migration sunset for quantum-vulnerable classical signatures (`2035-12-31T23:59:59Z`).
pub const SIGNATURE_SUNSET_UNIX: u64 = 2_082_758_399;

/// Named cryptographic agility profile binding policy thresholds, sunset dates,
/// and approved post-quantum / hybrid algorithm sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoProfile {
    pub id: &'static str,
    pub policy: CryptoPolicy,
    pub kem_sunset_date: &'static str,
    pub signature_sunset_date: &'static str,
    pub allowed_pqc_signatures: &'static [&'static str],
    pub allowed_hybrid_kems: &'static [&'static str],
}

impl CryptoProfile {
    /// Strict Sorane hybrid/PQC agility profile (`pqc-hybrid-2026.12`).
    pub const fn pqc_hybrid_2026_12() -> Self {
        Self {
            id: PROFILE_PQC_HYBRID_2026_12,
            policy: CryptoPolicy::pqc_hybrid_2026_12(),
            kem_sunset_date: "2031-12-31",
            signature_sunset_date: "2035-12-31",
            allowed_pqc_signatures: &[
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87",
                "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-256f",
            ],
            allowed_hybrid_kems: &["X-Wing", "ML-KEM-1024"],
        }
    }

    /// Legacy eIDAS / ETSI TS 119 312 baseline compatibility profile.
    pub const fn legacy_eidas() -> Self {
        Self {
            id: "eidas-ts-119-312",
            policy: CryptoPolicy {
                min_rsa_bits: 2048,
                rsa_3072_cutoff_unix: Some(1_924_992_000),
                forbid_legacy_hashes: true,
                allow_pqc_algorithms: true,
            },
            kem_sunset_date: "2031-12-31",
            signature_sunset_date: "2035-12-31",
            allowed_pqc_signatures: &[
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87",
                "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-256f",
            ],
            allowed_hybrid_kems: &["X-Wing", "ML-KEM-1024"],
        }
    }
}

impl CryptoPolicy {
    /// Strict crypto-agility policy enforcing RSA-3072 minimum, rejecting legacy
    /// weak hashes, and permitting FIPS 204/205 & hybrid KEM algorithms.
    pub const fn pqc_hybrid_2026_12() -> Self {
        Self {
            min_rsa_bits: 3072,
            rsa_3072_cutoff_unix: Some(1_924_992_000), // 2031-01-01T00:00:00Z
            forbid_legacy_hashes: true,
            allow_pqc_algorithms: true,
        }
    }

    /// Evaluate a digest or signature algorithm name/OID (and optional RSA bit length)
    /// at `evaluation_time_unix`.
    pub fn check_algorithm(
        &self,
        algorithm_name_or_oid: &str,
        rsa_bits: Option<u32>,
        evaluation_time_unix: u64,
    ) -> CryptoSuitability {
        let norm = algorithm_name_or_oid.trim().to_ascii_lowercase();
        if self.forbid_legacy_hashes
            && (norm.contains("md5")
                || norm.contains("sha1")
                || norm.contains("sha-1")
                || norm == "1.3.14.3.2.26"
                || norm == "1.2.840.113549.1.1.4"
                || norm == "1.2.840.113549.1.1.5"
                || norm == "1.2.840.10045.4.1")
        {
            return CryptoSuitability {
                acceptable: false,
                reason: Some(format!(
                    "legacy weak hash/signature algorithm '{algorithm_name_or_oid}' is prohibited by ETSI TS 119 312 policy"
                )),
            };
        }

        if let Some(bits) = rsa_bits {
            let required = match self.rsa_3072_cutoff_unix {
                Some(cutoff) if evaluation_time_unix >= cutoff => self.min_rsa_bits.max(3072),
                _ => self.min_rsa_bits,
            };
            if bits < required {
                return CryptoSuitability {
                    acceptable: false,
                    reason: Some(format!(
                        "RSA key size {bits} bits is below required {required} bits at timestamp {evaluation_time_unix}"
                    )),
                };
            }
        }

        let is_pqc = norm.contains("ml-dsa")
            || norm.contains("mldsa")
            || norm.contains("slh-dsa")
            || norm.contains("ml-kem")
            || norm.contains("x-wing")
            || norm.contains("xwing")
            || norm.starts_with("2.16.840.1.101.3.4.3.17")
            || norm.starts_with("2.16.840.1.101.3.4.3.18")
            || norm.starts_with("2.16.840.1.101.3.4.3.19")
            || norm.starts_with("1.3.6.1.5.5.7.6.37");
        if is_pqc && !self.allow_pqc_algorithms {
            return CryptoSuitability {
                acceptable: false,
                reason: Some(format!(
                    "post-quantum algorithm '{algorithm_name_or_oid}' is disabled by policy"
                )),
            };
        }

        CryptoSuitability {
            acceptable: true,
            reason: None,
        }
    }
}

/// Structured eIDAS / `ETSI TS 119 102-2`-aligned validation report IR.
///
/// Downstream crates (such as `sorane-xml`) can serialize this IR directly into an
/// ETSI TS 119 102-2 XML `<ValidationReport>` or JSON summary without re-implementing
/// eIDAS qualification logic.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EidasValidationReport {
    /// `ETSI EN 319 102-1` main indication (`TOTAL_PASSED`, `TOTAL_FAILED`, `INDETERMINATE`).
    pub main_indication: EtsiMainIndication,
    /// Optional `ETSI EN 319 102-1` sub-indication explaining a failure or indeterminate verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_indication: Option<EtsiSubIndication>,
    /// Determined eIDAS signature/seal qualification level.
    pub signature_qualification: SignatureQualification,
    /// Best signature time (PoE) used for evaluation, in UTC Unix seconds.
    pub best_signature_time_unix: u64,
    /// Detailed signing-certificate qualification report, if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_qualification: Option<CertificateQualificationReport>,
    /// Optional timestamp qualification level when a timestamp was evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_qualification: Option<TimestampQualification>,
    /// Cryptographic policy assessment, if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_suitability: Option<CryptoSuitability>,
    /// Human-readable diagnostic messages and warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

/// Evaluate eIDAS signature/seal qualification and build an [`EidasValidationReport`]
/// from verified signature integrity, PKI path report, signer certificate, optional timestamp,
/// and a [`TrustListPool`] per `ETSI EN 319 102-1` and `CIR (EU) 2025/1945`.
#[cfg(feature = "verification")]
pub fn evaluate_eidas_signature(
    integrity: &SignatureCheck,
    path_report: &CertificatePathReport,
    signer_cert_der: &[u8],
    timestamp: Option<&TimestampEvidence>,
    pool: &TrustListPool,
    crypto_policy: Option<&CryptoPolicy>,
) -> EidasValidationReport {
    evaluate_eidas_signature_with_algs(
        integrity,
        path_report,
        signer_cert_der,
        timestamp,
        pool,
        crypto_policy,
        &[],
    )
}

#[cfg(feature = "verification")]
fn extract_rsa_modulus_bits(cert_der: &[u8]) -> Option<u32> {
    use rsa::{PublicKey, traits::PublicKeyParts};
    use x509_cert::{
        Certificate,
        der::{Decode, referenced::OwnedToRef},
    };
    let cert = Certificate::from_der(cert_der).ok()?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let key = PublicKey::try_from(spki.owned_to_ref()).ok()?;
    Some(key.n().as_ref().bit_width())
}

#[cfg(feature = "verification")]
pub(crate) fn evaluate_eidas_signature_with_algs(
    integrity: &SignatureCheck,
    path_report: &CertificatePathReport,
    signer_cert_der: &[u8],
    timestamp: Option<&TimestampEvidence>,
    pool: &TrustListPool,
    crypto_policy: Option<&CryptoPolicy>,
    signature_algorithms: &[&str],
) -> EidasValidationReport {
    let mut diagnostics = pool.warnings();

    // Determine Best Signature Time (PoE from trusted timestamp if present, else validation clock).
    let best_signature_time_unix = timestamp
        .and_then(TimestampEvidence::trusted_interval)
        .map(|(_, latest)| latest)
        .unwrap_or(path_report.verification_time_unix_seconds);

    let ts_qual = timestamp.map(|ts| determine_timestamp_qualification(ts, pool));

    // 1. Check cryptographic / structural integrity first.
    match integrity {
        SignatureCheck::Match => {}
        SignatureCheck::Mismatch => {
            diagnostics.push("signature cryptographic or digest verification failed".into());
            return EidasValidationReport {
                main_indication: EtsiMainIndication::TotalFailed,
                sub_indication: Some(EtsiSubIndication::SigCryptoFailure),
                signature_qualification: SignatureQualification::NotAdes,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability: None,
                diagnostics,
            };
        }
        SignatureCheck::Unsupported(reason) | SignatureCheck::Unavailable(reason) => {
            diagnostics.push(reason.clone());
            return EidasValidationReport {
                main_indication: EtsiMainIndication::Indeterminate,
                sub_indication: Some(EtsiSubIndication::FormatFailure),
                signature_qualification: SignatureQualification::Indeterminate,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability: None,
                diagnostics,
            };
        }
    }

    // 2. Evaluate optional ETSI TS 119 312 cryptographic suitability policy on signer certificate
    //    (including RSA modulus bit length) and the signature's own algorithm(s) when supplied.
    let embedded = EmbeddedCertificate::from_der(signer_cert_der, true);
    let rsa_bits = extract_rsa_modulus_bits(signer_cert_der);
    let crypto_suitability = crypto_policy.and_then(|policy| {
        let mut candidates: Vec<&str> = Vec::with_capacity(2 + signature_algorithms.len());
        if let Some(ref cert) = embedded {
            if let Some(sig_alg) = cert.identity.signature_algorithm.as_deref() {
                candidates.push(sig_alg);
            }
            if !cert.public_key_algorithm.is_empty() {
                candidates.push(cert.public_key_algorithm.as_str());
            }
        }
        for &alg in signature_algorithms {
            if !alg.is_empty() {
                candidates.push(alg);
            }
        }
        if candidates.is_empty() {
            return rsa_bits
                .map(|bits| policy.check_algorithm("rsa", Some(bits), best_signature_time_unix));
        }
        let mut last_ok = None;
        for alg in candidates {
            let suit = policy.check_algorithm(alg, rsa_bits, best_signature_time_unix);
            if !suit.acceptable {
                return Some(suit);
            }
            last_ok = Some(suit);
        }
        last_ok
    });
    if let Some(ref suit) = crypto_suitability
        && !suit.acceptable
    {
        if let Some(reason) = &suit.reason {
            diagnostics.push(reason.clone());
        }
        return EidasValidationReport {
            main_indication: EtsiMainIndication::Indeterminate,
            sub_indication: Some(EtsiSubIndication::CryptoConstraintsFailure),
            signature_qualification: SignatureQualification::Indeterminate,
            best_signature_time_unix,
            certificate_qualification: None,
            timestamp_qualification: ts_qual,
            crypto_suitability,
            diagnostics,
        };
    }

    // 3. Evaluate PKI path and revocation outcome.
    if let Some(reason) = &path_report.reason {
        diagnostics.push(reason.clone());
    }
    match (path_report.status, path_report.revocation) {
        (_, RevocationStatus::Revoked) => {
            return EidasValidationReport {
                main_indication: EtsiMainIndication::TotalFailed,
                sub_indication: Some(EtsiSubIndication::Revoked),
                signature_qualification: SignatureQualification::NotAdes,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability,
                diagnostics,
            };
        }
        (CertificatePathStatus::Rejected, _) => {
            let sub = path_report
                .reason
                .as_deref()
                .map(|r| {
                    let l = r.to_ascii_lowercase();
                    if l.contains("expired") || l.contains("notafter") {
                        EtsiSubIndication::OutOfBoundsNoPoe
                    } else if l.contains("not yet valid") || l.contains("notbefore") {
                        EtsiSubIndication::NotYetValid
                    } else {
                        EtsiSubIndication::CertificateChainGeneralFailure
                    }
                })
                .unwrap_or(EtsiSubIndication::CertificateChainGeneralFailure);
            return EidasValidationReport {
                main_indication: EtsiMainIndication::TotalFailed,
                sub_indication: Some(sub),
                signature_qualification: SignatureQualification::NotAdes,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability,
                diagnostics,
            };
        }
        (CertificatePathStatus::Indeterminate, _) => {
            return EidasValidationReport {
                main_indication: EtsiMainIndication::Indeterminate,
                sub_indication: Some(EtsiSubIndication::NoCertificateChainFound),
                signature_qualification: SignatureQualification::Indeterminate,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability,
                diagnostics,
            };
        }
        (CertificatePathStatus::Validated, RevocationStatus::Unknown) => {
            return EidasValidationReport {
                main_indication: EtsiMainIndication::Indeterminate,
                sub_indication: Some(EtsiSubIndication::RevocationOutOfBoundsNoPoe),
                signature_qualification: SignatureQualification::Indeterminate,
                best_signature_time_unix,
                certificate_qualification: None,
                timestamp_qualification: ts_qual,
                crypto_suitability,
                diagnostics,
            };
        }
        (
            CertificatePathStatus::Validated,
            RevocationStatus::Good | RevocationStatus::NotChecked,
        ) => {}
    }

    // 4. Determine certificate qualification against TrustListPool.
    let anchor_sha = path_report
        .matched_anchor_sha256
        .as_deref()
        .or_else(|| path_report.chain.last().map(|e| e.sha256.as_str()));

    let cert_qual = anchor_sha.map(|sha| {
        let empty = Vec::new();
        let policies = embedded.as_ref().map(|e| &e.policies).unwrap_or(&empty);
        let kus = embedded
            .as_ref()
            .and_then(|e| e.key_usage.as_ref())
            .unwrap_or(&empty);
        let ekus = embedded
            .as_ref()
            .map(|e| &e.extended_key_usage)
            .unwrap_or(&empty);
        determine_certificate_qualification(
            pool,
            &CertificateQualificationInput {
                cert_der: signer_cert_der,
                matched_anchor_sha256: sha,
                best_signature_time_unix,
                cert_policies: policies,
                cert_key_usages: kus,
                cert_ekus: ekus,
            },
        )
    });

    // Per CIR (EU) 2025/1945 REQ-4.2-03, revocation checking is mandatory for QES/QESeal/AdES-QC
    // unless the signing certificate itself is a direct trust anchor.
    let revocation_satisfied =
        path_report.revocation == RevocationStatus::Good || path_report.direct_trust_anchor;

    let (main_indication, sub_indication, signature_qualification) = match cert_qual.as_ref() {
        Some(cq) if cq.qualification == CertificateQualification::Indeterminate => (
            EtsiMainIndication::Indeterminate,
            Some(EtsiSubIndication::Generic),
            SignatureQualification::Indeterminate,
        ),
        Some(cq) if cq.qualification.is_qualified() && !revocation_satisfied => {
            diagnostics.push(
                "revocation check was not performed; CIR (EU) 2025/1945 requires revocation validation for qualified signatures/seals".into(),
            );
            (
                EtsiMainIndication::Indeterminate,
                Some(EtsiSubIndication::RevocationOutOfBoundsNoPoe),
                SignatureQualification::Indeterminate,
            )
        }
        Some(cq) => match (cq.qualification, cq.qscd) {
            (CertificateQualification::QcForESig, qscd) if qscd.is_qscd() => (
                EtsiMainIndication::TotalPassed,
                None,
                SignatureQualification::Qes,
            ),
            (CertificateQualification::QcForESeal, qscd) if qscd.is_qscd() => (
                EtsiMainIndication::TotalPassed,
                None,
                SignatureQualification::Qeseal,
            ),
            (CertificateQualification::QcForESig, QscdStatus::NoQscd) => (
                EtsiMainIndication::TotalPassed,
                None,
                SignatureQualification::AdesQcESig,
            ),
            (CertificateQualification::QcForESeal, QscdStatus::NoQscd) => (
                EtsiMainIndication::TotalPassed,
                None,
                SignatureQualification::AdesQcESeal,
            ),
            (
                CertificateQualification::QcForESig | CertificateQualification::QcForESeal,
                QscdStatus::Unknown,
            ) => (
                EtsiMainIndication::Indeterminate,
                Some(EtsiSubIndication::Generic),
                SignatureQualification::Indeterminate,
            ),
            (CertificateQualification::NotQualified, _) => (
                EtsiMainIndication::TotalPassed,
                None,
                SignatureQualification::Ades,
            ),
            _ => (
                EtsiMainIndication::Indeterminate,
                Some(EtsiSubIndication::Generic),
                SignatureQualification::Indeterminate,
            ),
        },
        None => (
            EtsiMainIndication::TotalPassed,
            None,
            SignatureQualification::Ades,
        ),
    };

    EidasValidationReport {
        main_indication,
        sub_indication,
        signature_qualification,
        best_signature_time_unix,
        certificate_qualification: cert_qual,
        timestamp_qualification: ts_qual,
        crypto_suitability,
        diagnostics,
    }
}

/// Evaluate whether an RFC 3161 [`TimestampEvidence`] qualifies as an EU Qualified Electronic
/// Time Stamp (`QTST`) against `pool` per `ETSI TS 119 615`.
#[cfg(feature = "verification")]
pub fn determine_timestamp_qualification(
    evidence: &TimestampEvidence,
    pool: &TrustListPool,
) -> TimestampQualification {
    let Some((_, latest_unix)) = evidence.trusted_interval() else {
        return TimestampQualification::Indeterminate;
    };
    let Some(ref path) = evidence.certificate_path else {
        return TimestampQualification::Indeterminate;
    };
    let anchor_sha = path
        .matched_anchor_sha256
        .as_deref()
        .or_else(|| path.chain.last().map(|e| e.sha256.as_str()));
    let Some(sha) = anchor_sha else {
        return TimestampQualification::Tst;
    };

    for (_, svc) in pool.find_services_by_cert_sha256(sha) {
        if let Some(eff) = svc.status_at(latest_unix)
            && *eff.category == TrustServiceCategory::TsaQtst
            && eff.state.is_qualified_granted()
        {
            return TimestampQualification::Qtst;
        }
    }
    TimestampQualification::Tst
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_list::{
        CriteriaCombinator, ETSI_TSL_TYPE_EU_GENERIC, QualificationCriteria, QualificationRule,
        ServiceHistoryEntry, TrustListSnapshot, TrustListVerificationMeta, TrustServiceRecord,
        VerifiedTrustList,
    };

    #[test]
    fn crypto_policy_rejects_sha1_and_short_rsa_after_cutoff() {
        let policy = CryptoPolicy::default();
        assert!(
            !policy
                .check_algorithm("sha1WithRSAEncryption", Some(2048), 1_780_000_000)
                .acceptable
        );
        assert!(
            policy
                .check_algorithm("sha256WithRSAEncryption", Some(2048), 1_780_000_000)
                .acceptable
        );
        assert!(
            !policy
                .check_algorithm("sha256WithRSAEncryption", Some(2048), 1_930_000_000)
                .acceptable
        );
        assert!(
            policy
                .check_algorithm("ML-DSA-65", None, 1_930_000_000)
                .acceptable
        );
    }

    #[test]
    fn tl_qualifications_override_determines_qscd_and_not_qualified() {
        let fake_ca_der = vec![0x30, 0x82, 0x01, 0x01];
        let ca_sha = crate::hash::sha256_hex(&fake_ca_der);
        let t_2026 = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");

        let mut svc = TrustServiceRecord::new(
            "EU Qualified TSP",
            "QCA for ESeal",
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
            Some("2024-01-01T00:00:00Z".into()),
            vec![fake_ca_der],
        );
        svc.extensions
            .additional_service_information
            .push(AdditionalServiceInfo::ForESeals);
        svc.extensions.qualifications.push(QualificationRule {
            qualifiers: vec![
                QualificationQualifier::QcStatement,
                QualificationQualifier::QcQscdManagedOnBehalf,
                QualificationQualifier::QcForESeal,
            ],
            criteria: QualificationCriteria {
                combinator: CriteriaCombinator::All,
                policy_sets: vec![vec!["1.2.3.4.5".into()]],
                ..QualificationCriteria::default()
            },
        });
        svc.history.push(ServiceHistoryEntry::new(
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/undersupervision",
            "2022-01-01T00:00:00Z",
        ));

        let mut snap = TrustListSnapshot {
            tsl_version: Some("6".into()),
            sequence_number: Some(10),
            tsl_type: Some(ETSI_TSL_TYPE_EU_GENERIC.into()),
            territory: Some("FR".into()),
            issue_date: Some("2026-05-01T00:00:00Z".into()),
            next_update: Some("2026-11-01T00:00:00Z".into()),
            ..TrustListSnapshot::default()
        };
        snap.services.push(svc);

        let vtl = VerifiedTrustList::from_verified_signature(
            snap,
            TrustListVerificationMeta {
                signature_format: "xades-enveloped-b-b".into(),
                signer_cert_sha256: None,
                verified_at_unix: t_2026,
                source_url: None,
            },
        )
        .expect("verified");
        let mut pool = TrustListPool::new();
        pool.insert_or_update(vtl).expect("insert");

        let policies = vec!["1.2.3.4.5".to_owned()];
        let report = determine_certificate_qualification(
            &pool,
            &CertificateQualificationInput {
                cert_der: &[],
                matched_anchor_sha256: &ca_sha,
                best_signature_time_unix: t_2026,
                cert_policies: &policies,
                cert_key_usages: &[],
                cert_ekus: &[],
            },
        );
        assert_eq!(report.qualification, CertificateQualification::QcForESeal);
        assert_eq!(report.qscd, QscdStatus::ManagedOnBehalf);
        assert!(report.overruled_by_trust_list);
        assert_eq!(report.territory.as_deref(), Some("FR"));

        // Historical check in 2023 when CA was only undersupervision => NotQualified.
        let t_2023 = parse_iso8601_utc_unix("2023-06-01T00:00:00Z").expect("ts");
        let hist_report = determine_certificate_qualification(
            &pool,
            &CertificateQualificationInput {
                cert_der: &[],
                matched_anchor_sha256: &ca_sha,
                best_signature_time_unix: t_2023,
                cert_policies: &policies,
                cert_key_usages: &[],
                cert_ekus: &[],
            },
        );
        assert_eq!(
            hist_report.qualification,
            CertificateQualification::NotQualified
        );
    }

    #[cfg(feature = "verification")]
    #[test]
    fn evaluate_eidas_signature_enforces_rsa_modulus_bits_and_sig_algorithm() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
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
        fn seq(items: &[Vec<u8>]) -> Vec<u8> {
            let body: Vec<u8> = items.iter().flat_map(|v| v.iter().copied()).collect();
            tlv(0x30, &body)
        }
        fn bitstr(bytes: &[u8]) -> Vec<u8> {
            let mut b = Vec::with_capacity(1 + bytes.len());
            b.push(0);
            b.extend_from_slice(bytes);
            tlv(0x03, &b)
        }

        // Build a synthetic DER X.509 certificate with a 2048-bit RSA SubjectPublicKeyInfo.
        let mut modulus = vec![0x00u8; 257];
        modulus[1] = 0x80; // MSB set => exact 2048-bit modulus
        modulus[256] = 0x01; // odd
        let rsa_pub = seq(&[tlv(0x02, &modulus), tlv(0x02, &[0x01, 0x00, 0x01])]);
        let rsa_alg = seq(&[
            tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
            ),
            tlv(0x05, &[]),
        ]);
        let spki = seq(&[rsa_alg, bitstr(&rsa_pub)]);
        let sig_alg = seq(&[
            tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
            ), // sha256WithRSAEncryption
            tlv(0x05, &[]),
        ]);
        let dn = seq(&[tlv(
            0x31,
            &seq(&[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, b"RSA2048 Signer")]),
        )]);
        let tbs = seq(&[
            tlv(0xA0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            sig_alg.clone(),
            dn.clone(),
            seq(&[tlv(0x17, b"260101000000Z"), tlv(0x17, b"350101000000Z")]),
            dn,
            spki,
        ]);
        let cert_der = seq(&[tbs, sig_alg, bitstr(&[0x01; 256])]);
        assert_eq!(extract_rsa_modulus_bits(&cert_der), Some(2048));

        let pool = TrustListPool::new();
        let policy = CryptoPolicy::default();
        let post_cutoff_time = parse_iso8601_utc_unix("2032-01-01T00:00:00Z").expect("ts");
        let path_post = CertificatePathReport {
            verification_time_unix_seconds: post_cutoff_time,
            status: CertificatePathStatus::Validated,
            chain: Vec::new(),
            revocation: RevocationStatus::Good,
            reason: None,
            matched_anchor_sha256: None,
            direct_trust_anchor: false,
        };
        let rep = evaluate_eidas_signature(
            &SignatureCheck::Match,
            &path_post,
            &cert_der,
            None,
            &pool,
            Some(&policy),
        );
        assert_eq!(rep.main_indication, EtsiMainIndication::Indeterminate);
        assert_eq!(
            rep.sub_indication,
            Some(EtsiSubIndication::CryptoConstraintsFailure)
        );
        assert!(rep.crypto_suitability.is_some_and(|s| !s.acceptable));

        // Before 2031 cutoff, 2048-bit RSA passes, but a weak SHA-1 signature algorithm fails.
        let pre_cutoff_time = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");
        let path_pre = CertificatePathReport {
            verification_time_unix_seconds: pre_cutoff_time,
            ..path_post
        };
        let rep_weak_sig = evaluate_eidas_signature_with_algs(
            &SignatureCheck::Match,
            &path_pre,
            &cert_der,
            None,
            &pool,
            Some(&policy),
            &["1.2.840.113549.1.1.5"], // sha1WithRSAEncryption
        );
        assert_eq!(
            rep_weak_sig.sub_indication,
            Some(EtsiSubIndication::CryptoConstraintsFailure)
        );
    }
}
