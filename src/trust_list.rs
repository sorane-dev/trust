// SPDX-License-Identifier: MIT OR Apache-2.0

//! Format-agnostic Trust Service Status List (TSL / LOTL / LoTE) domain model.
//!
//! Per ADR-001 / ADR-002, `sorane-trust` intentionally has **no XML dependency**.
//! Format parsers in downstream crates (such as `sorane-xml` for ETSI TS 119 612 XML
//! or JSON consumers for ETSI TS 119 602 LoTE) decode and verify their container
//! signature first, then populate [`TrustListSnapshot`] to derive explicit trust anchors
//! for `CertificateValidationOptions` (when the `verification` feature is enabled).

use serde::{Deserialize, Serialize};

use crate::x509::{X509CertSummary, parse_x509_der};

#[cfg(feature = "verification")]
use crate::pki::CertificateValidationOptions;

/// Normalized trust-service type derived from ETSI TS 119 612 / TS 119 602 URIs.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustServiceCategory {
    /// Qualified Certificate issuing CA (`Svctype/CA/QC`).
    CaQc,
    /// Public-key CA (`Svctype/CA/PKC`).
    CaPkc,
    /// Qualified Time-Stamping Authority (`Svctype/TSA/QTST`).
    TsaQtst,
    /// Non-qualified Time-Stamping Authority (`Svctype/TSA` / `Svctype/TSA/TSS-QC`).
    Tsa,
    /// Qualified Electronic Signature/Seal Validation Service (`Svctype/QESValidation/Q`).
    QesValidation,
    /// OCSP responder (`Svctype/Certstatus/OCSP*`).
    Ocsp,
    /// CRL issuer (`Svctype/Certstatus/CRL*`).
    Crl,
    /// Qualified Electronic Attestation of Attributes (`Svctype/EAA/Q`).
    Qeaa,
    /// Non-qualified Electronic Attestation of Attributes (`Svctype/EAA`).
    Eaa,
    /// National Root CA for QC (`Svctype/NationalRootCA-QC`).
    NationalRootCaQc,
    /// Unclassified service type URI.
    Other,
}

impl TrustServiceCategory {
    /// Classify a standard ETSI `ServiceTypeIdentifier` URI.
    pub fn from_etsi_uri(uri: &str) -> Self {
        let trimmed = uri.trim();
        if trimmed.ends_with("/CA/QC") {
            Self::CaQc
        } else if trimmed.ends_with("/CA/PKC") {
            Self::CaPkc
        } else if trimmed.ends_with("/TSA/QTST") {
            Self::TsaQtst
        } else if trimmed.contains("/TSA") {
            Self::Tsa
        } else if trimmed.contains("/QESValidation") {
            Self::QesValidation
        } else if trimmed.contains("/Certstatus/OCSP") {
            Self::Ocsp
        } else if trimmed.contains("/Certstatus/CRL") {
            Self::Crl
        } else if trimmed.ends_with("/EAA/Q") {
            Self::Qeaa
        } else if trimmed.ends_with("/EAA") {
            Self::Eaa
        } else if trimmed.ends_with("/NationalRootCA-QC") {
            Self::NationalRootCaQc
        } else {
            Self::Other
        }
    }

    /// Human-readable Japanese label for display and audit reports.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::CaQc => "適格電子証明書発行局 (CA/QC)",
            Self::CaPkc => "公開鍵認証局 (CA/PKC)",
            Self::TsaQtst => "適格タイムスタンプ局 (TSA/QTST)",
            Self::Tsa => "タイムスタンプ局 (TSA)",
            Self::QesValidation => "適格検証サービス (QESValidation)",
            Self::Ocsp => "OCSP レスポンダー",
            Self::Crl => "CRL 発行局",
            Self::Qeaa => "適格属性証明発行者 (QEAA)",
            Self::Eaa => "属性証明発行者 (EAA)",
            Self::NationalRootCaQc => "国家ルート認証局 (NationalRootCA-QC)",
            Self::Other => "その他トラストサービス",
        }
    }

    /// Return true if this service issues signing/seal certificates.
    pub const fn is_ca(&self) -> bool {
        matches!(self, Self::CaQc | Self::CaPkc | Self::NationalRootCaQc)
    }

    /// Return true if this service issues RFC 3161 timestamps.
    pub const fn is_tsa(&self) -> bool {
        matches!(self, Self::TsaQtst | Self::Tsa)
    }
}

/// Normalized lifecycle status derived from ETSI TS 119 612 `ServiceStatus` URIs.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustServiceState {
    /// Active qualified / granted service (`.../granted`).
    Granted,
    /// Recognized at national level (`.../recognisedatnationallevel` / `recognizedatnationallevel`).
    RecognizedAtNationalLevel,
    /// Accredited under legacy pre-eIDAS supervision (`.../accredited`).
    Accredited,
    /// Under supervision (`.../undersupervision`).
    UnderSupervision,
    /// Withdrawn or ceased (`.../withdrawn`).
    Withdrawn,
    /// Deprecated at national level (`.../deprecatedatnationallevel`).
    DeprecatedAtNationalLevel,
    /// Supervision ceased or revoked (`.../supervisionceased` / `supervisionrevoked`).
    RevokedOrCeased,
    /// Unclassified status URI.
    Other,
}

impl TrustServiceState {
    /// Classify a standard ETSI `ServiceStatus` URI.
    pub fn from_etsi_uri(uri: &str) -> Self {
        let lower = uri.trim().to_ascii_lowercase();
        if lower.ends_with("/granted") {
            Self::Granted
        } else if lower.ends_with("/recognisedatnationallevel")
            || lower.ends_with("/recognizedatnationallevel")
        {
            Self::RecognizedAtNationalLevel
        } else if lower.ends_with("/accredited") {
            Self::Accredited
        } else if lower.ends_with("/undersupervision") {
            Self::UnderSupervision
        } else if lower.ends_with("/withdrawn") {
            Self::Withdrawn
        } else if lower.ends_with("/deprecatedatnationallevel") {
            Self::DeprecatedAtNationalLevel
        } else if lower.ends_with("/supervisionceased") || lower.ends_with("/supervisionrevoked") {
            Self::RevokedOrCeased
        } else {
            Self::Other
        }
    }

    /// Return true when the service is currently granted / active for trust-anchor extraction.
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Granted
                | Self::RecognizedAtNationalLevel
                | Self::Accredited
                | Self::UnderSupervision
        )
    }

    /// Human-readable Japanese status label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Granted => "認定済 (granted)",
            Self::RecognizedAtNationalLevel => "国内認定 (recognised)",
            Self::Accredited => "認定 (accredited)",
            Self::UnderSupervision => "監督下 (under supervision)",
            Self::Withdrawn => "取消・終了 (withdrawn)",
            Self::DeprecatedAtNationalLevel => "非推奨 (deprecated)",
            Self::RevokedOrCeased => "監督終了・取消",
            Self::Other => "その他",
        }
    }
}

/// Pointer from a List of Trusted Lists (LOTL) to another national or regional trust list.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustListPointer {
    /// Two-letter territory code (e.g. `"EU"`, `"JP"`, `"DE"`).
    pub territory: Option<String>,
    /// Scheme operator name.
    pub scheme_operator: Option<String>,
    /// Published URL of the referenced trust list.
    pub tsl_location: String,
    /// Declared MIME type (e.g. `"application/vnd.etsi.tsl+xml"`).
    pub mime_type: Option<String>,
    /// DER-encoded signer certificates authorized to sign the referenced trust list.
    #[serde(skip)]
    pub signer_cert_ders: Vec<Vec<u8>>,
}

impl TrustListPointer {
    /// Create a new [`TrustListPointer`].
    pub fn new(tsl_location: impl Into<String>) -> Self {
        Self {
            territory: None,
            scheme_operator: None,
            tsl_location: tsl_location.into(),
            mime_type: None,
            signer_cert_ders: Vec::new(),
        }
    }
}

/// A single trust service entry inside a [`TrustListSnapshot`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustServiceRecord {
    /// Trust Service Provider (TSP) organization name.
    pub tsp_name: String,
    /// Service display name.
    pub service_name: String,
    /// Raw service type URI.
    pub service_type_uri: String,
    /// Normalized service category.
    pub category: TrustServiceCategory,
    /// Raw service status URI.
    pub status_uri: String,
    /// Normalized lifecycle state.
    pub state: TrustServiceState,
    /// ISO-8601 timestamp when the current status took effect.
    pub status_starting_time: Option<String>,
    /// Parsed X.509 summaries for embedded digital-identity certificates.
    pub cert_summaries: Vec<X509CertSummary>,
    /// Raw DER bytes of embedded digital-identity X.509 certificates.
    #[serde(skip)]
    pub cert_ders: Vec<Vec<u8>>,
}

impl TrustServiceRecord {
    /// Create a [`TrustServiceRecord`] and automatically derive normalized category/state and X.509 summaries.
    pub fn new(
        tsp_name: impl Into<String>,
        service_name: impl Into<String>,
        service_type_uri: impl Into<String>,
        status_uri: impl Into<String>,
        status_starting_time: Option<String>,
        cert_ders: Vec<Vec<u8>>,
    ) -> Self {
        let service_type_uri = service_type_uri.into();
        let status_uri = status_uri.into();
        let category = TrustServiceCategory::from_etsi_uri(&service_type_uri);
        let state = TrustServiceState::from_etsi_uri(&status_uri);
        let cert_summaries = cert_ders
            .iter()
            .filter_map(|der| parse_x509_der(der))
            .collect();
        Self {
            tsp_name: tsp_name.into(),
            service_name: service_name.into(),
            service_type_uri,
            category,
            status_uri,
            state,
            status_starting_time,
            cert_summaries,
            cert_ders,
        }
    }
}

/// Format-agnostic snapshot of a parsed Trust Service Status List (TSL / LOTL / LoTE).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustListSnapshot {
    /// TSL version identifier (e.g. `"5"` or `"6"`).
    pub tsl_version: Option<String>,
    /// Monotonically increasing list sequence number.
    pub sequence_number: Option<u64>,
    /// TSL type URI (generic, LOTL, etc.).
    pub tsl_type: Option<String>,
    /// Scheme operator name.
    pub scheme_operator: Option<String>,
    /// Territory code (e.g. `"EU"`, `"JP"`).
    pub territory: Option<String>,
    /// ISO-8601 issue timestamp.
    pub issue_date: Option<String>,
    /// ISO-8601 next scheduled update timestamp.
    pub next_update: Option<String>,
    /// Pointers to other trust lists (present in LOTL documents).
    pub pointers: Vec<TrustListPointer>,
    /// Enumerated trust services and their digital-identity certificates.
    pub services: Vec<TrustServiceRecord>,
}

impl TrustListSnapshot {
    /// Collect deduplicated DER certificates from active trust services matching `predicate`.
    pub fn active_cert_ders_matching<F>(&self, mut predicate: F) -> Vec<Vec<u8>>
    where
        F: FnMut(&TrustServiceRecord) -> bool,
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for svc in &self.services {
            if svc.state.is_active() && predicate(svc) {
                for der in &svc.cert_ders {
                    if !out.iter().any(|existing| existing == der) {
                        out.push(der.clone());
                    }
                }
            }
        }
        out
    }

    /// Collect DER trust-anchor certificates for active CA services (`CA/QC`, `CA/PKC`, `NationalRootCA-QC`).
    pub fn active_ca_ders(&self) -> Vec<Vec<u8>> {
        self.active_cert_ders_matching(|svc| svc.category.is_ca())
    }

    /// Collect DER trust-anchor certificates for active TSA services (`TSA/QTST`, `TSA`).
    pub fn active_tsa_ders(&self) -> Vec<Vec<u8>> {
        self.active_cert_ders_matching(|svc| svc.category.is_tsa())
    }

    /// Build [`CertificateValidationOptions`] seeded with active CA anchors from this trust list.
    ///
    /// Callers MUST verify the trust list's own signature (for example via XAdES in `sorane-xml`
    /// or JAdES for JSON LoTE) before trusting derived anchors.
    #[cfg(feature = "verification")]
    pub fn document_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        CertificateValidationOptions::new(verification_time_unix_seconds, self.active_ca_ders())
    }

    /// Build [`CertificateValidationOptions`] seeded with active TSA anchors from this trust list.
    #[cfg(feature = "verification")]
    pub fn tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        CertificateValidationOptions::new(verification_time_unix_seconds, self.active_tsa_ders())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_etsi_service_types_and_statuses() {
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/CA/QC"),
            TrustServiceCategory::CaQc
        );
        assert!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/CA/QC")
                .is_ca()
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST"),
            TrustServiceCategory::TsaQtst
        );
        assert!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST")
                .is_tsa()
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/EAA/Q"),
            TrustServiceCategory::Qeaa
        );
        assert_eq!(
            TrustServiceState::from_etsi_uri(
                "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
            ),
            TrustServiceState::Granted
        );
        assert!(
            TrustServiceState::from_etsi_uri(
                "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
            )
            .is_active()
        );
        assert!(
            !TrustServiceState::from_etsi_uri(
                "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn"
            )
            .is_active()
        );
    }

    #[test]
    fn extracts_only_active_ca_and_tsa_anchors() {
        let mut snapshot = TrustListSnapshot::default();
        snapshot.services.push(TrustServiceRecord::new(
            "Active CA",
            "Qualified CA",
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
            Some("2025-01-01T00:00:00Z".into()),
            vec![vec![0x30, 0x01]],
        ));
        snapshot.services.push(TrustServiceRecord::new(
            "Withdrawn CA",
            "Old CA",
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
            Some("2024-01-01T00:00:00Z".into()),
            vec![vec![0x30, 0x02]],
        ));
        snapshot.services.push(TrustServiceRecord::new(
            "Active TSA",
            "Qualified TSA",
            "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
            Some("2025-01-01T00:00:00Z".into()),
            vec![vec![0x30, 0x03]],
        ));

        assert_eq!(snapshot.active_ca_ders(), vec![vec![0x30, 0x01]]);
        assert_eq!(snapshot.active_tsa_ders(), vec![vec![0x30, 0x03]]);
    }
}
