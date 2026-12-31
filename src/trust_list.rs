// SPDX-License-Identifier: MIT OR Apache-2.0

//! Format-agnostic Trust Service Status List (TSL / LOTL / LoTE) domain model.
//!
//! Per ADR-001 / ADR-002, `sorane-trust` intentionally has **no XML dependency**.
//! Format parsers in downstream crates (such as `sorane-xml` for ETSI TS 119 612 XML)
//! and `sorane-trust::lote` / `sorane-trust::jades` for ETSI TS 119 602 JSON LoTE
//! decode and verify their container signature first, then construct [`VerifiedTrustList`]
//! and aggregate lists into a [`TrustListPool`] to derive explicit trust anchors and
//! evaluate eIDAS qualification per ETSI TS 119 615.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{
    error::TrustError,
    hash::sha256_hex,
    trust_anchors,
    x509::{X509CertSummary, parse_x509_der},
};

#[cfg(feature = "verification")]
use crate::pki::CertificateValidationOptions;

/// Official European Commission List of Trusted Lists (EU LOTL) URL.
pub const EU_LOTL_URL: &str = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";

/// Official European Commission Third Countries AdES List of Trusted Lists URL.
pub const EU_THIRD_COUNTRIES_LOTL_URL: &str = "https://ec.europa.eu/tools/lotl/tc-ades-lotl.xml";

/// Standard ETSI TS 119 612 TSLType URI for EU Member State generic trusted lists.
pub const ETSI_TSL_TYPE_EU_GENERIC: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";

/// Standard ETSI TS 119 612 TSLType URI for the EU List of Trusted Lists (LOTL).
pub const ETSI_TSL_TYPE_EU_LOTL: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";

/// Entry-into-force timestamp of Regulation (EU) No 910/2014 (eIDAS):
/// `2016-07-01T00:00:00+02:00` = `2016-06-30T22:00:00Z` (UTC Unix seconds).
pub const EIDAS_ENFORCEMENT_UNIX_SECONDS: u64 = 1_467_324_000;

/// Parse an ISO-8601 UTC / offset timestamp (`YYYY-MM-DDTHH:MM:SS[(.frac)](Z|+HH:MM|-HH:MM)`)
/// into UTC seconds since the Unix epoch without external date-time crate dependencies.
pub fn parse_iso8601_utc_unix(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }

    let mut rest = s.get(19..)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return None;
        }
        rest = after_dot.get(frac_len..)?;
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else {
        let sign = rest.bytes().next().filter(|&b| b == b'+' || b == b'-')?;
        let tz = rest.get(1..)?;
        let (tz_h, tz_m) = if tz.len() == 5 && tz.as_bytes().get(2) == Some(&b':') {
            (
                tz.get(0..2)?.parse::<i64>().ok()?,
                tz.get(3..5)?.parse::<i64>().ok()?,
            )
        } else if tz.len() == 4 {
            (
                tz.get(0..2)?.parse::<i64>().ok()?,
                tz.get(2..4)?.parse::<i64>().ok()?,
            )
        } else {
            return None;
        };
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        let mag = tz_h * 3600 + tz_m * 60;
        if sign == b'+' { mag } else { -mag }
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second.min(59))?
        .checked_sub(offset_secs)?;
    u64::try_from(secs).ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i64 = i64::from(m);
    let d_i64 = i64::from(d);
    let doy = (153 * (m_i64 + if m_i64 > 2 { -3 } else { 9 }) + 2) / 5 + d_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Normalized trust-service type derived from ETSI TS 119 612 (v2.4.1 / TLv6) and
/// ETSI TS 119 602 (LoTE) URIs.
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
    /// Qualified Preservation Service for QES/QESeal (`Svctype/PSES/Q`).
    PsesQ,
    /// Qualified Electronic Registered Delivery Service (`Svctype/EDS/Q`).
    EdsQ,
    /// Non-qualified Electronic Delivery Service (`Svctype/EDS`).
    Eds,
    /// Qualified Remote QSCD Management for Electronic Signatures (`Svctype/RemoteQSigCDManagement/Q`).
    RemoteQsigCdManagementQ,
    /// Qualified Remote QSCD Management for Electronic Seals (`Svctype/RemoteQSealCDManagement/Q`).
    RemoteQsealCdManagementQ,
    /// Qualified Electronic Archiving Service (eIDAS 2.0 / TLv6 `eArchiving/Q`).
    QualifiedArchiving,
    /// Qualified Electronic Ledger Service (eIDAS 2.0 / TLv6 `Ledgers/Q`).
    QualifiedLedger,
    /// Non-qualified Electronic Ledger Service (`Ledgers`).
    Ledger,
    /// OCSP responder (`Svctype/Certstatus/OCSP*`).
    Ocsp,
    /// CRL issuer (`Svctype/Certstatus/CRL*`).
    Crl,
    /// Qualified Electronic Attestation of Attributes (`Svctype/EAA/Q`).
    Qeaa,
    /// Non-qualified Electronic Attestation of Attributes (`Svctype/EAA`).
    Eaa,
    /// Public-sector-body EAA provider (`Pub-EAA` / `19602/SvcType/EAA/Pub`).
    PubEaa,
    /// National Root CA for QC (`Svctype/NationalRootCA-QC`).
    NationalRootCaQc,
    /// EUDI Wallet PID Issuance service (`19602/SvcType/PID/Issuance`).
    PidIssuance,
    /// EUDI Wallet PID Revocation service (`19602/SvcType/PID/Revocation`).
    PidRevocation,
    /// EUDI Wallet Provider (`19602/SvcType/WalletProvider`).
    WalletProvider,
    /// Wallet Relying Party Access Certificate Authority (WRPAC).
    WrpAccessCa,
    /// Wallet Relying Party Registration Certificate Provider (WRPRC).
    WrpRegistrationProvider,
    /// EUDI Wallet Registrar (`19602/SvcType/Registrar`).
    Registrar,
    /// C2PA Conformance Trust List Claim-Signing CA (`C2PA-TRUST-LIST`).
    C2paClaimSigningCa,
    /// C2PA Conformance TSA Trust List Time-Stamping Authority (`C2PA-TSA-TRUST-LIST`).
    C2paTsa,
    /// Unclassified service type URI.
    Other,
}

impl TrustServiceCategory {
    /// Classify a standard ETSI TS 119 612 / TS 119 602 `ServiceTypeIdentifier` URI.
    pub fn from_etsi_uri(uri: &str) -> Self {
        let trimmed = uri.trim().trim_end_matches('/');
        let lower = trimmed.to_ascii_lowercase();
        if lower.ends_with("/ca/qc") {
            Self::CaQc
        } else if lower.ends_with("/ca/pkc") {
            Self::CaPkc
        } else if lower.ends_with("/tsa/qtst") {
            Self::TsaQtst
        } else if lower.contains("/tsa") {
            Self::Tsa
        } else if lower.contains("/qesvalidation") {
            Self::QesValidation
        } else if lower.ends_with("/pses/q") || lower.contains("/pses/q/") {
            Self::PsesQ
        } else if lower.ends_with("/eds/q") {
            Self::EdsQ
        } else if lower.ends_with("/eds") {
            Self::Eds
        } else if lower.contains("/remoteqsigcdmanagement/q")
            || lower.contains("/qremmanage") && lower.contains("sig")
        {
            Self::RemoteQsigCdManagementQ
        } else if lower.contains("/remoteqsealcdmanagement/q")
            || lower.contains("/qremmanage") && lower.contains("seal")
        {
            Self::RemoteQsealCdManagementQ
        } else if lower.ends_with("/earchiving/q")
            || lower.ends_with("/archiving/q")
            || lower.ends_with("/qarch")
            || lower.ends_with("/earch/q")
        {
            Self::QualifiedArchiving
        } else if lower.ends_with("/ledgers/q")
            || lower.ends_with("/ledger/q")
            || lower.ends_with("/eledgers/q")
            || lower.ends_with("/eledger/q")
        {
            Self::QualifiedLedger
        } else if lower.ends_with("/ledgers") || lower.ends_with("/ledger") {
            Self::Ledger
        } else if lower.contains("/certstatus/ocsp") {
            Self::Ocsp
        } else if lower.contains("/certstatus/crl") {
            Self::Crl
        } else if lower.ends_with("/eaa/pub-eaa")
            || lower.ends_with("/pub-eaa")
            || lower.contains("/svctype/pubeaa")
            || lower.contains("/svctype/eaa/pub")
        {
            Self::PubEaa
        } else if lower.ends_with("/eaa/q") {
            Self::Qeaa
        } else if lower.ends_with("/eaa") {
            Self::Eaa
        } else if lower.ends_with("/nationalrootca-qc") {
            Self::NationalRootCaQc
        } else if lower.ends_with("/pid/issuance")
            || lower.ends_with("/svctype/pid")
            || lower.contains("/pid/issuance")
        {
            Self::PidIssuance
        } else if lower.ends_with("/pid/revocation") || lower.contains("/pid/revocation") {
            Self::PidRevocation
        } else if lower.contains("/walletprovider") || lower.contains("/wallet/issuance") {
            Self::WalletProvider
        } else if lower.contains("/wrpac") || lower.contains("/accesscertificate") {
            Self::WrpAccessCa
        } else if lower.contains("/wrprc") || lower.contains("/registrationcertificate") {
            Self::WrpRegistrationProvider
        } else if lower.contains("/registrar") {
            Self::Registrar
        } else if lower.contains("c2pa") && (lower.contains("tsa") || lower.contains("timestamp")) {
            Self::C2paTsa
        } else if lower.contains("c2pa") {
            Self::C2paClaimSigningCa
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
            Self::PsesQ => "適格長期保存サービス (PSES/Q)",
            Self::EdsQ => "適格電子書留配達サービス (EDS/Q)",
            Self::Eds => "電子配達サービス (EDS)",
            Self::RemoteQsigCdManagementQ => "適格リモート署名作成デバイス管理 (RemoteQSigCD)",
            Self::RemoteQsealCdManagementQ => "適格リモートシール作成デバイス管理 (RemoteQSealCD)",
            Self::QualifiedArchiving => "適格電子アーカイブサービス (eArchiving/Q)",
            Self::QualifiedLedger => "適格電子台帳サービス (Ledgers/Q)",
            Self::Ledger => "電子台帳サービス (Ledgers)",
            Self::Ocsp => "OCSP レスポンダー",
            Self::Crl => "CRL 発行局",
            Self::Qeaa => "適格属性証明発行者 (QEAA)",
            Self::Eaa => "属性証明発行者 (EAA)",
            Self::PubEaa => "公的機関属性証明発行者 (PuB-EAA)",
            Self::NationalRootCaQc => "国家ルート認証局 (NationalRootCA-QC)",
            Self::PidIssuance => "PID 発行サービス (EUDI Wallet)",
            Self::PidRevocation => "PID 失効サービス (EUDI Wallet)",
            Self::WalletProvider => "EUDI ウォレットプロバイダ",
            Self::WrpAccessCa => "RP アクセス証明書認証局 (WRPAC)",
            Self::WrpRegistrationProvider => "RP 登録証明書発行者 (WRPRC)",
            Self::Registrar => "RP 登録機関 (Registrar)",
            Self::C2paClaimSigningCa => "C2PA Claim 署名認証局 (C2PA CA)",
            Self::C2paTsa => "C2PA タイムスタンプ局 (C2PA TSA)",
            Self::Other => "その他トラストサービス",
        }
    }

    /// Return true if this service issues signing/seal certificates.
    pub const fn is_ca(&self) -> bool {
        matches!(
            self,
            Self::CaQc | Self::CaPkc | Self::NationalRootCaQc | Self::C2paClaimSigningCa
        )
    }

    /// Return true if this service issues RFC 3161 timestamps.
    pub const fn is_tsa(&self) -> bool {
        matches!(self, Self::TsaQtst | Self::Tsa | Self::C2paTsa)
    }

    /// Return true if this service type belongs to the C2PA Conformance Trust List ecosystem.
    pub const fn is_c2pa_service(&self) -> bool {
        matches!(self, Self::C2paClaimSigningCa | Self::C2paTsa)
    }

    /// Return true if this service type represents an eIDAS qualified trust service.
    pub const fn is_qualified_service(&self) -> bool {
        matches!(
            self,
            Self::CaQc
                | Self::TsaQtst
                | Self::QesValidation
                | Self::PsesQ
                | Self::EdsQ
                | Self::RemoteQsigCdManagementQ
                | Self::RemoteQsealCdManagementQ
                | Self::QualifiedArchiving
                | Self::QualifiedLedger
                | Self::Qeaa
                | Self::NationalRootCaQc
        )
    }

    /// Return true if this service type belongs to the EUDI Wallet / ETSI TS 119 602 ecosystem.
    pub const fn is_eudi_wallet_service(&self) -> bool {
        matches!(
            self,
            Self::PidIssuance
                | Self::PidRevocation
                | Self::WalletProvider
                | Self::PubEaa
                | Self::WrpAccessCa
                | Self::WrpRegistrationProvider
                | Self::Registrar
                | Self::Qeaa
                | Self::Eaa
        )
    }
}

/// Normalized lifecycle status derived from ETSI TS 119 612 / TS 119 602 `ServiceStatus` URIs.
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
    /// Listed in an ETSI TS 119 602 LoTE profile where `ServiceStatus` is intentionally omitted
    /// (for example, Annex D PID Providers) or explicitly marked `"trusted"` (C2PA Trust List).
    Listed,
    /// Withdrawn or ceased (`.../withdrawn` or `"untrusted"`).
    Withdrawn,
    /// Deprecated at national level (`.../deprecatedatnationallevel`).
    DeprecatedAtNationalLevel,
    /// Supervision ceased or revoked (`.../supervisionceased` / `supervisionrevoked`).
    RevokedOrCeased,
    /// Unclassified status URI.
    Other,
}

impl TrustServiceState {
    /// Classify a standard ETSI `ServiceStatus` URI (or C2PA LoTE `"trusted"`/`"untrusted"` value).
    pub fn from_etsi_uri(uri: &str) -> Self {
        let lower = uri.trim().trim_end_matches('/').to_ascii_lowercase();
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
        } else if lower == "trusted" || lower.ends_with("/trusted") {
            Self::Listed
        } else if lower.ends_with("/withdrawn")
            || lower == "untrusted"
            || lower.ends_with("/untrusted")
        {
            Self::Withdrawn
        } else if lower.ends_with("/deprecatedatnationallevel") {
            Self::DeprecatedAtNationalLevel
        } else if lower.ends_with("/supervisionceased") || lower.ends_with("/supervisionrevoked") {
            Self::RevokedOrCeased
        } else {
            Self::Other
        }
    }

    /// Classify an optional `ServiceStatus` URI (supporting ETSI TS 119 602 profiles that omit status).
    pub fn from_optional_etsi_uri(uri: Option<&str>, allow_omitted_status: bool) -> Self {
        match uri.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => Self::from_etsi_uri(u),
            None if allow_omitted_status => Self::Listed,
            None => Self::Other,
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
                | Self::Listed
        )
    }

    /// Return true strictly when the service carries the eIDAS qualified `granted` status.
    pub const fn is_qualified_granted(self) -> bool {
        matches!(self, Self::Granted)
    }

    /// Human-readable Japanese status label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Granted => "認定済 (granted)",
            Self::RecognizedAtNationalLevel => "国内認定 (recognised)",
            Self::Accredited => "認定 (accredited)",
            Self::UnderSupervision => "監督下 (under supervision)",
            Self::Listed => "リスト収載 (LoTE listed)",
            Self::Withdrawn => "取消・終了 (withdrawn)",
            Self::DeprecatedAtNationalLevel => "非推奨 (deprecated)",
            Self::RevokedOrCeased => "監督終了・取消",
            Self::Other => "その他",
        }
    }
}

/// Digital identity representation for a trust service (ETSI TS 119 612 §5.5.3 / TS 119 602 §6.6.3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ServiceDigitalIdentity {
    /// X.509 certificate identified by its SHA-256 hex digest (raw DER carried in `cert_ders`).
    X509Certificate { sha256: String },
    /// Subject Key Identifier (lowercase hex).
    X509Ski { ski_hex: String },
    /// Subject Distinguished Name string (metadata only; never sufficient alone as a trust anchor).
    X509SubjectName { subject_name: String },
    /// Public key expressed as a JSON Web Key (JWK, used by ETSI TS 119 602 JSON LoTE).
    Jwk { jwk: serde_json::Value },
    /// Other scheme-defined identifier URI or string (ETSI TS 119 602 §6.6.3.5).
    Other { value: String },
}

/// Normalized `AdditionalServiceInformation` URI (ETSI TS 119 612 §5.5.9.4).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AdditionalServiceInfo {
    /// Service is provided for electronic signatures (`.../SvcInfoExt/ForeSignatures`).
    ForESignatures,
    /// Service is provided for electronic seals (`.../SvcInfoExt/ForeSeals`).
    ForESeals,
    /// Service is provided for website authentication (`.../SvcInfoExt/ForWebSiteAuthentication`).
    ForWebSiteAuthentication,
    /// Unclassified additional service information URI.
    Other(String),
}

impl AdditionalServiceInfo {
    /// Parse an ETSI `AdditionalServiceInformation` URI.
    pub fn from_etsi_uri(uri: &str) -> Self {
        let trimmed = uri.trim().trim_end_matches('/');
        let lower = trimmed.to_ascii_lowercase();
        if lower.ends_with("/foresignatures") {
            Self::ForESignatures
        } else if lower.ends_with("/foreseals") {
            Self::ForESeals
        } else if lower.ends_with("/forwebsiteauthentication") {
            Self::ForWebSiteAuthentication
        } else {
            Self::Other(trimmed.to_owned())
        }
    }
}

/// Qualification qualifier URI from ETSI TS 119 612 §5.5.9.2.3 (`Qualifications/QualificationElement`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QualificationQualifier {
    /// Overrule/assert qualified certificate statement (`.../SvcInfoExt/QCStatement`).
    QcStatement,
    /// Certificates matching criteria are supported by a QSCD (`.../QCWithQSCD` or legacy `QCWithSSCD`).
    QcWithQscd,
    /// Certificates matching criteria are NOT supported by a QSCD (`.../QCNoQSCD` or legacy `QCNoSSCD`).
    QcNoQscd,
    /// Private key resides in a QSCD managed on behalf of the signer (`.../QCQSCDManagedOnBehalf`).
    QcQscdManagedOnBehalf,
    /// QSCD status is taken as declared in the certificate (`.../QCQSCDStatusAsInCert` or `QCSSCDStatusAsInCert`).
    QcQscdStatusAsInCert,
    /// Qualified certificate for electronic signatures (`.../QCForESig`).
    QcForESig,
    /// Qualified certificate for electronic seals (`.../QCForESeal`).
    QcForESeal,
    /// Qualified certificate for website authentication (`.../QCForWSA`).
    QcForWsa,
    /// Qualified certificate issued to a legal person (`.../QCForLegalPerson`).
    QcForLegalPerson,
    /// Certificates matching criteria are explicitly NOT qualified (`.../NotQualified`).
    NotQualified,
    /// Unclassified qualifier URI.
    Other(String),
}

impl QualificationQualifier {
    /// Parse an ETSI `Qualifier` URI.
    pub fn from_etsi_uri(uri: &str) -> Self {
        let trimmed = uri.trim().trim_end_matches('/');
        let lower = trimmed.to_ascii_lowercase();
        if lower.ends_with("/qcstatement") {
            Self::QcStatement
        } else if lower.ends_with("/qcwithqscd") || lower.ends_with("/qcwithsscd") {
            Self::QcWithQscd
        } else if lower.ends_with("/qcnoqscd") || lower.ends_with("/qcnosscd") {
            Self::QcNoQscd
        } else if lower.ends_with("/qcqscdmanagedonbehalf") {
            Self::QcQscdManagedOnBehalf
        } else if lower.ends_with("/qcqscdstatusasincert")
            || lower.ends_with("/qcsscdstatusasincert")
        {
            Self::QcQscdStatusAsInCert
        } else if lower.ends_with("/qcforesig") {
            Self::QcForESig
        } else if lower.ends_with("/qcforeseal") {
            Self::QcForESeal
        } else if lower.ends_with("/qcforwsa") {
            Self::QcForWsa
        } else if lower.ends_with("/qcforlegalperson") {
            Self::QcForLegalPerson
        } else if lower.ends_with("/notqualified") {
            Self::NotQualified
        } else {
            Self::Other(trimmed.to_owned())
        }
    }
}

/// Boolean combinator for ETSI TS 119 612 `CriteriaList/@assert`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CriteriaCombinator {
    /// All sub-criteria must match (`assert="all"`).
    #[default]
    All,
    /// At least one sub-criterion must match (`assert="atLeastOne"`).
    AtLeastOne,
    /// None of the sub-criteria may match (`assert="none"`).
    None,
}

/// Filter criteria matching end-entity certificates under a `QualificationElement`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationCriteria {
    /// Boolean combinator (`all`, `atLeastOne`, `none`).
    #[serde(default)]
    pub combinator: CriteriaCombinator,
    /// Required certificate policy OIDs (each set represents an AND group; any matching set satisfies the policy criterion).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_sets: Vec<Vec<String>>,
    /// KeyUsage bit assertions `(bit_name, expected_value)` (e.g. `("nonRepudiation", true)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_usage_bits: Vec<(String, bool)>,
    /// Required `QCStatements` / `CertDna` / `ExtendedKeyUsage` OIDs (`OtherCriteriaList`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asserted_oids: Vec<String>,
    /// Nested sub-criteria lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested: Vec<QualificationCriteria>,
}

impl QualificationCriteria {
    /// Evaluate whether a certificate with the given policies, key usages, EKU OIDs, and
    /// QCStatement OIDs satisfies this criteria tree.
    pub fn matches_certificate(
        &self,
        cert_policies: &[String],
        cert_key_usages: &[String],
        cert_ekus: &[String],
        cert_qc_oids: &[String],
    ) -> bool {
        let mut results: Vec<bool> = Vec::new();

        if !self.policy_sets.is_empty() {
            let policy_match = self.policy_sets.iter().any(|set| {
                !set.is_empty() && set.iter().all(|oid| cert_policies.iter().any(|p| p == oid))
            });
            results.push(policy_match);
        }

        if !self.key_usage_bits.is_empty() {
            let ku_match = self.key_usage_bits.iter().all(|(bit, expected)| {
                let normalized = normalize_ku_name(bit);
                let present = cert_key_usages
                    .iter()
                    .any(|u| normalize_ku_name(u) == normalized);
                present == *expected
            });
            results.push(ku_match);
        }

        if !self.asserted_oids.is_empty() {
            let oid_match = self.asserted_oids.iter().all(|oid| {
                cert_ekus.iter().any(|e| e == oid)
                    || cert_qc_oids.iter().any(|q| q == oid)
                    || cert_policies.iter().any(|p| p == oid)
            });
            results.push(oid_match);
        }

        for sub in &self.nested {
            results.push(sub.matches_certificate(
                cert_policies,
                cert_key_usages,
                cert_ekus,
                cert_qc_oids,
            ));
        }

        if results.is_empty() {
            return true;
        }
        match self.combinator {
            CriteriaCombinator::All => results.into_iter().all(|v| v),
            CriteriaCombinator::AtLeastOne => results.into_iter().any(|v| v),
            CriteriaCombinator::None => results.into_iter().all(|v| !v),
        }
    }
}

fn normalize_ku_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "nonrepudiation" | "non_repudiation" | "contentcommitment" | "content_commitment" => {
            "contentcommitment".to_owned()
        }
        "digitalsignature" | "digital_signature" => "digitalsignature".to_owned(),
        "keyencipherment" | "key_encipherment" => "keyencipherment".to_owned(),
        "dataencipherment" | "data_encipherment" => "dataencipherment".to_owned(),
        "keyagreement" | "key_agreement" => "keyagreement".to_owned(),
        "keycertsign" | "key_cert_sign" => "keycertsign".to_owned(),
        "crlsign" | "crl_sign" => "crlsign".to_owned(),
        "encipheronly" | "encipher_only" => "encipheronly".to_owned(),
        "decipheronly" | "decipher_only" => "decipheronly".to_owned(),
        other => other.to_owned(),
    }
}

/// A single `QualificationElement` entry applying qualifiers to certificates matching `criteria`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationRule {
    /// Qualifiers asserted when `criteria` matches.
    pub qualifiers: Vec<QualificationQualifier>,
    /// Filter criteria evaluated against the end-entity certificate.
    pub criteria: QualificationCriteria,
}

/// Structured `ServiceInformationExtensions` (ETSI TS 119 612 §5.5.9).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInformationExtensions {
    /// Additional service information (`ForeSignatures`, `ForeSeals`, `ForWebSiteAuthentication`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_service_information: Vec<AdditionalServiceInfo>,
    /// `Qualifications` override rules for `CA/QC` services.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qualifications: Vec<QualificationRule>,
    /// ISO-8601 timestamp until which revocation info for expired certs is kept (`ExpiredCertsRevocationInfo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired_certs_revocation_info: Option<String>,
    /// Successor TSP name / URI if the service was taken over (`TakenOverBy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_over_by: Option<String>,
}

/// Historical status entry from `<ServiceHistory>/<ServiceHistoryInstance>` (ETSI TS 119 612 §5.5.10).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHistoryEntry {
    /// Raw service type URI active during this historical interval.
    pub service_type_uri: String,
    /// Normalized service category.
    pub category: TrustServiceCategory,
    /// Raw service status URI active during this historical interval.
    pub status_uri: String,
    /// Normalized lifecycle state.
    pub state: TrustServiceState,
    /// ISO-8601 timestamp when this historical status took effect.
    pub status_starting_time: String,
    /// Service information extensions applicable during this historical interval.
    #[serde(default)]
    pub extensions: ServiceInformationExtensions,
}

impl ServiceHistoryEntry {
    /// Create a [`ServiceHistoryEntry`] and automatically classify its URIs.
    pub fn new(
        service_type_uri: impl Into<String>,
        status_uri: impl Into<String>,
        status_starting_time: impl Into<String>,
    ) -> Self {
        let service_type_uri = service_type_uri.into();
        let status_uri = status_uri.into();
        let category = TrustServiceCategory::from_etsi_uri(&service_type_uri);
        let state = TrustServiceState::from_etsi_uri(&status_uri);
        Self {
            service_type_uri,
            category,
            status_uri,
            state,
            status_starting_time: status_starting_time.into(),
            extensions: ServiceInformationExtensions::default(),
        }
    }
}

/// Effective status of a trust service evaluated at a specific point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveServiceStatus<'a> {
    /// Effective normalized category at the evaluation time.
    pub category: &'a TrustServiceCategory,
    /// Effective lifecycle state at the evaluation time.
    pub state: TrustServiceState,
    /// Effective service information extensions at the evaluation time.
    pub extensions: &'a ServiceInformationExtensions,
    /// Start timestamp (UTC Unix seconds) of this status interval, if known.
    pub interval_start_unix: Option<u64>,
    /// Exclusive end timestamp (UTC Unix seconds) of this status interval (`None` if current).
    pub interval_end_unix: Option<u64>,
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
    /// Declared MIME type (e.g. `"application/vnd.etsi.tsl+xml"` or `"application/json"`).
    pub mime_type: Option<String>,
    /// Declared `TSLType` / `LoTEType` URI of the referenced list, when present in `AdditionalInformation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsl_type: Option<String>,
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
            tsl_type: None,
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
    /// Additional digital identity records (SKI, SubjectName, JWK, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digital_identities: Vec<ServiceDigitalIdentity>,
    /// Structured `ServiceInformationExtensions` for the current service status.
    #[serde(default)]
    pub extensions: ServiceInformationExtensions,
    /// Chronological `ServiceHistory` entries for historical qualification and LTV checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ServiceHistoryEntry>,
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
        let digital_identities = cert_ders
            .iter()
            .map(|der| ServiceDigitalIdentity::X509Certificate {
                sha256: sha256_hex(der),
            })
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
            digital_identities,
            extensions: ServiceInformationExtensions::default(),
            history: Vec::new(),
        }
    }

    /// Create a [`TrustServiceRecord`] for an ETSI TS 119 602 LoTE profile where `ServiceStatus`
    /// may be omitted (resulting in [`TrustServiceState::Listed`]).
    pub fn new_lote(
        entity_name: impl Into<String>,
        service_name: impl Into<String>,
        service_type_uri: impl Into<String>,
        status_uri: Option<String>,
        status_starting_time: Option<String>,
        cert_ders: Vec<Vec<u8>>,
        extra_identities: Vec<ServiceDigitalIdentity>,
    ) -> Self {
        let service_type_uri = service_type_uri.into();
        let state = TrustServiceState::from_optional_etsi_uri(status_uri.as_deref(), true);
        let category = TrustServiceCategory::from_etsi_uri(&service_type_uri);
        let cert_summaries = cert_ders
            .iter()
            .filter_map(|der| parse_x509_der(der))
            .collect();
        let mut digital_identities: Vec<ServiceDigitalIdentity> = cert_ders
            .iter()
            .map(|der| ServiceDigitalIdentity::X509Certificate {
                sha256: sha256_hex(der),
            })
            .collect();
        digital_identities.extend(extra_identities);
        Self {
            tsp_name: entity_name.into(),
            service_name: service_name.into(),
            service_type_uri,
            category,
            status_uri: status_uri.unwrap_or_default(),
            state,
            status_starting_time,
            cert_summaries,
            cert_ders,
            digital_identities,
            extensions: ServiceInformationExtensions::default(),
            history: Vec::new(),
        }
    }

    /// Return lowercase hex SHA-256 digests of all embedded X.509 digital-identity certificates.
    pub fn cert_sha256s(&self) -> Vec<String> {
        self.cert_ders.iter().map(|der| sha256_hex(der)).collect()
    }

    /// Resolve the effective service category, status, and extensions at `unix_seconds`
    /// by walking the current status and [`Self::history`] intervals (ETSI TS 119 615).
    ///
    /// Returns `None` if `unix_seconds` predates the earliest known status starting time.
    pub fn status_at(&self, unix_seconds: u64) -> Option<EffectiveServiceStatus<'_>> {
        let current_start = self
            .status_starting_time
            .as_deref()
            .and_then(parse_iso8601_utc_unix);

        // If no starting time is recorded (for example, LoTE profile omitting status),
        // fall back to the current status when there is no history.
        if current_start.is_none() && self.history.is_empty() {
            return Some(EffectiveServiceStatus {
                category: &self.category,
                state: self.state,
                extensions: &self.extensions,
                interval_start_unix: None,
                interval_end_unix: None,
            });
        }

        // Build chronological timeline: (start_unix, is_current, history_idx)
        let mut entries: Vec<(u64, Option<usize>)> = Vec::with_capacity(self.history.len() + 1);
        if let Some(start) = current_start {
            entries.push((start, None));
        }
        for (idx, h) in self.history.iter().enumerate() {
            if let Some(start) = parse_iso8601_utc_unix(&h.status_starting_time) {
                entries.push((start, Some(idx)));
            }
        }
        // Sort ascending by start time; on tie, prefer current (None) after historical entries.
        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.is_some().cmp(&a.1.is_some()))
        });

        // Find the latest interval whose start <= unix_seconds.
        let mut matched_pos: Option<usize> = None;
        for (pos, &(start, _)) in entries.iter().enumerate() {
            if start <= unix_seconds {
                matched_pos = Some(pos);
            } else {
                break;
            }
        }

        let pos = matched_pos?;
        let (start, hist_idx) = entries[pos];
        let end = entries.get(pos + 1).map(|&(next_start, _)| next_start);
        match hist_idx {
            None => Some(EffectiveServiceStatus {
                category: &self.category,
                state: self.state,
                extensions: &self.extensions,
                interval_start_unix: Some(start),
                interval_end_unix: end,
            }),
            Some(idx) => {
                let h = &self.history[idx];
                Some(EffectiveServiceStatus {
                    category: &h.category,
                    state: h.state,
                    extensions: &h.extensions,
                    interval_start_unix: Some(start),
                    interval_end_unix: end,
                })
            }
        }
    }
}

/// Freshness state of a trust list relative to a verification timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum TrustListFreshness {
    /// `issue_date <= now <= next_update`.
    Fresh,
    /// Evaluation time is past `next_update` (fatal for LOTL, warning for national TL per TS 119 615).
    Expired {
        /// Parsed `next_update` timestamp in UTC Unix seconds.
        next_update_unix: u64,
    },
    /// Evaluation time is earlier than `issue_date`.
    NotYetIssued {
        /// Parsed `issue_date` timestamp in UTC Unix seconds.
        issue_unix: u64,
    },
    /// `next_update` was absent or unparseable.
    MissingNextUpdate,
}

/// Format-agnostic snapshot of a parsed Trust Service Status List (TSL / LOTL / LoTE).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustListSnapshot {
    /// TSL / LoTE version identifier (e.g. `"5"`, `"6"` for TLv6 / TS 119 612 v2.4.1, `"1"` for LoTE).
    pub tsl_version: Option<String>,
    /// Monotonically increasing list sequence number.
    pub sequence_number: Option<u64>,
    /// TSL type / LoTE type URI (EUgeneric, EUlistofthelists, EUPIDProvidersList, etc.).
    pub tsl_type: Option<String>,
    /// Scheme operator name.
    pub scheme_operator: Option<String>,
    /// Territory code (e.g. `"EU"`, `"JP"`, `"DE"`).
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
    /// Return true if this snapshot declares an EU/generic List of Trusted Lists (`LOTL`) type.
    pub fn is_lotl(&self) -> bool {
        self.tsl_type
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().contains("listofthelists"))
    }

    /// Return true if this snapshot uses TLv6 (`TSLVersionIdentifier == "6"`, ETSI TS 119 612 v2.3.1+/v2.4.1).
    pub fn is_tlv6(&self) -> bool {
        self.tsl_version.as_deref().map(str::trim) == Some("6")
    }

    /// Evaluate the freshness of this trust list at `verification_time_unix`.
    pub fn freshness_at(&self, verification_time_unix: u64) -> TrustListFreshness {
        if let Some(issue_unix) = self.issue_date.as_deref().and_then(parse_iso8601_utc_unix)
            && verification_time_unix < issue_unix
        {
            return TrustListFreshness::NotYetIssued { issue_unix };
        }
        match self.next_update.as_deref().and_then(parse_iso8601_utc_unix) {
            Some(next_update_unix) if verification_time_unix > next_update_unix => {
                TrustListFreshness::Expired { next_update_unix }
            }
            Some(_) => TrustListFreshness::Fresh,
            None => TrustListFreshness::MissingNextUpdate,
        }
    }

    /// Build a [`TrustListSnapshot`] representing the bundled Japanese public-document CA presets
    /// (`GPKI`, `LGPKI`, `MOJ CRCA`, `JPKI`) so domestic Japanese and EU trust lists share one model.
    pub fn from_jp_bundled_presets() -> Self {
        let mut snapshot = Self {
            tsl_version: Some("6".to_owned()),
            sequence_number: Some(1),
            tsl_type: Some("urn:sorane:trust-list:jp-bundled-presets".to_owned()),
            scheme_operator: Some("sorane-trust bundled Japanese public CA presets".to_owned()),
            territory: Some("JP".to_owned()),
            issue_date: Some("2026-01-01T00:00:00Z".to_owned()),
            next_update: None,
            pointers: Vec::new(),
            services: Vec::new(),
        };
        for preset in trust_anchors::all_trust_presets() {
            for anchor in preset.anchors {
                let mut record = TrustServiceRecord::new(
                    preset.label,
                    anchor.label,
                    "http://uri.etsi.org/TrstSvc/Svctype/CA/PKC",
                    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel",
                    None,
                    vec![anchor.der.to_vec()],
                );
                record
                    .extensions
                    .additional_service_information
                    .push(AdditionalServiceInfo::ForESignatures);
                snapshot.services.push(record);
            }
        }
        snapshot
    }

    /// Collect deduplicated DER certificates from currently active trust services matching `predicate`.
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

    /// Collect deduplicated DER certificates from trust services that were active at `unix_seconds`
    /// (honoring [`TrustServiceRecord::history`] for historical / LTV signature verification).
    pub fn active_cert_ders_at<F>(&self, unix_seconds: u64, mut predicate: F) -> Vec<Vec<u8>>
    where
        F: FnMut(&TrustServiceRecord, &EffectiveServiceStatus<'_>) -> bool,
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for svc in &self.services {
            if let Some(eff) = svc.status_at(unix_seconds)
                && eff.state.is_active()
                && predicate(svc, &eff)
            {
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

    /// Collect DER trust-anchor certificates for CA services active at `unix_seconds`.
    pub fn active_ca_ders_at(&self, unix_seconds: u64) -> Vec<Vec<u8>> {
        self.active_cert_ders_at(unix_seconds, |_, eff| eff.category.is_ca())
    }

    /// Collect DER trust-anchor certificates for TSA services active at `unix_seconds`.
    pub fn active_tsa_ders_at(&self, unix_seconds: u64) -> Vec<Vec<u8>> {
        self.active_cert_ders_at(unix_seconds, |_, eff| eff.category.is_tsa())
    }

    /// Build [`CertificateValidationOptions`] seeded with active CA anchors from this trust list.
    ///
    /// Prefer [`VerifiedTrustList::document_validation_options`] or [`TrustListPool::document_validation_options`]
    /// to enforce signature-verification and `NextUpdate` invariants at the type level.
    #[cfg(feature = "verification")]
    pub fn document_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        CertificateValidationOptions::new(verification_time_unix_seconds, self.active_ca_ders())
    }

    /// Build [`CertificateValidationOptions`] seeded with active TSA anchors from this trust list.
    ///
    /// Prefer [`VerifiedTrustList::tsa_validation_options`] or [`TrustListPool::tsa_validation_options`]
    /// to enforce signature-verification and `NextUpdate` invariants at the type level.
    #[cfg(feature = "verification")]
    pub fn tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        let mut opts = CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.active_tsa_ders(),
        );
        opts.allow_end_entity_trust_anchors = true;
        opts
    }
}

/// Cryptographic verification provenance recorded when promoting a [`TrustListSnapshot`]
/// into a [`VerifiedTrustList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustListVerificationMeta {
    /// Signature format verified (e.g. `"xades-enveloped-b-b"`, `"jades-compact-b-b"`, `"bundled-sha256-pin"`).
    pub signature_format: String,
    /// Lowercase hex SHA-256 of the verified signer certificate (if signed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cert_sha256: Option<String>,
    /// UTC Unix seconds at which the list signature and freshness were checked.
    pub verified_at_unix: u64,
    /// Optional source URL from which the caller obtained the list (metadata only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

/// Type-safe wrapper around a [`TrustListSnapshot`] whose container signature and freshness
/// policy have been verified per ADR-002 and ETSI TS 119 615.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTrustList {
    snapshot: TrustListSnapshot,
    meta: TrustListVerificationMeta,
    freshness: TrustListFreshness,
    warnings: Vec<String>,
}

impl VerifiedTrustList {
    /// Promote a [`TrustListSnapshot`] into a [`VerifiedTrustList`] after the caller has
    /// cryptographically verified the list's signature (for example, Enveloped XAdES-B-B
    /// in `sorane-xml` or Compact JAdES-B-B in `sorane-trust::jades`).
    ///
    /// Enforces ETSI TS 119 615 freshness semantics:
    /// - A LOTL (`is_lotl()`) that is past `next_update` or `NotYetIssued` is rejected.
    /// - A national TL / LoTE that is past `next_update` is accepted with an explicit warning.
    pub fn from_verified_signature(
        snapshot: TrustListSnapshot,
        meta: TrustListVerificationMeta,
    ) -> Result<Self, TrustError> {
        let freshness = snapshot.freshness_at(meta.verified_at_unix);
        let mut warnings = Vec::new();
        match freshness {
            TrustListFreshness::Fresh => {}
            TrustListFreshness::NotYetIssued { issue_unix } => {
                if snapshot.is_lotl() {
                    return Err(TrustError::CertificateValidation(format!(
                        "LOTL is not yet valid at {} (issue_date={issue_unix})",
                        meta.verified_at_unix
                    )));
                }
                warnings.push(format!(
                    "trust list issue_date ({issue_unix}) is in the future relative to {}",
                    meta.verified_at_unix
                ));
            }
            TrustListFreshness::Expired { next_update_unix } => {
                if snapshot.is_lotl() {
                    return Err(TrustError::CertificateValidation(format!(
                        "LOTL expired at {next_update_unix} (verified_at={})",
                        meta.verified_at_unix
                    )));
                }
                warnings.push(format!(
                    "trust list next_update ({next_update_unix}) has elapsed; retaining with warning per ETSI TS 119 615"
                ));
            }
            TrustListFreshness::MissingNextUpdate => {
                if snapshot.is_lotl() {
                    return Err(TrustError::CertificateValidation(
                        "LOTL is missing a valid NextUpdate timestamp".into(),
                    ));
                }
                warnings.push("trust list has no parseable NextUpdate timestamp".into());
            }
        }
        Ok(Self {
            snapshot,
            meta,
            freshness,
            warnings,
        })
    }

    /// Build a [`VerifiedTrustList`] from `sorane-trust`'s bundled SHA-256-pinned Japanese CA presets.
    pub fn from_jp_bundled_presets(verified_at_unix: u64) -> Self {
        Self {
            snapshot: TrustListSnapshot::from_jp_bundled_presets(),
            meta: TrustListVerificationMeta {
                signature_format: "bundled-sha256-pin".to_owned(),
                signer_cert_sha256: None,
                verified_at_unix,
                source_url: None,
            },
            freshness: TrustListFreshness::Fresh,
            warnings: Vec::new(),
        }
    }

    /// Borrow the underlying [`TrustListSnapshot`].
    pub fn snapshot(&self) -> &TrustListSnapshot {
        &self.snapshot
    }

    /// Borrow the cryptographic verification metadata.
    pub fn verification_meta(&self) -> &TrustListVerificationMeta {
        &self.meta
    }

    /// Return the evaluated freshness state of this list.
    pub fn freshness(&self) -> TrustListFreshness {
        self.freshness
    }

    /// Return any non-fatal warnings produced during verification (e.g. stale national TL).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Build eIDAS-configured [`CertificateValidationOptions`] seeded with CA anchors active
    /// at `verification_time_unix_seconds` (honoring `ServiceHistory`).
    #[cfg(feature = "verification")]
    pub fn document_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        let anchors = self
            .snapshot
            .active_ca_ders_at(verification_time_unix_seconds);
        CertificateValidationOptions::new(verification_time_unix_seconds, anchors)
            .with_eidas_defaults()
    }

    /// Build [`CertificateValidationOptions`] seeded with TSA anchors active at
    /// `verification_time_unix_seconds` (allowing direct end-entity TSA trust anchors).
    #[cfg(feature = "verification")]
    pub fn tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        let anchors = self
            .snapshot
            .active_tsa_ders_at(verification_time_unix_seconds);
        let mut opts = CertificateValidationOptions::new(verification_time_unix_seconds, anchors);
        opts.allow_end_entity_trust_anchors = true;
        opts
    }
}

/// One step in a Sans-IO LOTL Pivot chain verification (ETSI TS 119 615 §4.1).
#[derive(Debug, Clone)]
pub struct LotlPivotStep {
    /// Verified LOTL snapshot at this pivot point.
    pub lotl: VerifiedTrustList,
    /// Raw DER bytes of the certificate that signed `lotl`.
    pub signer_cert_der: Vec<u8>,
}

/// Audit report returned by [`verify_lotl_pivot_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LotlPivotReport {
    /// Number of LOTL hops validated (1 when current LOTL is directly signed by an initial OJ anchor).
    pub hops_verified: usize,
    /// Final LOTL sequence number, if declared.
    pub final_sequence_number: Option<u64>,
    /// Lowercase hex SHA-256 of the final verified LOTL signer certificate.
    pub final_signer_sha256: String,
    /// Number of downstream national/regional trust-list pointers extracted from the final LOTL.
    pub pointer_count: usize,
}

/// Verify a chronological chain of LOTL pivot snapshots starting from pinned initial LOTL
/// signer certificates (for example, published in the Official Journal of the European Union).
///
/// Each step must:
/// 1. Be a verified LOTL (`is_lotl() == true`).
/// 2. Match `step.lotl.verification_meta().signer_cert_sha256` with `sha256_hex(&step.signer_cert_der)`.
/// 3. Be signed by a certificate present in the currently authorized LOTL signer set.
/// 4. Have a non-decreasing `sequence_number` (preventing rollback attacks, including `Some -> None`).
/// 5. For intermediate pivots, update the authorized signer set from its own self-pointer
///    (`PointersToOtherTSL` entry whose `tsl_type` indicates a LOTL).
pub fn verify_lotl_pivot_chain(
    initial_authorized_signer_ders: &[Vec<u8>],
    steps: &[LotlPivotStep],
) -> Result<LotlPivotReport, TrustError> {
    if initial_authorized_signer_ders.is_empty() {
        return Err(TrustError::CertificateValidation(
            "at least one pinned initial LOTL signer certificate is required".into(),
        ));
    }
    if steps.is_empty() {
        return Err(TrustError::CertificateValidation(
            "LOTL pivot chain must contain at least one LOTL snapshot".into(),
        ));
    }

    let mut authorized: Vec<Vec<u8>> = initial_authorized_signer_ders.to_vec();
    let mut prev_seq: Option<u64> = None;

    for (idx, step) in steps.iter().enumerate() {
        let snap = step.lotl.snapshot();
        if !snap.is_lotl() {
            return Err(TrustError::CertificateValidation(format!(
                "LOTL pivot step #{idx} does not declare a LOTL TSLType"
            )));
        }
        let step_signer_sha256 = sha256_hex(&step.signer_cert_der);
        if step.lotl.verification_meta().signer_cert_sha256.as_deref()
            != Some(step_signer_sha256.as_str())
        {
            return Err(TrustError::CertificateValidation(format!(
                "LOTL pivot step #{idx} signer certificate does not match verified signature metadata"
            )));
        }
        if !authorized.iter().any(|cert| cert == &step.signer_cert_der) {
            return Err(TrustError::CertificateValidation(format!(
                "LOTL pivot step #{idx} signer certificate is not in the authorized signer set"
            )));
        }
        match (prev_seq, snap.sequence_number) {
            (Some(prev), Some(curr)) if curr < prev => {
                return Err(TrustError::CertificateValidation(format!(
                    "LOTL sequence number rollback detected at step #{idx} ({curr} < {prev})"
                )));
            }
            (Some(prev), None) => {
                return Err(TrustError::CertificateValidation(format!(
                    "LOTL sequence number rollback detected at step #{idx} (missing sequence number after {prev})"
                )));
            }
            (_, Some(curr)) => {
                prev_seq = Some(curr);
            }
            (None, None) => {}
        }

        // Advance authorized LOTL signer set strictly from pointers whose TSLType declares a LOTL.
        let next_lotl_signers: Vec<Vec<u8>> = snap
            .pointers
            .iter()
            .filter(|ptr| {
                ptr.tsl_type
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains("listofthelists"))
            })
            .flat_map(|ptr| ptr.signer_cert_ders.iter().cloned())
            .collect();
        if !next_lotl_signers.is_empty() {
            authorized = next_lotl_signers;
        }
    }

    let last = &steps[steps.len() - 1];
    Ok(LotlPivotReport {
        hops_verified: steps.len(),
        final_sequence_number: last.lotl.snapshot().sequence_number,
        final_signer_sha256: sha256_hex(&last.signer_cert_der),
        pointer_count: last.lotl.snapshot().pointers.len(),
    })
}

/// Aggregated pool of [`VerifiedTrustList`]s (EU Member State TLs, LoTEs, Third Country TLs,
/// and bundled Japanese presets) with rollback protection and O(1) anchor lookup.
#[derive(Debug, Clone, Default)]
pub struct TrustListPool {
    lists: Vec<VerifiedTrustList>,
    /// Index from normalized `(territory, tsl_type)` to position in `lists` for monotonic sequence checks.
    key_index: HashMap<(String, String), usize>,
    /// Index from lowercase hex certificate SHA-256 to `(list_idx, service_idx)`.
    cert_sha256_index: HashMap<String, Vec<(usize, usize)>>,
}

impl TrustListPool {
    /// Create an empty [`TrustListPool`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update a [`VerifiedTrustList`] in the pool.
    ///
    /// Enforces monotonic `sequence_number` per normalized `(territory, tsl_type)` key to prevent
    /// stale list replay / rollback attacks.
    pub fn insert_or_update(&mut self, list: VerifiedTrustList) -> Result<(), TrustError> {
        let key = (
            list.snapshot()
                .territory
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_uppercase)
                .unwrap_or_else(|| "UNKNOWN".to_owned()),
            list.snapshot()
                .tsl_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
                .unwrap_or_else(|| "generic".to_owned()),
        );
        if let Some(&existing_idx) = self.key_index.get(&key) {
            let existing_seq = self.lists[existing_idx].snapshot().sequence_number;
            let new_seq = list.snapshot().sequence_number;
            match (existing_seq, new_seq) {
                (Some(old), Some(new)) if new < old => {
                    return Err(TrustError::CertificateValidation(format!(
                        "trust list rollback rejected for {}/{}: sequence {new} < {old}",
                        key.0, key.1
                    )));
                }
                (Some(old), None) => {
                    return Err(TrustError::CertificateValidation(format!(
                        "trust list rollback rejected for {}/{}: missing sequence number after {old}",
                        key.0, key.1
                    )));
                }
                _ => {}
            }
            self.lists[existing_idx] = list;
            self.rebuild_cert_index();
        } else {
            let idx = self.lists.len();
            self.lists.push(list);
            self.key_index.insert(key, idx);
            self.index_list_certs(idx);
        }
        Ok(())
    }

    /// Borrow all verified trust lists currently held in this pool.
    pub fn lists(&self) -> &[VerifiedTrustList] {
        &self.lists
    }

    /// Return all non-fatal warnings collected across lists in this pool.
    pub fn warnings(&self) -> Vec<String> {
        self.lists
            .iter()
            .flat_map(|l| l.warnings().iter().cloned())
            .collect()
    }

    /// Look up all `(VerifiedTrustList, TrustServiceRecord)` entries matching a certificate's
    /// lowercase hex SHA-256 digest.
    pub fn find_services_by_cert_sha256(
        &self,
        sha256_hex_str: &str,
    ) -> Vec<(&VerifiedTrustList, &TrustServiceRecord)> {
        let needle = sha256_hex_str.trim().to_ascii_lowercase();
        let Some(hits) = self.cert_sha256_index.get(&needle) else {
            return Vec::new();
        };
        hits.iter()
            .filter_map(|&(list_idx, svc_idx)| {
                let list = self.lists.get(list_idx)?;
                let svc = list.snapshot().services.get(svc_idx)?;
                Some((list, svc))
            })
            .collect()
    }

    /// Collect deduplicated CA trust-anchor DER bytes active at `unix_seconds` across all lists.
    pub fn active_ca_ders_at(&self, unix_seconds: u64) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut seen: HashMap<String, ()> = HashMap::new();
        for list in &self.lists {
            for der in list.snapshot().active_ca_ders_at(unix_seconds) {
                let hash = sha256_hex(&der);
                if seen.insert(hash, ()).is_none() {
                    out.push(der);
                }
            }
        }
        out
    }

    /// Collect deduplicated TSA trust-anchor DER bytes active at `unix_seconds` across all lists.
    pub fn active_tsa_ders_at(&self, unix_seconds: u64) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut seen: HashMap<String, ()> = HashMap::new();
        for list in &self.lists {
            for der in list.snapshot().active_tsa_ders_at(unix_seconds) {
                let hash = sha256_hex(&der);
                if seen.insert(hash, ()).is_none() {
                    out.push(der);
                }
            }
        }
        out
    }

    /// Collect deduplicated DER certificates across all lists active at `unix_seconds` matching `predicate`.
    pub fn active_cert_ders_at<F>(&self, unix_seconds: u64, mut predicate: F) -> Vec<Vec<u8>>
    where
        F: FnMut(&VerifiedTrustList, &TrustServiceRecord, &EffectiveServiceStatus<'_>) -> bool,
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut seen: HashMap<String, ()> = HashMap::new();
        for list in &self.lists {
            for svc in &list.snapshot().services {
                if let Some(eff) = svc.status_at(unix_seconds)
                    && eff.state.is_active()
                    && predicate(list, svc, &eff)
                {
                    for der in &svc.cert_ders {
                        let hash = sha256_hex(der);
                        if seen.insert(hash, ()).is_none() {
                            out.push(der.clone());
                        }
                    }
                }
            }
        }
        out
    }

    /// Build eIDAS-configured [`CertificateValidationOptions`] seeded with all active CA anchors
    /// in this pool at `verification_time_unix_seconds`.
    #[cfg(feature = "verification")]
    pub fn document_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.active_ca_ders_at(verification_time_unix_seconds),
        )
        .with_eidas_defaults()
    }

    /// Build [`CertificateValidationOptions`] seeded with all active TSA anchors in this pool
    /// at `verification_time_unix_seconds` (supporting direct end-entity TSA anchors).
    #[cfg(feature = "verification")]
    pub fn tsa_validation_options(
        &self,
        verification_time_unix_seconds: u64,
    ) -> CertificateValidationOptions {
        let mut opts = CertificateValidationOptions::new(
            verification_time_unix_seconds,
            self.active_tsa_ders_at(verification_time_unix_seconds),
        );
        opts.allow_end_entity_trust_anchors = true;
        opts
    }

    /// Look up all active `(VerifiedTrustList, TrustServiceRecord)` entries whose effective
    /// category at `unix_seconds` matches `category`.
    pub fn find_services_by_category_at(
        &self,
        category: &TrustServiceCategory,
        unix_seconds: u64,
    ) -> Vec<(&VerifiedTrustList, &TrustServiceRecord)> {
        let mut out = Vec::new();
        for list in &self.lists {
            for svc in &list.snapshot().services {
                if let Some(eff) = svc.status_at(unix_seconds)
                    && eff.state.is_active()
                    && eff.category == category
                {
                    out.push((list, svc));
                }
            }
        }
        out
    }

    /// Look up all `(VerifiedTrustList, TrustServiceRecord)` entries carrying a matching
    /// `X509SKI` digital identity (case-insensitive, ignoring `:` separators and whitespace).
    pub fn find_services_by_ski(
        &self,
        ski_hex: &str,
    ) -> Vec<(&VerifiedTrustList, &TrustServiceRecord)> {
        let needle = normalize_hex_key(ski_hex);
        if needle.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for list in &self.lists {
            for svc in &list.snapshot().services {
                let matched = svc.digital_identities.iter().any(|id| match id {
                    ServiceDigitalIdentity::X509Ski { ski_hex } => {
                        normalize_hex_key(ski_hex) == needle
                    }
                    _ => false,
                });
                if matched {
                    out.push((list, svc));
                }
            }
        }
        out
    }

    /// Resolve JWK public keys from active ETSI TS 119 602 LoTE trust services at `unix_seconds`
    /// matching `kid` (and optional `category_filter`).
    pub fn find_jwks_by_kid(
        &self,
        kid: &str,
        category_filter: Option<&TrustServiceCategory>,
        unix_seconds: u64,
    ) -> Vec<(&VerifiedTrustList, &TrustServiceRecord, &serde_json::Value)> {
        let needle = kid.trim();
        if needle.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for list in &self.lists {
            for svc in &list.snapshot().services {
                let Some(eff) = svc.status_at(unix_seconds) else {
                    continue;
                };
                if !eff.state.is_active() {
                    continue;
                }
                if let Some(expected_cat) = category_filter
                    && eff.category != expected_cat
                {
                    continue;
                }
                for id in &svc.digital_identities {
                    if let ServiceDigitalIdentity::Jwk { jwk } = id
                        && jwk.get("kid").and_then(serde_json::Value::as_str) == Some(needle)
                    {
                        out.push((list, svc, jwk));
                    }
                }
            }
        }
        out
    }

    fn index_list_certs(&mut self, list_idx: usize) {
        if let Some(list) = self.lists.get(list_idx) {
            for (svc_idx, svc) in list.snapshot().services.iter().enumerate() {
                for der in &svc.cert_ders {
                    let hash = sha256_hex(der);
                    let entry = self.cert_sha256_index.entry(hash).or_default();
                    if !entry.contains(&(list_idx, svc_idx)) {
                        entry.push((list_idx, svc_idx));
                    }
                }
            }
        }
    }

    fn rebuild_cert_index(&mut self) {
        self.cert_sha256_index.clear();
        for idx in 0..self.lists.len() {
            self.index_list_certs(idx);
        }
    }
}

/// Governance-aligned SHA-256 pinning manifest entry for externally supplied DER certificates
/// (for example, Official Journal of the European Union LOTL signer certificates or
/// government-accredited CA/TSA certificates).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinningEntry {
    /// Stable caller-defined identifier (e.g. `"eu-oj-lotl-2024-signer-1"`).
    pub id: String,
    /// Human-readable label for audit logs.
    pub label: String,
    /// Expected SHA-256 digest of the DER certificate in hex (colons/whitespace ignored).
    pub sha256: String,
    /// Optional official publication URL (e.g. EUR-Lex Official Journal notice).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

/// Verify caller-supplied DER certificates against their pinned SHA-256 manifest entries
/// before using them as LOTL signer anchors or PKI trust anchors.
///
/// Rejects empty inputs, oversized certificates (`> MAX_CERT_DER_BYTES`), malformed expected
/// digests, or any SHA-256 mismatch.
pub fn verify_pinned_der_entries(
    entries: &[(&PinningEntry, &[u8])],
) -> Result<Vec<Vec<u8>>, TrustError> {
    if entries.is_empty() {
        return Err(TrustError::CertificateValidation(
            "at least one pinned certificate entry is required".into(),
        ));
    }
    let mut verified = Vec::with_capacity(entries.len());
    for (pin, der) in entries {
        if der.is_empty() || der.len() > crate::x509::MAX_CERT_DER_BYTES {
            return Err(TrustError::SizeLimit(format!(
                "pinned certificate '{}' DER size {} is out of bounds",
                pin.id,
                der.len()
            )));
        }
        let expected = normalize_hex_key(&pin.sha256);
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TrustError::CertificateValidation(format!(
                "pinned certificate '{}' has invalid SHA-256 digest '{}'",
                pin.id, pin.sha256
            )));
        }
        let actual = sha256_hex(der);
        if actual != expected {
            return Err(TrustError::CertificateValidation(format!(
                "SHA-256 pin mismatch for '{}' ({}): expected {expected}, got {actual}",
                pin.id, pin.label
            )));
        }
        verified.push(der.to_vec());
    }
    Ok(verified)
}

fn normalize_hex_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Maximum number of PEM `CERTIFICATE` blocks parsed in a single bundle.
pub const MAX_PEM_CERTIFICATES: usize = 4_096;

/// Parse one or more `-----BEGIN CERTIFICATE-----` PEM blocks into deduplicated X.509 DER
/// certificates with bounded size and count limits.
///
/// Useful for ingesting PEM trust anchor bundles such as `C2PA-TRUST-LIST.pem`,
/// `C2PA-TSA-TRUST-LIST.pem`, or CAWG identity trust stores without external PEM crates.
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, TrustError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    if pem.len() > 64 * 1024 * 1024 {
        return Err(TrustError::SizeLimit(
            "PEM certificate bundle exceeds 64 MiB limit".into(),
        ));
    }

    let mut ders: Vec<Vec<u8>> = Vec::new();
    let mut rest = pem;
    while let Some(start_idx) = rest.find(BEGIN) {
        if ders.len() >= MAX_PEM_CERTIFICATES {
            return Err(TrustError::SizeLimit(format!(
                "PEM bundle exceeds {MAX_PEM_CERTIFICATES} certificates"
            )));
        }
        let after_begin = &rest[start_idx + BEGIN.len()..];
        let Some(end_idx) = after_begin.find(END) else {
            return Err(TrustError::CertificateValidation(
                "unterminated PEM CERTIFICATE block".into(),
            ));
        };
        let b64_body: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = crate::hash::decode_standard_base64(&b64_body).ok_or_else(|| {
            TrustError::CertificateValidation("invalid Base64 inside PEM CERTIFICATE block".into())
        })?;
        if der.is_empty() || der.len() > crate::x509::MAX_CERT_DER_BYTES {
            return Err(TrustError::SizeLimit(format!(
                "PEM certificate DER size {} is out of bounds",
                der.len()
            )));
        }
        if parse_x509_der(&der).is_none() {
            return Err(TrustError::CertificateValidation(
                "PEM block does not contain a valid X.509 DER certificate".into(),
            ));
        }
        if !ders.iter().any(|existing| existing == &der) {
            ders.push(der);
        }
        rest = &after_begin[end_idx + END.len()..];
    }

    if ders.is_empty() {
        return Err(TrustError::CertificateValidation(
            "no PEM CERTIFICATE blocks found".into(),
        ));
    }
    Ok(ders)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso8601_utc_and_offset_timestamps() {
        assert_eq!(parse_iso8601_utc_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc_unix("2016-07-01T00:00:00+02:00"),
            Some(EIDAS_ENFORCEMENT_UNIX_SECONDS)
        );
        assert_eq!(
            parse_iso8601_utc_unix("2026-04-29T00:00:00.500Z"),
            Some(1_777_420_800)
        );
        assert_eq!(parse_iso8601_utc_unix("2025-02-29T00:00:00Z"), None);
        assert_eq!(
            parse_iso8601_utc_unix("2024-02-29T12:30:00Z"),
            Some(1_709_209_800)
        );
    }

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
        // eIDAS 2.0 / TLv6 v2.4.1 additions
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/PSES/Q"),
            TrustServiceCategory::PsesQ
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/EDS/Q"),
            TrustServiceCategory::EdsQ
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri(
                "http://uri.etsi.org/TrstSvc/Svctype/RemoteQSigCDManagement/Q"
            ),
            TrustServiceCategory::RemoteQsigCdManagementQ
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri(
                "http://uri.etsi.org/TrstSvc/Svctype/RemoteQSealCDManagement/Q"
            ),
            TrustServiceCategory::RemoteQsealCdManagementQ
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/eArchiving/Q"),
            TrustServiceCategory::QualifiedArchiving
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/Ledgers/Q"),
            TrustServiceCategory::QualifiedLedger
        );
        // ETSI TS 119 602 LoTE service types
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/19602/SvcType/PID/Issuance"),
            TrustServiceCategory::PidIssuance
        );
        assert_eq!(
            TrustServiceCategory::from_etsi_uri("http://uri.etsi.org/TrstSvc/Svctype/EAA/Pub-EAA"),
            TrustServiceCategory::PubEaa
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
        assert_eq!(
            TrustServiceState::from_optional_etsi_uri(None, true),
            TrustServiceState::Listed
        );
        assert!(TrustServiceState::Listed.is_active());
        assert!(!TrustServiceState::Listed.is_qualified_granted());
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

    #[test]
    fn resolves_service_history_timeline_at_historical_and_current_times() {
        let mut svc = TrustServiceRecord::new(
            "Historical TSP",
            "QCA",
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn",
            Some("2026-01-01T00:00:00Z".into()),
            vec![vec![0x30, 0x99]],
        );
        svc.history.push(ServiceHistoryEntry::new(
            "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
            "2023-01-01T00:00:00Z",
        ));

        let t_before = parse_iso8601_utc_unix("2022-06-01T00:00:00Z").expect("ts");
        let t_granted = parse_iso8601_utc_unix("2025-06-01T00:00:00Z").expect("ts");
        let t_after = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");

        assert!(svc.status_at(t_before).is_none());
        assert_eq!(
            svc.status_at(t_granted).expect("granted").state,
            TrustServiceState::Granted
        );
        assert_eq!(
            svc.status_at(t_after).expect("withdrawn").state,
            TrustServiceState::Withdrawn
        );
    }

    #[test]
    fn enforces_lotl_freshness_and_rollback_protection_in_pool() {
        let mut lotl = TrustListSnapshot {
            tsl_version: Some("6".into()),
            sequence_number: Some(400),
            tsl_type: Some(ETSI_TSL_TYPE_EU_LOTL.into()),
            territory: Some("EU".into()),
            issue_date: Some("2026-01-01T00:00:00Z".into()),
            next_update: Some("2026-07-01T00:00:00Z".into()),
            ..TrustListSnapshot::default()
        };
        let expired_meta = TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: Some("aa".repeat(32)),
            verified_at_unix: parse_iso8601_utc_unix("2026-08-01T00:00:00Z").expect("ts"),
            source_url: Some(EU_LOTL_URL.into()),
        };
        assert!(VerifiedTrustList::from_verified_signature(lotl.clone(), expired_meta).is_err());

        // National TL past next_update is retained with a warning per ETSI TS 119 615.
        lotl.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
        lotl.territory = Some("DE".into());
        let stale_de = VerifiedTrustList::from_verified_signature(
            lotl.clone(),
            TrustListVerificationMeta {
                signature_format: "xades-enveloped-b-b".into(),
                signer_cert_sha256: Some("bb".repeat(32)),
                verified_at_unix: parse_iso8601_utc_unix("2026-08-01T00:00:00Z").expect("ts"),
                source_url: None,
            },
        )
        .expect("stale national TL accepted with warning");
        assert!(!stale_de.warnings().is_empty());

        let mut pool = TrustListPool::new();
        pool.insert_or_update(stale_de).expect("insert DE seq 400");

        // Rollback to sequence 399 must be rejected.
        lotl.sequence_number = Some(399);
        let rollback_de = VerifiedTrustList::from_verified_signature(
            lotl,
            TrustListVerificationMeta {
                signature_format: "xades-enveloped-b-b".into(),
                signer_cert_sha256: Some("bb".repeat(32)),
                verified_at_unix: parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts"),
                source_url: None,
            },
        )
        .expect("fresh");
        assert!(pool.insert_or_update(rollback_de).is_err());
    }

    #[test]
    fn verifies_lotl_pivot_key_rotation_chain() {
        let oj_cert = vec![0x30, 0x01, 0x01];
        let rotated_cert = vec![0x30, 0x02, 0x02];
        let now = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");

        let mut pivot_ptr = TrustListPointer::new(EU_LOTL_URL);
        pivot_ptr.territory = Some("EU".into());
        pivot_ptr.tsl_type = Some(ETSI_TSL_TYPE_EU_LOTL.into());
        pivot_ptr.signer_cert_ders = vec![rotated_cert.clone()];

        let pivot_snap = TrustListSnapshot {
            tsl_version: Some("6".into()),
            sequence_number: Some(410),
            tsl_type: Some(ETSI_TSL_TYPE_EU_LOTL.into()),
            territory: Some("EU".into()),
            issue_date: Some("2026-05-01T00:00:00Z".into()),
            next_update: Some("2026-11-01T00:00:00Z".into()),
            pointers: vec![pivot_ptr],
            ..TrustListSnapshot::default()
        };
        let current_snap = TrustListSnapshot {
            tsl_version: Some("6".into()),
            sequence_number: Some(411),
            tsl_type: Some(ETSI_TSL_TYPE_EU_LOTL.into()),
            territory: Some("EU".into()),
            issue_date: Some("2026-05-15T00:00:00Z".into()),
            next_update: Some("2026-11-15T00:00:00Z".into()),
            pointers: vec![TrustListPointer::new("https://example.eu/tl-de.xml")],
            ..TrustListSnapshot::default()
        };

        let pivot_meta = TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: Some(sha256_hex(&oj_cert)),
            verified_at_unix: now,
            source_url: Some(EU_LOTL_URL.into()),
        };
        let current_meta = TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: Some(sha256_hex(&rotated_cert)),
            verified_at_unix: now,
            source_url: Some(EU_LOTL_URL.into()),
        };
        let report = verify_lotl_pivot_chain(
            std::slice::from_ref(&oj_cert),
            &[
                LotlPivotStep {
                    lotl: VerifiedTrustList::from_verified_signature(pivot_snap, pivot_meta)
                        .expect("pivot"),
                    signer_cert_der: oj_cert.clone(),
                },
                LotlPivotStep {
                    lotl: VerifiedTrustList::from_verified_signature(current_snap, current_meta)
                        .expect("current"),
                    signer_cert_der: rotated_cert.clone(),
                },
            ],
        )
        .expect("pivot chain must verify");
        assert_eq!(report.hops_verified, 2);
        assert_eq!(report.final_sequence_number, Some(411));
        assert_eq!(report.pointer_count, 1);
    }

    #[test]
    fn rejects_lotl_pivot_signer_mismatch_non_lotl_pointer_and_sequence_drop() {
        let oj_cert = vec![0x30, 0x01, 0x01];
        let decoy_cert = vec![0x30, 0x02, 0x02];
        let now = parse_iso8601_utc_unix("2026-06-01T00:00:00Z").expect("ts");

        let make_lotl = |seq: Option<u64>, ptrs: Vec<TrustListPointer>| TrustListSnapshot {
            tsl_version: Some("6".into()),
            sequence_number: seq,
            tsl_type: Some(ETSI_TSL_TYPE_EU_LOTL.into()),
            territory: Some("EU".into()),
            issue_date: Some("2026-05-01T00:00:00Z".into()),
            next_update: Some("2026-11-01T00:00:00Z".into()),
            pointers: ptrs,
            ..TrustListSnapshot::default()
        };
        let make_meta = |signer_sha: Option<String>| TrustListVerificationMeta {
            signature_format: "xades-enveloped-b-b".into(),
            signer_cert_sha256: signer_sha,
            verified_at_unix: now,
            source_url: Some(EU_LOTL_URL.into()),
        };

        // 1. Missing or mismatched signer_cert_sha256 must be rejected.
        let unpinned_lotl = VerifiedTrustList::from_verified_signature(
            make_lotl(Some(10), vec![]),
            make_meta(None),
        )
        .expect("lotl");
        assert!(
            verify_lotl_pivot_chain(
                std::slice::from_ref(&oj_cert),
                &[LotlPivotStep {
                    lotl: unpinned_lotl,
                    signer_cert_der: oj_cert.clone(),
                }]
            )
            .is_err()
        );
        let mismatched_lotl = VerifiedTrustList::from_verified_signature(
            make_lotl(Some(10), vec![]),
            make_meta(Some(sha256_hex(&decoy_cert))),
        )
        .expect("lotl");
        assert!(
            verify_lotl_pivot_chain(
                std::slice::from_ref(&oj_cert),
                &[LotlPivotStep {
                    lotl: mismatched_lotl,
                    signer_cert_der: oj_cert.clone(),
                }]
            )
            .is_err()
        );

        // 2. Pointer whose URL contains "lotl" without LOTL tsl_type must NOT rotate signers.
        let mut fake_ptr = TrustListPointer::new("https://evil.example/eu-lotl-decoy.xml");
        fake_ptr.territory = Some("EU".into());
        fake_ptr.tsl_type = Some(ETSI_TSL_TYPE_EU_GENERIC.into());
        fake_ptr.signer_cert_ders = vec![decoy_cert.clone()];
        let step0 = LotlPivotStep {
            lotl: VerifiedTrustList::from_verified_signature(
                make_lotl(Some(10), vec![fake_ptr]),
                make_meta(Some(sha256_hex(&oj_cert))),
            )
            .expect("step0"),
            signer_cert_der: oj_cert.clone(),
        };
        let step1_decoy = LotlPivotStep {
            lotl: VerifiedTrustList::from_verified_signature(
                make_lotl(Some(11), vec![]),
                make_meta(Some(sha256_hex(&decoy_cert))),
            )
            .expect("step1"),
            signer_cert_der: decoy_cert,
        };
        assert!(
            verify_lotl_pivot_chain(
                std::slice::from_ref(&oj_cert),
                &[step0.clone(), step1_decoy]
            )
            .is_err()
        );

        // 3. Sequence number drop from Some(10) to None must be rejected in pivot chain.
        let step1_none = LotlPivotStep {
            lotl: VerifiedTrustList::from_verified_signature(
                make_lotl(None, vec![]),
                make_meta(Some(sha256_hex(&oj_cert))),
            )
            .expect("step1 none"),
            signer_cert_der: oj_cert.clone(),
        };
        assert!(
            verify_lotl_pivot_chain(std::slice::from_ref(&oj_cert), &[step0, step1_none]).is_err()
        );

        // 4. TrustListPool must reject Some->None rollback and case/whitespace territory bypasses.
        let mut pool = TrustListPool::new();
        let make_tl = |territory: &str, tsl_type: &str, seq: Option<u64>| {
            let snap = TrustListSnapshot {
                tsl_version: Some("6".into()),
                sequence_number: seq,
                tsl_type: Some(tsl_type.into()),
                territory: Some(territory.into()),
                issue_date: Some("2026-05-01T00:00:00Z".into()),
                next_update: Some("2026-11-01T00:00:00Z".into()),
                ..TrustListSnapshot::default()
            };
            VerifiedTrustList::from_verified_signature(snap, make_meta(Some("aa".repeat(32))))
                .expect("tl")
        };
        pool.insert_or_update(make_tl("DE", ETSI_TSL_TYPE_EU_GENERIC, Some(50)))
            .expect("insert 50");
        // Lowercase + whitespace territory with older sequence must be rejected!
        assert!(
            pool.insert_or_update(make_tl(
                " de ",
                &ETSI_TSL_TYPE_EU_GENERIC.to_ascii_lowercase(),
                Some(49)
            ))
            .is_err()
        );
        // Dropping sequence number from Some(50) to None must be rejected!
        assert!(
            pool.insert_or_update(make_tl("DE", ETSI_TSL_TYPE_EU_GENERIC, None))
                .is_err()
        );
    }
}
