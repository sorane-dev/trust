// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline certificate path and revocation checks for document-signing keys.

use std::collections::HashMap;

use certval::{
    CertificationPath, CertificationPathSettings, Error, MemoryCrlSource, PDVCertificate,
    PDVTrustAnchorChoice, PathValidationStatus, PkiEnvironment, SubjectNameAndKey, TimeOfInterest,
    cert_ids_from_response, check_revocation_local, compare_names, covers_certificate,
    validate_one_path_local,
};
use rsa::{PublicKey, traits::PublicKeyParts};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{Decode, Encode, asn1::ObjectIdentifier, referenced::OwnedToRef},
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    name::Name,
};

use crate::TrustError;

const DOCUMENT_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.36");
const TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const EMAIL_PROTECTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.4");
const ANY_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
const ADOBE_AUTHENTIC_DOCUMENTS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113583.1.1.5");
const MS_DOCUMENT_SIGNING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.10.3.12");
const QC_STATEMENTS_EXT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3");
const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const C2PA_CLAIM_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.62558.2.1");

/// Extended Key Usage validation policy for document-signing certificates.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningEkuPolicy {
    /// Strict profile: if an EKU extension is present, it MUST include `id-kp-documentSigning`
    /// (`1.3.6.1.5.5.7.3.36`). This is the default for Japanese public-document validation.
    #[default]
    StrictDocumentSigning,
    /// eIDAS / EU Trusted List profile: accepts `id-kp-documentSigning`, `emailProtection`,
    /// Adobe Authentic Documents (`1.2.840.113583.1.1.5`), Microsoft Document Signing
    /// (`1.3.6.1.4.1.311.10.3.12`), `anyExtendedKeyUsage`, or qualified certificates asserting
    /// `contentCommitment` (`nonRepudiation`) + `QCStatements` without incompatible EKUs.
    EidasQualified,
    /// C2PA Technical Specification 2.2–2.5 Claim Signing profile: leaf certificates MUST carry
    /// a non-empty EKU extension containing `c2pa-kp-claimSigning` (`1.3.6.1.4.1.62558.2.1`)
    /// and MUST NOT include `anyExtendedKeyUsage` (`2.5.29.37.0`).
    C2paClaimSigning,
}

#[derive(Clone, Copy)]
enum SigningPurpose {
    Document,
    Timestamp,
}

impl SigningPurpose {
    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Document => DOCUMENT_SIGNING,
            Self::Timestamp => TIME_STAMPING,
        }
    }
}

const OCSP_NO_CHECK: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5");
const MIN_RSA_BITS: usize = 2048;
const MAX_INTERMEDIATES: usize = 8;
const PATH_SEARCH_STEPS: usize = 128;
/// Maximum number of files of each untrusted trust-input type (intermediates, CRLs, OCSP responses).
pub const MAX_TRUST_INPUTS_PER_TYPE: usize = 32;
/// Maximum number of explicit trust anchors supported in a single validator (sized for aggregated EU LOTL + national TLs).
pub const MAX_TRUST_ANCHORS: usize = 4_096;
/// Maximum decoded size of a certificate.
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
/// Maximum decoded size of a CRL or OCSP response.
pub const MAX_REVOCATION_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;
/// Combined decoded size limit for untrusted intermediates, CRLs, and OCSP responses.
pub const MAX_TOTAL_TRUST_INPUT_BYTES: usize = 32 * 1024 * 1024;
/// Combined decoded size limit for explicit trust anchors (64 MiB).
pub const MAX_TRUST_ANCHOR_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Input for offline validation of a document-signing certificate.
#[derive(Debug, Clone)]
pub struct CertificateValidationOptions {
    /// The evaluation time in UTC seconds since the Unix epoch.
    pub verification_time_unix_seconds: u64,
    /// Explicitly trusted CA (or direct service) certificates, DER encoded.
    pub trust_anchors: Vec<Vec<u8>>,
    /// Additional untrusted intermediate certificates, DER encoded.
    pub intermediates: Vec<Vec<u8>>,
    /// Issuer-signed CRLs, DER encoded.
    pub crls: Vec<Vec<u8>>,
    /// OCSP responses, DER encoded.
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Require complete revocation evidence, including when none was supplied.
    pub require_revocation: bool,
    /// Allow non-CA end-entity certificates as direct trust anchors (required for EU TL
    /// `TSA/QTST` and direct service-digital-identity entries per CIR (EU) 2025/1945).
    /// Direct anchors match only themselves and are never allowed to act as issuing CAs.
    pub allow_end_entity_trust_anchors: bool,
    /// Extended Key Usage matching policy for document-signing certificates.
    pub eku_policy: SigningEkuPolicy,
    /// Optional maximum age (in seconds) of revocation evidence (`thisUpdate`) relative to
    /// the evaluation time for the signing certificate (e.g., `Some(86_400)` = 24 hours per
    /// CIR (EU) 2025/1945 REQ-4.2-03(iv)).
    pub revocation_freshness_max_age_seconds: Option<u64>,
}

impl CertificateValidationOptions {
    /// Create a configuration for a specific time and explicit trust anchors.
    pub fn new(verification_time_unix_seconds: u64, trust_anchors: Vec<Vec<u8>>) -> Self {
        Self {
            verification_time_unix_seconds,
            trust_anchors,
            intermediates: Vec::new(),
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            require_revocation: false,
            allow_end_entity_trust_anchors: false,
            eku_policy: SigningEkuPolicy::StrictDocumentSigning,
            revocation_freshness_max_age_seconds: None,
        }
    }

    /// Configure eIDAS / EU Trusted List defaults (end-entity trust anchors enabled,
    /// [`SigningEkuPolicy::EidasQualified`], and 24-hour signing-certificate revocation
    /// freshness per CIR (EU) 2025/1945).
    pub fn with_eidas_defaults(mut self) -> Self {
        self.allow_end_entity_trust_anchors = true;
        self.eku_policy = SigningEkuPolicy::EidasQualified;
        self.revocation_freshness_max_age_seconds = Some(86_400);
        self
    }

    /// Configure C2PA Technical Specification 2.2–2.5 Claim Signing defaults
    /// ([`SigningEkuPolicy::C2paClaimSigning`], requiring `c2pa-kp-claimSigning` EKU
    /// and rejecting `anyExtendedKeyUsage`).
    pub fn with_c2pa_defaults(mut self) -> Self {
        self.eku_policy = SigningEkuPolicy::C2paClaimSigning;
        self
    }
}

/// Result of finding and validating a path to an explicit trust anchor.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificatePathStatus {
    /// A candidate chain passed path validation.
    Validated,
    /// A candidate chain was rejected by the validation policy.
    Rejected,
    /// The available inputs did not establish a valid or invalid path.
    Indeterminate,
}

/// Revocation assessment of the selected certificate path below the anchor.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    /// Revocation checking was not requested or a path could not be validated.
    NotChecked,
    /// Applicable, authenticated evidence covers every certificate below the anchor.
    Good,
    /// Applicable, authenticated evidence identifies a revoked certificate.
    Revoked,
    /// The supplied evidence did not establish the status of the full path.
    Unknown,
}

/// A certificate in the reported path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePathEntry {
    /// SHA-256 of the full DER certificate, in lowercase hexadecimal.
    pub sha256: String,
    /// Subject distinguished name as recorded in the certificate.
    pub subject: String,
}

/// Certificate-path evidence kept separate from the document's integrity checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePathReport {
    /// The caller's evaluation time, independent of any claimed signing time.
    pub verification_time_unix_seconds: u64,
    /// Outcome of path validation.
    pub status: CertificatePathStatus,
    /// Certificates from the signing certificate to the explicit trust anchor.
    pub chain: Vec<CertificatePathEntry>,
    /// Outcome of checking local revocation evidence.
    pub revocation: RevocationStatus,
    /// Explanation of a rejection or an incomplete check.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reason: Option<String>,
    /// Lowercase hex SHA-256 of the matched trust anchor, when `status == Validated`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub matched_anchor_sha256: Option<String>,
    /// True when the leaf certificate itself matched an explicit end-entity trust anchor
    /// (for example, an EU Trusted List `TSA/QTST` service digital identity).
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub direct_trust_anchor: bool,
}

impl CertificatePathReport {
    /// Whether path validation and any requested revocation checks succeeded.
    pub fn meets_trust_requirements(&self) -> bool {
        self.status == CertificatePathStatus::Validated
            && matches!(
                self.revocation,
                RevocationStatus::NotChecked | RevocationStatus::Good
            )
    }
}

#[derive(Clone)]
struct AnchorRecord {
    cert: Certificate,
    choice: PDVTrustAnchorChoice,
    is_ca: bool,
    sha256: String,
    subject_der: Vec<u8>,
}

/// A prepared, offline validator for document-signing certificate paths.
///
/// The caller supplies the leaf certificate that authenticated the document's
/// signature. The validator checks X.509 path and revocation evidence only.
pub struct CertificateValidator {
    env: PkiEnvironment,
    settings: CertificationPathSettings,
    anchors: Vec<AnchorRecord>,
    ca_anchor_indices_by_subject_der: HashMap<Vec<u8>, Vec<usize>>,
    direct_anchor_index_by_der: HashMap<Vec<u8>, usize>,
    intermediates: Vec<PDVCertificate>,
    raw_crls: Vec<Vec<u8>>,
    ocsp_responses: Vec<(Vec<certval::ocsp::CertId>, Vec<u8>)>,
    has_crls: bool,
    check_revocation: bool,
    has_embedded_revocation: bool,
    purpose: SigningPurpose,
    allow_end_entity_trust_anchors: bool,
    eku_policy: SigningEkuPolicy,
    revocation_freshness_max_age_seconds: Option<u64>,
}

impl CertificateValidator {
    /// Parse and bound the explicitly supplied trust inputs.
    pub fn new(options: &CertificateValidationOptions) -> Result<Self, TrustError> {
        Self::for_purpose(options, SigningPurpose::Document)
    }

    fn for_purpose(
        options: &CertificateValidationOptions,
        purpose: SigningPurpose,
    ) -> Result<Self, TrustError> {
        check_input_sizes(options)?;
        let toi = TimeOfInterest::from_unix_secs(options.verification_time_unix_seconds)
            .map_err(|err| invalid_input(format!("invalid verification time: {err}")))?;
        if toi.is_disabled() {
            return Err(invalid_input(
                "verification time must be after the Unix epoch",
            ));
        }
        if options.trust_anchors.is_empty() {
            return Err(invalid_input(
                "at least one explicit CA trust anchor is required",
            ));
        }

        let mut settings = CertificationPathSettings::new();
        settings.set_time_of_interest(toi);
        settings.set_enforce_trust_anchor_constraints(true);
        settings.set_enforce_trust_anchor_validity(true);
        settings.set_min_rsa_modulus_bits(MIN_RSA_BITS as u16);
        // Every candidate passed to certval uses an anchor from our explicit input list.
        // Validate the whole path even if the signer happens to carry the same public key.
        settings.set_require_ta_store(false);
        settings.set_check_revocation_status(false);

        let mut anchors = Vec::with_capacity(options.trust_anchors.len());
        let mut ca_anchor_indices_by_subject_der: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        let mut direct_anchor_index_by_der: HashMap<Vec<u8>, usize> = HashMap::new();

        for der in &options.trust_anchors {
            let cert = Certificate::from_der(der)
                .map_err(|err| invalid_input(format!("invalid trust-anchor certificate: {err}")))?;
            let tbs = cert.tbs_certificate();
            let constraints = tbs.get_extension::<BasicConstraints>().map_err(|err| {
                invalid_input(format!("invalid CA constraints on trust anchor: {err}"))
            })?;
            let is_ca = constraints.is_some_and(|(_, bc)| bc.ca);
            let usage = tbs
                .get_extension::<KeyUsage>()
                .map_err(|err| invalid_input(format!("invalid trust-anchor key usage: {err}")))?;
            let permits_cert_sign = usage.is_none_or(|(_, key_usage)| key_usage.key_cert_sign());

            if !is_ca && !options.allow_end_entity_trust_anchors {
                return Err(invalid_input("a trust anchor must be a CA certificate"));
            }
            if is_ca && !permits_cert_sign {
                return Err(invalid_input(
                    "trust-anchor key usage does not permit signing certificates",
                ));
            }
            let choice = PDVTrustAnchorChoice::try_from(der.as_slice())
                .map_err(|err| invalid_input(format!("invalid trust anchor: {err}")))?;
            let subject_der = tbs
                .subject()
                .to_der()
                .map_err(|err| invalid_input(format!("invalid trust-anchor subject DN: {err}")))?;
            let sha256 = hex::encode(Sha256::digest(der));
            let idx = anchors.len();
            if is_ca {
                ca_anchor_indices_by_subject_der
                    .entry(subject_der.clone())
                    .or_default()
                    .push(idx);
            } else {
                direct_anchor_index_by_der.entry(der.clone()).or_insert(idx);
            }
            anchors.push(AnchorRecord {
                cert,
                choice,
                is_ca,
                sha256,
                subject_der,
            });
        }

        let intermediates = options
            .intermediates
            .iter()
            .map(|der| {
                PDVCertificate::try_from(der.as_slice()).map_err(|err| {
                    invalid_input(format!("invalid intermediate certificate: {err}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut env = PkiEnvironment::new();
        env.populate_5280_pki_environment();
        let crls = MemoryCrlSource::new();
        for bytes in &options.crls {
            if !crls.add(bytes) {
                return Err(invalid_input("could not parse a supplied CRL"));
            }
        }
        env.add_crl_source(Box::new(crls));
        let mut ocsp_responses = Vec::new();
        for bytes in &options.ocsp_responses {
            if !ocsp_responses.iter().any(|(_, existing)| existing == bytes) {
                let ids = cert_ids_from_response(bytes).map_err(|err| {
                    invalid_input(format!("invalid supplied OCSP response: {err}"))
                })?;
                ocsp_responses.push((ids, bytes.clone()));
            }
        }

        Ok(Self {
            env,
            settings,
            anchors,
            ca_anchor_indices_by_subject_der,
            direct_anchor_index_by_der,
            intermediates,
            raw_crls: options.crls.clone(),
            ocsp_responses,
            purpose,
            has_crls: !options.crls.is_empty(),
            check_revocation: options.require_revocation
                || !options.crls.is_empty()
                || !options.ocsp_responses.is_empty(),
            has_embedded_revocation: false,
            allow_end_entity_trust_anchors: options.allow_end_entity_trust_anchors,
            eku_policy: options.eku_policy,
            revocation_freshness_max_age_seconds: options.revocation_freshness_max_age_seconds,
        })
    }

    /// Clone this validator and extend its untrusted intermediate, CRL, and OCSP pools
    /// with bounded, cryptographically verified offline LTV artifacts embedded in a document
    /// (for example, XAdES `<CertificateValues>` / `<RevocationValues>` or PDF `/DSS`).
    ///
    /// Malformed or oversized embedded entries are ignored so corrupted unsigned properties
    /// cannot abort validation; any parsed CRL or OCSP response is still cryptographically
    /// authenticated against the trusted chain by `certval`.
    pub fn with_embedded_ltv(
        &self,
        extra_certs: &[Vec<u8>],
        extra_crls: &[Vec<u8>],
        extra_ocsp: &[Vec<u8>],
    ) -> Self {
        let mut intermediates = self.intermediates.clone();
        let mut total_added_bytes: usize = 0;
        let mut added_certs = 0usize;
        for der in extra_certs {
            if added_certs >= MAX_TRUST_INPUTS_PER_TYPE
                || der.len() > MAX_CERTIFICATE_BYTES
                || total_added_bytes.saturating_add(der.len()) > MAX_TOTAL_TRUST_INPUT_BYTES
            {
                break;
            }
            if let Ok(cert) = PDVCertificate::try_from(der.as_slice())
                && !intermediates
                    .iter()
                    .any(|existing| existing.as_bytes() == cert.as_bytes())
            {
                intermediates.push(cert);
                total_added_bytes = total_added_bytes.saturating_add(der.len());
                added_certs += 1;
            }
        }

        let mut env = PkiEnvironment::new();
        env.populate_5280_pki_environment();
        let crl_source = MemoryCrlSource::new();
        let mut raw_crls = Vec::with_capacity(self.raw_crls.len() + extra_crls.len());
        for bytes in &self.raw_crls {
            if crl_source.add(bytes) {
                raw_crls.push(bytes.clone());
            }
        }
        let mut added_crls = 0usize;
        for bytes in extra_crls {
            if added_crls >= MAX_TRUST_INPUTS_PER_TYPE
                || bytes.len() > MAX_REVOCATION_EVIDENCE_BYTES
                || total_added_bytes.saturating_add(bytes.len()) > MAX_TOTAL_TRUST_INPUT_BYTES
            {
                break;
            }
            if !raw_crls.iter().any(|existing| existing == bytes) && crl_source.add(bytes) {
                raw_crls.push(bytes.clone());
                total_added_bytes = total_added_bytes.saturating_add(bytes.len());
                added_crls += 1;
            }
        }
        env.add_crl_source(Box::new(crl_source));

        let mut ocsp_responses = self.ocsp_responses.clone();
        let mut added_ocsp = 0usize;
        for bytes in extra_ocsp {
            if added_ocsp >= MAX_TRUST_INPUTS_PER_TYPE
                || bytes.len() > MAX_REVOCATION_EVIDENCE_BYTES
                || total_added_bytes.saturating_add(bytes.len()) > MAX_TOTAL_TRUST_INPUT_BYTES
            {
                break;
            }
            if !ocsp_responses.iter().any(|(_, existing)| existing == bytes)
                && let Ok(ids) = cert_ids_from_response(bytes)
            {
                ocsp_responses.push((ids, bytes.clone()));
                total_added_bytes = total_added_bytes.saturating_add(bytes.len());
                added_ocsp += 1;
            }
        }

        Self {
            env,
            settings: self.settings.clone(),
            anchors: self.anchors.clone(),
            ca_anchor_indices_by_subject_der: self.ca_anchor_indices_by_subject_der.clone(),
            direct_anchor_index_by_der: self.direct_anchor_index_by_der.clone(),
            intermediates,
            raw_crls,
            ocsp_responses,
            has_crls: self.has_crls || added_crls > 0,
            check_revocation: self.check_revocation,
            has_embedded_revocation: self.has_embedded_revocation
                || added_crls > 0
                || added_ocsp > 0,
            purpose: self.purpose,
            allow_end_entity_trust_anchors: self.allow_end_entity_trust_anchors,
            eku_policy: self.eku_policy,
            revocation_freshness_max_age_seconds: self.revocation_freshness_max_age_seconds,
        }
    }

    /// Assess the single certificate that supplied the matching signature key.
    /// Embedded certificates may extend the untrusted intermediate pool.
    pub fn validate_signer(
        &self,
        leaf_der: &[u8],
        embedded_intermediates: &[Vec<u8>],
    ) -> CertificatePathReport {
        if self.check_revocation || !self.has_embedded_revocation {
            return self.validate_at(
                leaf_der,
                embedded_intermediates,
                self.settings.get_time_of_interest(),
                self.check_revocation,
            );
        }
        // When revocation was not explicitly required by the caller, still apply
        // document-embedded LTV revocation evidence: surface definitive Good or
        // Revoked results, while falling back to NotChecked if historical embedded
        // evidence has aged out relative to the current evaluation clock.
        let report = self.validate_at(
            leaf_der,
            embedded_intermediates,
            self.settings.get_time_of_interest(),
            true,
        );
        if report.status == CertificatePathStatus::Validated
            && report.revocation == RevocationStatus::Unknown
        {
            CertificatePathReport {
                revocation: RevocationStatus::NotChecked,
                reason: None,
                ..report
            }
        } else {
            report
        }
    }

    /// Return the configured verification time in UTC Unix seconds.
    pub fn verification_time(&self) -> u64 {
        self.settings.get_time_of_interest().as_unix_secs()
    }

    /// Validate a signer certificate at a historical timestamp `time` (at or before verification time).
    pub fn validate_historical(
        &self,
        leaf_der: &[u8],
        embedded_intermediates: &[Vec<u8>],
        time: u64,
    ) -> CertificatePathReport {
        match TimeOfInterest::from_unix_secs(time) {
            Ok(toi) if !toi.is_disabled() && time <= self.verification_time() => {
                self.validate_at(leaf_der, embedded_intermediates, toi, true)
            }
            _ => path_report(
                time,
                CertificatePathStatus::Indeterminate,
                Some("invalid historical validation time".into()),
            ),
        }
    }

    fn validate_at(
        &self,
        leaf_der: &[u8],
        embedded_intermediates: &[Vec<u8>],
        toi: TimeOfInterest,
        check_revocation: bool,
    ) -> CertificatePathReport {
        let result = |status, reason| path_report(toi.as_unix_secs(), status, Some(reason));
        if leaf_der.len() > MAX_CERTIFICATE_BYTES
            || embedded_intermediates.len() > MAX_TRUST_INPUTS_PER_TYPE
            || embedded_intermediates
                .iter()
                .any(|der| der.len() > MAX_CERTIFICATE_BYTES)
        {
            return result(
                CertificatePathStatus::Indeterminate,
                "certificate inputs exceed processing limits".into(),
            );
        }
        let Ok(leaf) = PDVCertificate::try_from(leaf_der) else {
            return result(
                CertificatePathStatus::Indeterminate,
                "invalid signer certificate encoding".into(),
            );
        };
        if let Err(reason) = check_signing_certificate(&leaf, self.purpose, self.eku_policy) {
            return result(CertificatePathStatus::Rejected, reason);
        }

        // Direct end-entity trust anchor match (e.g., EU Trusted List TSA/QTST or
        // direct service-digital-identity entries per CIR (EU) 2025/1945 REQ-4.2-03(i)/(iii)).
        if self.allow_end_entity_trust_anchors
            && let Some(&anchor_idx) = self.direct_anchor_index_by_der.get(leaf_der)
        {
            let anchor = &self.anchors[anchor_idx];
            let eval_secs = toi.as_unix_secs();
            let validity = anchor.cert.tbs_certificate().validity();
            let not_before = validity.not_before.to_unix_duration().as_secs();
            let not_after = validity.not_after.to_unix_duration().as_secs();
            if eval_secs < not_before {
                return result(
                    CertificatePathStatus::Rejected,
                    "direct trust-anchor certificate is not yet valid".into(),
                );
            }
            if eval_secs > not_after {
                return result(
                    CertificatePathStatus::Rejected,
                    "direct trust-anchor certificate has expired".into(),
                );
            }
            let mut report = path_report(eval_secs, CertificatePathStatus::Validated, None);
            report.chain = vec![entry(leaf_der, anchor.cert.tbs_certificate().subject())];
            // Per CIR (EU) 2025/1945, revocation checking is not performed on an
            // end-entity certificate that itself serves as a trust anchor (status is
            // governed by the Trusted List). Report Good when revocation was requested
            // so timestamp interval validation succeeds consistently.
            report.revocation = if check_revocation {
                RevocationStatus::Good
            } else {
                RevocationStatus::NotChecked
            };
            report.matched_anchor_sha256 = Some(anchor.sha256.clone());
            report.direct_trust_anchor = true;
            return report;
        }

        let mut intermediates = self.intermediates.clone();
        for der in embedded_intermediates {
            if let Ok(cert) = PDVCertificate::try_from(der.as_slice()) {
                intermediates.push(cert);
            }
        }
        intermediates.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        intermediates.dedup_by(|a, b| a.as_bytes() == b.as_bytes());
        intermediates.retain(|cert| {
            cert.as_bytes() != leaf_der
                && !self
                    .anchors
                    .iter()
                    .any(|anchor| anchor.choice.as_bytes() == cert.as_bytes())
        });
        let mut settings = self.settings.clone();
        settings.set_time_of_interest(toi);
        let mut search = PathSearch {
            validator: self,
            settings: &settings,
            check_revocation,
            leaf: &leaf,
            intermediates: &intermediates,
            path: Vec::new(),
            budget: PATH_SEARCH_STEPS,
            best: None,
            limited: false,
        };
        if let Some(report) = search.visit(&leaf) {
            return report;
        }
        if search.limited
            && !search
                .best
                .as_ref()
                .is_some_and(|best| best.status == CertificatePathStatus::Validated)
        {
            return result(
                CertificatePathStatus::Indeterminate,
                "certificate path search reached its processing limit".into(),
            );
        }
        search.best.unwrap_or_else(|| {
            result(
                CertificatePathStatus::Indeterminate,
                "no path to a supplied trust anchor".into(),
            )
        })
    }

    /// Construct an indeterminate [`CertificatePathReport`] with the given `reason`.
    pub fn indeterminate(&self, reason: impl Into<String>) -> CertificatePathReport {
        path_report(
            self.verification_time(),
            CertificatePathStatus::Indeterminate,
            Some(reason.into()),
        )
    }

    fn evaluate_path(
        &self,
        leaf: &PDVCertificate,
        intermediates: Vec<PDVCertificate>,
        anchor_record: &AnchorRecord,
        settings: &CertificationPathSettings,
        check_revocation: bool,
    ) -> CertificatePathReport {
        let eval_secs = settings.get_time_of_interest().as_unix_secs();
        let result = |status, reason| path_report(eval_secs, status, reason);
        let cert = &anchor_record.cert;
        let anchor = &anchor_record.choice;
        if !allows_signing(cert.tbs_certificate(), self.purpose, false, self.eku_policy) {
            return result(
                CertificatePathStatus::Rejected,
                Some("trust-anchor EKU excludes the required signing purpose".into()),
            );
        }
        for intermediate in &intermediates {
            let tbs = intermediate.decoded().tbs_certificate();
            if !allows_signing(tbs, self.purpose, false, self.eku_policy) {
                return result(
                    CertificatePathStatus::Rejected,
                    Some("intermediate EKU excludes the required signing purpose".into()),
                );
            }
            if has_ocsp_no_check(tbs) {
                return result(
                    CertificatePathStatus::Rejected,
                    Some("OCSP responder no-check extension on an intermediate CA".into()),
                );
            }
        }
        let mut path = CertificationPath::new(anchor.clone(), intermediates, leaf.clone());
        let (mut settings, mut diagnostics, basic) =
            validate_one_path_local(&self.env, settings, &path);
        if let Err(error) = basic {
            return result(path_failure_status(error), Some(error.to_string()));
        }

        let mut report = result(CertificatePathStatus::Validated, None);
        report.chain = std::iter::once(leaf)
            .chain(path.intermediates.iter().rev())
            .map(|cert| entry(cert.as_bytes(), cert.decoded().tbs_certificate().subject()))
            .chain(std::iter::once(entry(
                anchor.as_bytes(),
                cert.tbs_certificate().subject(),
            )))
            .collect();
        report.matched_anchor_sha256 = Some(anchor_record.sha256.clone());
        if !check_revocation {
            return report;
        }
        settings.set_check_revocation_status(true);

        // A valid OCSP response must not hide an applicable, authenticated CRL
        // that reports revocation. Evaluate the CRL-only view first.
        if self.has_crls
            && !self.ocsp_responses.is_empty()
            && let Err(error) =
                check_revocation_local(&self.env, &settings, &path, &mut diagnostics)
            && revoked(error)
        {
            report.revocation = RevocationStatus::Revoked;
            report.reason = Some(error.to_string());
            return report;
        }
        if let Err(reason) = self.attach_ocsp(&mut path) {
            report.revocation = RevocationStatus::Unknown;
            report.reason = Some(reason.into());
            return report;
        }
        match check_revocation_local(&self.env, &settings, &path, &mut diagnostics) {
            Ok(()) => {
                if let Some(max_age) = self.revocation_freshness_max_age_seconds
                    && !self.leaf_revocation_is_fresh(&path, eval_secs, max_age)
                {
                    report.revocation = RevocationStatus::Unknown;
                    report.reason = Some(format!(
                        "signing-certificate revocation evidence exceeds maximum freshness age ({max_age}s)"
                    ));
                } else {
                    report.revocation = RevocationStatus::Good;
                }
            }
            Err(error) => {
                report.revocation = if revoked(error) {
                    RevocationStatus::Revoked
                } else {
                    RevocationStatus::Unknown
                };
                report.reason = Some(error.to_string());
            }
        }
        report
    }

    fn leaf_revocation_is_fresh(
        &self,
        path: &CertificationPath,
        eval_secs: u64,
        max_age: u64,
    ) -> bool {
        // Check OCSP response covering the leaf first (last entry in path.ocsp_responses).
        if let Some(Some(ocsp_bytes)) = path.ocsp_responses.last()
            && let Some(produced_at) = extract_ocsp_latest_time_unix(ocsp_bytes)
        {
            return eval_secs.saturating_sub(produced_at) <= max_age;
        }
        // Otherwise check supplied CRLs issued by the leaf's issuer.
        let leaf_issuer = path.target.decoded().tbs_certificate().issuer();
        let mut freshest_crl: Option<u64> = None;
        for crl_bytes in &self.raw_crls {
            if let Ok(crl) =
                x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(
                    crl_bytes,
                )
                && compare_names(leaf_issuer, &crl.tbs_cert_list.issuer)
            {
                let this_update = crl.tbs_cert_list.this_update.to_unix_duration().as_secs();
                if this_update <= eval_secs {
                    freshest_crl =
                        Some(freshest_crl.map_or(this_update, |prev| prev.max(this_update)));
                }
            }
        }
        freshest_crl.is_some_and(|this_update| eval_secs.saturating_sub(this_update) <= max_age)
    }

    fn attach_ocsp(&self, path: &mut CertificationPath) -> Result<(), &'static str> {
        let mut issuer: &dyn SubjectNameAndKey = path.trust_anchor.decoded();
        let mut matched = Vec::with_capacity(path.intermediates.len() + 1);
        for cert in path
            .intermediates
            .iter()
            .chain(std::iter::once(&path.target))
        {
            let mut responses = self
                .ocsp_responses
                .iter()
                .filter(|(ids, _)| covers_certificate(ids, cert, issuer));
            let compatible = responses.next().map(|(_, response)| response.clone());
            if responses.next().is_some() {
                return Err("multiple OCSP responses apply to a certificate in the path");
            }
            matched.push(compatible);
            issuer = cert.decoded();
        }
        path.ocsp_responses = matched;
        Ok(())
    }
}

fn path_report(
    verification_time_unix_seconds: u64,
    status: CertificatePathStatus,
    reason: Option<String>,
) -> CertificatePathReport {
    CertificatePathReport {
        verification_time_unix_seconds,
        status,
        chain: Vec::new(),
        revocation: RevocationStatus::NotChecked,
        reason,
        matched_anchor_sha256: None,
        direct_trust_anchor: false,
    }
}

/// Offline certificate validator limited to RFC 3161 timestamping authorities.
pub struct TimestampValidator(pub(crate) CertificateValidator);

impl TimestampValidator {
    /// Configure explicit TSA CA anchors and optional offline revocation evidence.
    /// The verification time bounds how far into the future a token may claim to be issued.
    pub fn new(options: &CertificateValidationOptions) -> Result<Self, TrustError> {
        CertificateValidator::for_purpose(options, SigningPurpose::Timestamp).map(Self)
    }

    /// Return a cloned timestamp validator augmented with embedded LTV certificates/CRLs/OCSPs.
    pub fn with_embedded_ltv(
        &self,
        extra_certs: &[Vec<u8>],
        extra_crls: &[Vec<u8>],
        extra_ocsp: &[Vec<u8>],
    ) -> Self {
        Self(
            self.0
                .with_embedded_ltv(extra_certs, extra_crls, extra_ocsp),
        )
    }
}

struct PathSearch<'a> {
    validator: &'a CertificateValidator,
    settings: &'a CertificationPathSettings,
    check_revocation: bool,
    leaf: &'a PDVCertificate,
    intermediates: &'a [PDVCertificate],
    // Candidate intermediates in leaf-to-anchor order.
    path: Vec<usize>,
    budget: usize,
    best: Option<CertificatePathReport>,
    limited: bool,
}

impl PathSearch<'_> {
    fn visit(&mut self, child: &PDVCertificate) -> Option<CertificatePathReport> {
        let issuer = child.decoded().tbs_certificate().issuer();
        let validator = self.validator;

        // Fast path: O(1) lookup by exact DER-encoded issuer DN for large EU TL anchor pools.
        let issuer_der = issuer.to_der().ok();
        let mut tried_exact = Vec::new();
        if let Some(ref der) = issuer_der
            && let Some(indices) = validator.ca_anchor_indices_by_subject_der.get(der)
        {
            for &idx in indices {
                tried_exact.push(idx);
                if let Some(report) = self.try_anchor(&validator.anchors[idx]) {
                    return Some(report);
                }
            }
        }
        // Fallback: RFC 5280 normalized DN comparison for PrintableString/UTF8String/case differences.
        for (idx, anchor) in validator.anchors.iter().enumerate() {
            if !anchor.is_ca || tried_exact.contains(&idx) {
                continue;
            }
            if issuer_der.as_deref() == Some(anchor.subject_der.as_slice())
                || !compare_names(issuer, anchor.cert.tbs_certificate().subject())
            {
                continue;
            }
            if let Some(report) = self.try_anchor(anchor) {
                return Some(report);
            }
        }

        let candidates = self.intermediates;
        for (index, parent) in candidates.iter().enumerate() {
            if self.path.contains(&index)
                || !compare_names(issuer, parent.decoded().tbs_certificate().subject())
            {
                continue;
            }
            if self.path.len() == MAX_INTERMEDIATES || !self.take_step() {
                self.limited = true;
                return None;
            }
            self.path.push(index);
            let result = self.visit(parent);
            self.path.pop();
            if result.is_some() {
                return result;
            }
        }
        None
    }

    fn try_anchor(&mut self, anchor: &AnchorRecord) -> Option<CertificatePathReport> {
        if !self.take_step() {
            return None;
        }
        let intermediates = self
            .path
            .iter()
            .rev()
            .map(|&idx| self.intermediates[idx].clone())
            .collect();
        let report = self.validator.evaluate_path(
            self.leaf,
            intermediates,
            anchor,
            self.settings,
            self.check_revocation,
        );
        if report.meets_trust_requirements() {
            return Some(report);
        }
        if self
            .best
            .as_ref()
            .is_none_or(|best| rank(&report) > rank(best))
        {
            self.best = Some(report);
        }
        None
    }

    fn take_step(&mut self) -> bool {
        if self.budget == 0 {
            self.limited = true;
            return false;
        }
        self.budget -= 1;
        true
    }
}

fn rank(report: &CertificatePathReport) -> u8 {
    match (report.status, report.revocation) {
        (CertificatePathStatus::Validated, RevocationStatus::Revoked) => 3,
        (CertificatePathStatus::Validated, _) => 2,
        (CertificatePathStatus::Indeterminate, _) => 1,
        (CertificatePathStatus::Rejected, _) => 0,
    }
}

fn allows_signing<P: x509_cert::certificate::Profile>(
    tbs: &x509_cert::certificate::TbsCertificateInner<P>,
    purpose: SigningPurpose,
    leaf: bool,
    eku_policy: SigningEkuPolicy,
) -> bool {
    if matches!(purpose, SigningPurpose::Document)
        && matches!(eku_policy, SigningEkuPolicy::C2paClaimSigning)
    {
        return match tbs.get_extension::<ExtendedKeyUsage>() {
            Ok(Some((_, usages))) => {
                if leaf {
                    !usages.0.is_empty()
                        && usages.0.contains(&C2PA_CLAIM_SIGNING)
                        && !usages.0.contains(&ANY_EXTENDED_KEY_USAGE)
                } else {
                    usages.0.contains(&C2PA_CLAIM_SIGNING)
                        || usages.0.contains(&ANY_EXTENDED_KEY_USAGE)
                }
            }
            Ok(None) => !leaf,
            Err(_) => false,
        };
    }

    match tbs.get_extension::<ExtendedKeyUsage>() {
        result if leaf && matches!(purpose, SigningPurpose::Timestamp) => {
            matches!(result, Ok(Some((true, usages))) if usages.0.as_slice() == [TIME_STAMPING])
        }
        Ok(None) => true,
        Ok(Some((_, usages))) => {
            if usages.0.contains(&purpose.oid()) {
                return true;
            }
            if matches!(purpose, SigningPurpose::Document)
                && matches!(eku_policy, SigningEkuPolicy::EidasQualified)
            {
                if usages.0.iter().any(|oid| {
                    matches!(
                        *oid,
                        EMAIL_PROTECTION
                            | ADOBE_AUTHENTIC_DOCUMENTS
                            | MS_DOCUMENT_SIGNING
                            | ANY_EXTENDED_KEY_USAGE
                    )
                }) {
                    return true;
                }
                // For eIDAS qualified certificates asserting contentCommitment + QCStatements,
                // permit custom national/TSP EKUs unless the EKU is exclusively for an
                // incompatible purpose (TLS server/code signing/OCSP signing).
                let has_qc = tbs
                    .extensions()
                    .is_some_and(|exts| exts.iter().any(|ext| ext.extn_id == QC_STATEMENTS_EXT));
                let has_content_commitment = tbs
                    .get_extension::<KeyUsage>()
                    .ok()
                    .flatten()
                    .is_some_and(|(_, ku)| ku.non_repudiation());
                let only_incompatible = !usages.0.is_empty()
                    && usages.0.iter().all(|oid| {
                        matches!(
                            *oid,
                            SERVER_AUTH | CODE_SIGNING | OCSP_SIGNING | TIME_STAMPING
                        )
                    });
                if !leaf && !only_incompatible {
                    return true;
                }
                return has_qc && has_content_commitment && !only_incompatible;
            }
            false
        }
        Err(_) => false,
    }
}

fn check_signing_certificate(
    certificate: &PDVCertificate,
    purpose: SigningPurpose,
    eku_policy: SigningEkuPolicy,
) -> Result<(), String> {
    let tbs = certificate.decoded().tbs_certificate();
    if has_ocsp_no_check(tbs) {
        return Err("OCSP responder no-check extension on the document signer".into());
    }
    let constraints = tbs
        .get_extension::<BasicConstraints>()
        .map_err(|err| format!("invalid signer basic constraints: {err}"))?;
    if constraints.is_some_and(|(_, constraints)| constraints.ca) {
        return Err("a CA certificate cannot be the document signer".into());
    }
    let usage = tbs
        .get_extension::<KeyUsage>()
        .map_err(|err| format!("invalid signer key usage: {err}"))?;
    if usage.is_some_and(|(_, usage)| !(usage.digital_signature() || usage.non_repudiation())) {
        return Err("signer key usage does not permit document signing".into());
    }
    #[cfg(feature = "experimental-pqc")]
    if is_pqc_signing_key_oid(&tbs.subject_public_key_info().algorithm.oid)
        && usage.is_some_and(|(_, usage)| {
            usage.key_encipherment()
                || usage.data_encipherment()
                || usage.key_agreement()
                || usage.encipher_only()
                || usage.decipher_only()
        })
    {
        return Err(
            "PQC signature certificate asserts disallowed encryption or key-agreement KeyUsage bits"
                .into(),
        );
    }
    if !allows_signing(tbs, purpose, true, eku_policy) {
        return Err("signer EKU excludes the required signing purpose".into());
    }
    if let Ok(key) = PublicKey::try_from(tbs.subject_public_key_info().owned_to_ref())
        && key.n().as_ref().bit_width() < MIN_RSA_BITS as u32
    {
        return Err(format!(
            "signer RSA key is shorter than {MIN_RSA_BITS} bits"
        ));
    }
    Ok(())
}

/// Extract `producedAt` (GeneralizedTime) from an already-authenticated DER `OCSPResponse`.
fn extract_ocsp_latest_time_unix(ocsp_der: &[u8]) -> Option<u64> {
    // Scan bounded DER structure inside ResponseData for the first GeneralizedTime (0x18),
    // which is `producedAt` (RFC 6960 §4.2.1). Since the OCSP response has already been
    // cryptographically verified by `certval`, we only read its encoded timestamp.
    fn scan(mut slice: &[u8], depth: usize) -> Option<u64> {
        if depth > 12 {
            return None;
        }
        while !slice.is_empty() {
            let &tag = slice.first()?;
            let &len_byte = slice.get(1)?;
            let (len, header_len) = if len_byte < 0x80 {
                (usize::from(len_byte), 2usize)
            } else {
                let count = usize::from(len_byte & 0x7F);
                if count == 0 || count > 4 {
                    return None;
                }
                let mut val = 0usize;
                for &b in slice.get(2..2 + count)? {
                    val = val.checked_shl(8)?.checked_add(usize::from(b))?;
                }
                (val, 2 + count)
            };
            let end = header_len.checked_add(len)?;
            let value = slice.get(header_len..end)?;
            if tag == 0x18
                && let Ok(gt) = x509_cert::der::asn1::GeneralizedTime::from_der(slice.get(..end)?)
            {
                return Some(gt.to_unix_duration().as_secs());
            }
            if ((tag & 0x20) != 0 || tag == 0x04)
                && let Some(ts) = scan(value, depth + 1)
            {
                return Some(ts);
            }
            slice = slice.get(end..)?;
        }
        None
    }
    scan(ocsp_der, 0)
}

#[cfg(feature = "experimental-pqc")]
fn is_pqc_signing_key_oid(oid: &ObjectIdentifier) -> bool {
    let s = oid.to_string();
    // ML-DSA (RFC 9881), SLH-DSA (RFC 9909), Composite ML-DSA (RFC 10073)
    matches!(
        s.as_str(),
        "2.16.840.1.101.3.4.3.17"
            | "2.16.840.1.101.3.4.3.18"
            | "2.16.840.1.101.3.4.3.19"
            | "2.16.840.1.101.3.4.3.20"
            | "2.16.840.1.101.3.4.3.21"
            | "2.16.840.1.101.3.4.3.22"
            | "2.16.840.1.101.3.4.3.23"
            | "2.16.840.1.101.3.4.3.24"
            | "2.16.840.1.101.3.4.3.25"
            | "2.16.840.1.101.3.4.3.26"
            | "2.16.840.1.101.3.4.3.27"
            | "2.16.840.1.101.3.4.3.28"
            | "2.16.840.1.101.3.4.3.29"
            | "2.16.840.1.101.3.4.3.30"
            | "2.16.840.1.101.3.4.3.31"
            | "1.3.6.1.5.5.7.6.37"
            | "1.3.6.1.5.5.7.6.38"
            | "1.3.6.1.5.5.7.6.39"
            | "1.3.6.1.5.5.7.6.40"
            | "1.3.6.1.5.5.7.6.41"
            | "1.3.6.1.5.5.7.6.42"
            | "1.3.6.1.5.5.7.6.43"
            | "1.3.6.1.5.5.7.6.44"
            | "1.3.6.1.5.5.7.6.45"
            | "1.3.6.1.5.5.7.6.46"
            | "1.3.6.1.5.5.7.6.47"
            | "1.3.6.1.5.5.7.6.48"
            | "1.3.6.1.5.5.7.6.49"
            | "1.3.6.1.5.5.7.6.50"
            | "1.3.6.1.5.5.7.6.51"
            | "1.3.6.1.5.5.7.6.52"
            | "1.3.6.1.5.5.7.6.53"
            | "1.3.6.1.5.5.7.6.54"
    )
}

fn has_ocsp_no_check<P: x509_cert::certificate::Profile>(
    tbs: &x509_cert::certificate::TbsCertificateInner<P>,
) -> bool {
    tbs.extensions()
        .is_some_and(|extensions| extensions.iter().any(|ext| ext.extn_id == OCSP_NO_CHECK))
}

fn entry(der: &[u8], subject: &Name) -> CertificatePathEntry {
    CertificatePathEntry {
        sha256: hex::encode(Sha256::digest(der)),
        subject: subject.to_string(),
    }
}

fn revoked(error: Error) -> bool {
    matches!(
        error,
        Error::PathValidation(
            PathValidationStatus::CertificateRevoked
                | PathValidationStatus::CertificateRevokedEndEntity
                | PathValidationStatus::CertificateRevokedIntermediateCa
                | PathValidationStatus::CertificateOnHold
        )
    )
}

fn path_failure_status(error: Error) -> CertificatePathStatus {
    match error {
        Error::PathValidation(
            PathValidationStatus::NameChainingFailure
            | PathValidationStatus::SignatureVerificationFailure
            | PathValidationStatus::InvalidNotBeforeDate
            | PathValidationStatus::InvalidNotAfterDate
            | PathValidationStatus::MissingBasicConstraints
            | PathValidationStatus::InvalidBasicConstraints
            | PathValidationStatus::InvalidPathLength
            | PathValidationStatus::InvalidKeyUsage
            | PathValidationStatus::NullPolicySet
            | PathValidationStatus::NameConstraintsViolation
            | PathValidationStatus::UnprocessedCriticalExtension
            | PathValidationStatus::InsufficientKeySize
            | PathValidationStatus::ProhibitedAlg
            | PathValidationStatus::InvalidPolicyMapping
            | PathValidationStatus::ExcludedKey,
        ) => CertificatePathStatus::Rejected,
        _ => CertificatePathStatus::Indeterminate,
    }
}

fn check_input_sizes(options: &CertificateValidationOptions) -> Result<(), TrustError> {
    if options.trust_anchors.len() > MAX_TRUST_ANCHORS
        || options
            .trust_anchors
            .iter()
            .any(|bytes| bytes.len() > MAX_CERTIFICATE_BYTES)
    {
        return Err(TrustError::SizeLimit(
            "trust anchor inputs exceed trust-store limits".into(),
        ));
    }
    let anchor_total: usize = options.trust_anchors.iter().map(Vec::len).sum();
    if anchor_total > MAX_TRUST_ANCHOR_TOTAL_BYTES {
        return Err(TrustError::SizeLimit(
            "trust anchor inputs exceed combined size limit".into(),
        ));
    }

    let inputs = [
        (&options.intermediates, MAX_CERTIFICATE_BYTES),
        (&options.crls, MAX_REVOCATION_EVIDENCE_BYTES),
        (&options.ocsp_responses, MAX_REVOCATION_EVIDENCE_BYTES),
    ];
    let mut total = 0;
    for (group, max_file_size) in inputs {
        if group.len() > MAX_TRUST_INPUTS_PER_TYPE
            || group.iter().any(|bytes| bytes.len() > max_file_size)
        {
            return Err(TrustError::SizeLimit(
                "certificate validation inputs exceed per-type limits".into(),
            ));
        }
        total += group.iter().map(Vec::len).sum::<usize>();
    }
    if total > MAX_TOTAL_TRUST_INPUT_BYTES {
        return Err(TrustError::SizeLimit(
            "certificate validation inputs exceed combined size limit".into(),
        ));
    }
    Ok(())
}

fn invalid_input(message: impl Into<String>) -> TrustError {
    TrustError::CertificateValidation(message.into())
}
