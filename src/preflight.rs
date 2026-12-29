// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO pre-flight signing eligibility checks (`check_signing_preflight`).
//!
//! Validates a candidate signing certificate, optional certificate chain, signature/digest
//! algorithms, and optional [`TrustListPool`] **before** invoking a remote signer (Cloud KMS,
//! HSM/PKCS#11, CSC API, WebCrypto, JPKI), catching expired certificates, weak algorithms
//! (`ETSI TS 119 312`), missing `QCStatements` / QSCD assertions (`eIDAS`), or non-compliant
//! C2PA `c2pa-kp-claimSigning` profiles upfront.

use serde::{Deserialize, Serialize};

use crate::{
    c2pa::{C2paCertProfileReport, C2paCertRole, inspect_c2pa_cert_profile},
    eidas::{CertificateQualificationReport, CryptoPolicy, CryptoSuitability},
    error::TrustError,
    trust_list::{TrustListPool, parse_iso8601_utc_unix},
    x509::{
        MAX_CERT_DER_BYTES, QcStatements, QcType, decode_oid, find_x509_extension_value,
        parse_authority_access_from_der, parse_qc_statements_from_der, parse_x509_der, read_tlv,
    },
};

#[cfg(feature = "verification")]
use crate::{
    eidas::{
        CertificateQualification, CertificateQualificationInput,
        determine_certificate_qualification,
    },
    pki::{CertificatePathReport, SigningEkuPolicy},
    validation::VerifyOptions,
};

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_CERT_POLICIES: &str = "2.5.29.32";

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";

const OID_ANY_EKU: &str = "2.5.29.37.0";
const OID_EKU_DOCUMENT_SIGNING: &str = "1.3.6.1.5.5.7.3.36";
const OID_EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
const OID_EKU_ADOBE_AUTHENTIC: &str = "1.2.840.113583.1.1.5";
const OID_EKU_MS_DOCUMENT_SIGNING: &str = "1.3.6.1.4.1.311.10.3.12";
const OID_EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_EKU_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";

const EXPIRY_WARNING_WINDOW_SECS: u64 = 30 * 86_400;

/// Target signing profile evaluated by [`check_signing_preflight`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigningTargetProfile {
    /// General CMS / CAdES / PAdES / XAdES / JAdES document signing (`StrictDocumentSigning`).
    DocumentSigning,
    /// eIDAS Qualified Electronic Signature (`QES`: `QcForESig` + QSCD).
    EidasQualifiedSignature,
    /// eIDAS Qualified Electronic Seal (`QESeal`: `QcForESeal` + QSCD).
    EidasQualifiedSeal,
    /// C2PA Claim Signing (`c2pa-kp-claimSigning`, forbidding `anyExtendedKeyUsage`).
    C2paClaimSigning,
    /// Creator Assertions Working Group (CAWG) X.509 identity assertion signing.
    CawgIdentitySigning,
}

/// Inputs for [`check_signing_preflight`].
#[derive(Debug, Clone)]
pub struct SigningPreflightInput<'a> {
    /// Raw DER bytes of the candidate end-entity signing certificate.
    pub signer_cert_der: &'a [u8],
    /// Optional untrusted intermediate CA certificates (DER) accompanying the leaf.
    pub chain_certs_der: &'a [Vec<u8>],
    /// Target signing profile to validate eligibility against.
    pub target: SigningTargetProfile,
    /// Intended signing timestamp in UTC Unix seconds.
    pub signing_time_unix: u64,
    /// Optional planned signature algorithm name or OID (e.g. `"ES256"`, `"RS256"`,
    /// `"1.2.840.10045.4.3.2"`), checked against [`CryptoPolicy`].
    pub signature_algorithm: Option<&'a str>,
    /// Optional planned digest algorithm name or OID (e.g. `"SHA-256"`,
    /// `"2.16.840.1.101.3.4.2.1"`), checked against [`CryptoPolicy`].
    pub digest_algorithm: Option<&'a str>,
    /// Optional cryptographic suitability policy (defaults to [`CryptoPolicy::default`]).
    pub crypto_policy: Option<&'a CryptoPolicy>,
    /// Optional [`TrustListPool`] used to verify chain anchoring (under `verification`) and
    /// eIDAS certificate qualification (`ETSI TS 119 615`).
    pub trust_pool: Option<&'a TrustListPool>,
    /// Optional offline DER CRLs for path revocation checking when `trust_pool` is supplied.
    pub crls_der: &'a [Vec<u8>],
    /// Optional offline DER RFC 6960 `OCSPResponse` blobs for path revocation checking.
    pub ocsp_responses_der: &'a [Vec<u8>],
}

impl<'a> SigningPreflightInput<'a> {
    /// Create a minimal pre-flight input for `signer_cert_der` at `signing_time_unix`.
    pub fn new(
        signer_cert_der: &'a [u8],
        target: SigningTargetProfile,
        signing_time_unix: u64,
    ) -> Self {
        Self {
            signer_cert_der,
            chain_certs_der: &[],
            target,
            signing_time_unix,
            signature_algorithm: None,
            digest_algorithm: None,
            crypto_policy: None,
            trust_pool: None,
            crls_der: &[],
            ocsp_responses_der: &[],
        }
    }
}

/// Structured result of [`check_signing_preflight`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningPreflightReport {
    /// Evaluated target signing profile.
    pub target: SigningTargetProfile,
    /// `true` when no blocking pre-flight errors were found (`errors.is_empty()`).
    pub ready: bool,
    /// Blocking reasons why signing should not proceed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Non-blocking advisories (for example, upcoming certificate expiry or missing AIA/CDP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Evaluated signing timestamp in UTC Unix seconds.
    pub signing_time_unix: u64,
    /// Certificate `notBefore` timestamp in UTC Unix seconds, if parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_unix: Option<u64>,
    /// Certificate `notAfter` timestamp in UTC Unix seconds, if parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_unix: Option<u64>,
    /// Extracted RSA modulus size in bits (when the leaf certificate carries an RSA public key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_key_bits: Option<u32>,
    /// Combined cryptographic suitability assessment (`ETSI TS 119 312`).
    pub crypto_suitability: CryptoSuitability,
    /// Extracted `QCStatements` (`ETSI EN 319 412-5`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qc_statements: Option<QcStatements>,
    /// C2PA / CAWG certificate profile report when targeting `C2paClaimSigning` or `CawgIdentitySigning`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2pa_profile: Option<C2paCertProfileReport>,
    /// eIDAS certificate qualification report when a [`TrustListPool`] was supplied and matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification: Option<CertificateQualificationReport>,
    /// Optional X.509 certificate path validation report when `verification` is enabled and a
    /// [`TrustListPool`] was supplied.
    #[cfg(feature = "verification")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
}

/// Evaluate whether a candidate signing certificate and algorithm configuration are eligible to
/// sign under the requested [`SigningTargetProfile`] before invoking an external signing key.
pub fn check_signing_preflight(
    input: &SigningPreflightInput<'_>,
) -> Result<SigningPreflightReport, TrustError> {
    if input.signer_cert_der.is_empty() || input.signer_cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(TrustError::SizeLimit(
            "signer certificate DER size out of bounds".into(),
        ));
    }
    let summary = parse_x509_der(input.signer_cert_der).ok_or_else(|| {
        TrustError::CertificateValidation("invalid signer X.509 DER certificate".into())
    })?;

    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    // 1. Validity window check at `signing_time_unix`.
    let not_before_unix = summary
        .not_before
        .as_deref()
        .and_then(parse_iso8601_utc_unix);
    let not_after_unix = summary
        .not_after
        .as_deref()
        .and_then(parse_iso8601_utc_unix);

    if let Some(nb) = not_before_unix {
        if input.signing_time_unix < nb {
            errors.push(format!(
                "signer certificate is not yet valid at {} (notBefore: {})",
                input.signing_time_unix, nb
            ));
        }
    } else {
        errors.push("signer certificate notBefore could not be parsed".into());
    }
    if let Some(na) = not_after_unix {
        if input.signing_time_unix > na {
            errors.push(format!(
                "signer certificate is expired at {} (notAfter: {})",
                input.signing_time_unix, na
            ));
        } else if na.saturating_sub(input.signing_time_unix) <= EXPIRY_WARNING_WINDOW_SECS {
            warnings.push(format!(
                "signer certificate expires within 30 days (notAfter: {na})"
            ));
        }
    } else {
        errors.push("signer certificate notAfter could not be parsed".into());
    }

    // 2. BasicConstraints & KeyUsage checks.
    if is_ca_certificate(input.signer_cert_der) {
        errors.push("signer certificate has BasicConstraints cA=TRUE and cannot be used as an end-entity signer".into());
    }
    let key_usages = extract_key_usage_names(input.signer_cert_der);
    let has_dig_sig = key_usages.iter().any(|u| u == "digitalSignature");
    let has_content_commitment = key_usages.iter().any(|u| u == "contentCommitment");
    if !key_usages.is_empty() && !has_dig_sig && !has_content_commitment {
        errors.push(
            "signer certificate KeyUsage lacks both digitalSignature and contentCommitment".into(),
        );
    }

    let ekus = extract_eku_oids(input.signer_cert_der);
    let cert_policies = extract_cert_policy_oids(input.signer_cert_der);
    let qc_statements = parse_qc_statements_from_der(input.signer_cert_der);

    // 3. Cryptographic suitability (ETSI TS 119 312).
    let default_policy = CryptoPolicy::default();
    let policy = input.crypto_policy.unwrap_or(&default_policy);
    let rsa_key_bits = extract_rsa_modulus_bits(input.signer_cert_der);

    let mut crypto_suitability = CryptoSuitability {
        acceptable: true,
        reason: None,
    };
    let mut check_alg = |alg: &str, bits: Option<u32>| {
        let res = policy.check_algorithm(alg, bits, input.signing_time_unix);
        if !res.acceptable {
            if let Some(ref reason) = res.reason {
                errors.push(reason.clone());
            }
            if crypto_suitability.acceptable {
                crypto_suitability = res;
            }
        }
    };
    if let Some(sig_alg) = input.signature_algorithm {
        check_alg(sig_alg, rsa_key_bits);
    } else if let Some(bits) = rsa_key_bits {
        check_alg("rsa", Some(bits));
    }
    if let Some(dig_alg) = input.digest_algorithm {
        check_alg(dig_alg, None);
    }
    if let Some(ref cert_sig_alg) = summary.signature_algorithm {
        check_alg(cert_sig_alg, None);
    }

    // 4. AIA / CDP LTV readiness advisory.
    let aia = parse_authority_access_from_der(input.signer_cert_der).unwrap_or_default();
    if aia.ocsp_urls.is_empty() && aia.crl_distribution_points.is_empty() {
        warnings.push(
            "signer certificate lacks AIA OCSP and CDP CRL URLs for online revocation lookup"
                .into(),
        );
    }

    // 5. Profile-specific checks.
    let mut c2pa_profile: Option<C2paCertProfileReport> = None;
    match input.target {
        SigningTargetProfile::DocumentSigning => {
            if !ekus.is_empty() && !ekus.iter().any(|o| o == OID_EKU_DOCUMENT_SIGNING) {
                errors.push(format!(
                    "DocumentSigning profile requires EKU id-kp-documentSigning ({OID_EKU_DOCUMENT_SIGNING}) when EKU is present"
                ));
            }
        }
        SigningTargetProfile::EidasQualifiedSignature
        | SigningTargetProfile::EidasQualifiedSeal => {
            let qc = qc_statements.as_ref();
            if !qc.is_some_and(|q| q.qc_compliance) {
                errors.push(
                    "eIDAS qualified signing certificate lacks ETSI EN 319 412-5 QcCompliance statement"
                        .into(),
                );
            }
            if !qc.is_some_and(|q| q.qc_sscd) {
                warnings.push(
                    "signer certificate does not assert QcSSCD/QcQSCD (may still be elevated via Trust List Qualifications)"
                        .into(),
                );
            }
            let expected_type = match input.target {
                SigningTargetProfile::EidasQualifiedSignature => QcType::ESign,
                _ => QcType::ESeal,
            };
            if let Some(q) = qc
                && !q.qc_types.is_empty()
                && !q.qc_types.contains(&expected_type)
            {
                errors.push(format!(
                    "signer certificate QcType {:?} does not match target profile {:?}",
                    q.qc_types, input.target
                ));
            }
            if !has_content_commitment {
                warnings.push(
                    "eIDAS qualified certificate should assert KeyUsage contentCommitment (nonRepudiation)"
                        .into(),
                );
            }
            if !ekus.is_empty()
                && !eku_compatible_with_eidas(&ekus, qc.is_some(), has_content_commitment)
            {
                errors.push(
                    "signer certificate EKU extension is incompatible with eIDAS qualified document signing"
                        .into(),
                );
            }
            if input.trust_pool.is_none() {
                warnings.push(
                    "no TrustListPool supplied: EU Trusted List anchoring and qualification overrides were not evaluated"
                        .into(),
                );
            }
        }
        SigningTargetProfile::C2paClaimSigning => {
            let report =
                inspect_c2pa_cert_profile(input.signer_cert_der, C2paCertRole::ClaimSigner)?;
            for finding in &report.findings {
                errors.push(finding.clone());
            }
            for advisory in &report.advisories {
                warnings.push(advisory.clone());
            }
            c2pa_profile = Some(report);
        }
        SigningTargetProfile::CawgIdentitySigning => {
            let report =
                inspect_c2pa_cert_profile(input.signer_cert_der, C2paCertRole::CawgIdentitySigner)?;
            for finding in &report.findings {
                errors.push(finding.clone());
            }
            for advisory in &report.advisories {
                warnings.push(advisory.clone());
            }
            c2pa_profile = Some(report);
        }
    }

    // 6. Optional TrustListPool PKI path validation & eIDAS qualification check.
    let mut qualification: Option<CertificateQualificationReport> = None;

    #[cfg(feature = "verification")]
    let mut certificate_path: Option<CertificatePathReport> = None;

    #[cfg(feature = "verification")]
    if let Some(pool) = input.trust_pool {
        let mut verify_opts = VerifyOptions::from_trust_list_pool(pool, input.signing_time_unix)
            .with_jp_public_preset(false)
            .with_intermediates(input.chain_certs_der.to_vec())
            .with_crls(input.crls_der.to_vec())
            .with_ocsp_responses(input.ocsp_responses_der.to_vec());

        verify_opts = match input.target {
            SigningTargetProfile::DocumentSigning => {
                verify_opts.with_eku_policy(SigningEkuPolicy::StrictDocumentSigning)
            }
            SigningTargetProfile::EidasQualifiedSignature
            | SigningTargetProfile::EidasQualifiedSeal => verify_opts.with_eidas_defaults(),
            SigningTargetProfile::C2paClaimSigning => verify_opts.with_c2pa_defaults(),
            SigningTargetProfile::CawgIdentitySigning => {
                verify_opts.with_eku_policy(SigningEkuPolicy::EidasQualified)
            }
        };

        let (signer_validator, _) = verify_opts.build_validators()?;
        if let Some(validator) = signer_validator {
            let path = validator.validate_signer(input.signer_cert_der, input.chain_certs_der);
            if !path.meets_trust_requirements() {
                let reason = path.reason.clone().unwrap_or_else(|| {
                    "signer certificate failed TrustListPool PKI path validation".into()
                });
                errors.push(reason);
            }

            if let Some(anchor_sha) = path.matched_anchor_sha256.as_deref()
                && matches!(
                    input.target,
                    SigningTargetProfile::EidasQualifiedSignature
                        | SigningTargetProfile::EidasQualifiedSeal
                )
            {
                let qual_report = determine_certificate_qualification(
                    pool,
                    &CertificateQualificationInput {
                        cert_der: input.signer_cert_der,
                        matched_anchor_sha256: anchor_sha,
                        best_signature_time_unix: input.signing_time_unix,
                        cert_policies: &cert_policies,
                        cert_key_usages: &key_usages,
                        cert_ekus: &ekus,
                    },
                );
                let expected_qual = match input.target {
                    SigningTargetProfile::EidasQualifiedSignature => {
                        CertificateQualification::QcForESig
                    }
                    _ => CertificateQualification::QcForESeal,
                };
                if qual_report.qualification != expected_qual {
                    errors.push(format!(
                        "TrustListPool qualification determined {:?}, expected {:?}",
                        qual_report.qualification, expected_qual
                    ));
                }
                if !qual_report.qscd.is_qscd() {
                    errors.push(format!(
                        "eIDAS qualified signing requires QSCD backing, determined {:?}",
                        qual_report.qscd
                    ));
                }
                qualification = Some(qual_report);
            }
            certificate_path = Some(path);
        } else {
            errors.push("supplied TrustListPool contained no active CA trust anchors".into());
        }
    }

    #[cfg(not(feature = "verification"))]
    {
        let _ = (cert_policies, &mut qualification);
        if input.trust_pool.is_some() {
            warnings.push(
                "TrustListPool PKI path validation requires the 'verification' crate feature"
                    .into(),
            );
        }
    }

    let ready = errors.is_empty();
    Ok(SigningPreflightReport {
        target: input.target,
        ready,
        errors,
        warnings,
        signing_time_unix: input.signing_time_unix,
        not_before_unix,
        not_after_unix,
        rsa_key_bits,
        crypto_suitability,
        qc_statements,
        c2pa_profile,
        qualification,
        #[cfg(feature = "verification")]
        certificate_path,
    })
}

fn eku_compatible_with_eidas(ekus: &[String], has_qc: bool, has_content_commitment: bool) -> bool {
    let has_doc_eku = ekus.iter().any(|o| {
        matches!(
            o.as_str(),
            OID_EKU_DOCUMENT_SIGNING
                | OID_EKU_EMAIL_PROTECTION
                | OID_EKU_ADOBE_AUTHENTIC
                | OID_EKU_MS_DOCUMENT_SIGNING
                | OID_ANY_EKU
        )
    });
    if has_doc_eku {
        return true;
    }
    let has_incompatible = ekus.iter().any(|o| {
        matches!(
            o.as_str(),
            OID_EKU_SERVER_AUTH | OID_EKU_CODE_SIGNING | OID_EKU_OCSP_SIGNING
        )
    });
    has_qc && has_content_commitment && !has_incompatible
}

fn is_ca_certificate(cert_der: &[u8]) -> bool {
    let Some(val) = find_x509_extension_value(cert_der, OID_BASIC_CONSTRAINTS) else {
        return false;
    };
    let Some((0x30, body, _)) = read_tlv(val) else {
        return false;
    };
    matches!(read_tlv(body), Some((0x01, [v], _)) if *v != 0)
}

fn extract_key_usage_names(cert_der: &[u8]) -> Vec<String> {
    let Some(val) = find_x509_extension_value(cert_der, OID_KEY_USAGE) else {
        return Vec::new();
    };
    let Some((0x03, bits, _)) = read_tlv(val) else {
        return Vec::new();
    };
    if bits.len() < 2 {
        return Vec::new();
    }
    let b0 = bits[1];
    let mut out = Vec::new();
    let names = [
        (0x80, "digitalSignature"),
        (0x40, "contentCommitment"),
        (0x20, "keyEncipherment"),
        (0x10, "dataEncipherment"),
        (0x08, "keyAgreement"),
        (0x04, "keyCertSign"),
        (0x02, "cRLSign"),
        (0x01, "encipherOnly"),
    ];
    for (mask, name) in names {
        if (b0 & mask) != 0 {
            out.push(name.to_owned());
        }
    }
    if bits.len() >= 3 && (bits[2] & 0x80) != 0 {
        out.push("decipherOnly".to_owned());
    }
    out
}

fn extract_eku_oids(cert_der: &[u8]) -> Vec<String> {
    let Some(val) = find_x509_extension_value(cert_der, OID_EXT_KEY_USAGE) else {
        return Vec::new();
    };
    let Some((0x30, mut body, _)) = read_tlv(val) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while !body.is_empty() {
        let Some((tag, oid_bytes, rest)) = read_tlv(body) else {
            break;
        };
        if tag == 0x06
            && let Some(oid) = decode_oid(oid_bytes)
        {
            out.push(oid);
        }
        body = rest;
    }
    out
}

fn extract_cert_policy_oids(cert_der: &[u8]) -> Vec<String> {
    let Some(val) = find_x509_extension_value(cert_der, OID_CERT_POLICIES) else {
        return Vec::new();
    };
    let Some((0x30, mut body, _)) = read_tlv(val) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while !body.is_empty() {
        let Some((0x30, pol_info, rest)) = read_tlv(body) else {
            break;
        };
        if let Some((0x06, oid_bytes, _)) = read_tlv(pol_info)
            && let Some(oid) = decode_oid(oid_bytes)
        {
            out.push(oid);
        }
        body = rest;
    }
    out
}

fn extract_rsa_modulus_bits(cert_der: &[u8]) -> Option<u32> {
    let (0x30, cert_val, _) = read_tlv(cert_der)? else {
        return None;
    };
    let (0x30, mut tbs, _) = read_tlv(cert_val)? else {
        return None;
    };
    if let Some((0xA0, _, rest)) = read_tlv(tbs) {
        tbs = rest;
    }
    // Skip serial, signature, issuer, validity, subject (5 fields).
    for _ in 0..5 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (0x30, spki_body, _) = read_tlv(tbs)? else {
        return None;
    };
    let (0x30, alg_body, after_alg) = read_tlv(spki_body)? else {
        return None;
    };
    let (0x06, oid_bytes, _) = read_tlv(alg_body)? else {
        return None;
    };
    let alg_oid = decode_oid(oid_bytes)?;
    if alg_oid != OID_RSA_ENCRYPTION && alg_oid != OID_RSASSA_PSS {
        return None;
    }
    let (0x03, bit_str, _) = read_tlv(after_alg)? else {
        return None;
    };
    if bit_str.len() < 2 || bit_str[0] != 0 {
        return None;
    }
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    let (0x30, rsa_pub_body, _) = read_tlv(&bit_str[1..])? else {
        return None;
    };
    let (0x02, modulus_raw, _) = read_tlv(rsa_pub_body)? else {
        return None;
    };
    let first_nonzero = modulus_raw.iter().position(|&b| b != 0)?;
    let trimmed = &modulus_raw[first_nonzero..];
    let bits = (trimmed.len().saturating_sub(1) * 8) + (8 - trimmed[0].leading_zeros() as usize);
    u32::try_from(bits).ok()
}
