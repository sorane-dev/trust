// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO, zero-dependency, bounded RFC 9052 `COSE_Sign1` parser and verifier tailored
//! for C2PA Content Credentials (`C2PA Technical Specification 2.2–2.5`) and CAWG identity
//! signatures.
//!
//! Supports:
//! - Tagged (`CBOR Tag 18`) and untagged `COSE_Sign1` structures (definite-length CBOR only).
//! - Detached and attached payloads with exact RFC 9052 `Sig_structure` reconstruction.
//! - `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`.
//! - `x5chain` extraction (preferring RFC 9360 integer header label `33` over legacy string `"x5chain"`).
//! - Unprotected C2PA `sigTst2` (v2 4-element `CounterSignature` RFC 3161 timestamps) and
//!   legacy `sigTst` RFC 3161 timestamps.
//! - Unprotected C2PA `rVals` stapled OCSP responses (`ocspVals`) and CRLs (`crlVals`) fed
//!   directly into offline PKI path & revocation validation.

use serde::{Deserialize, Serialize};

use crate::{error::TrustError, x509::MAX_CERT_DER_BYTES};

#[cfg(feature = "verification")]
use crate::{
    c2pa::{C2paCertProfileReport, C2paCertRole, inspect_c2pa_cert_profile},
    certificate::EmbeddedCertificate,
    eidas::{CryptoPolicy, EidasValidationReport, evaluate_eidas_signature},
    hash::sha256_hex,
    jades::{p1363_to_der_ecdsa_sig, rsassa_pss_alg_id},
    pki::{CertificatePathReport, CertificatePathStatus, RevocationStatus},
    timestamp::{self, TimestampEvidence},
    trust_list::TrustListPool,
    validation::{SignatureCheck, SignatureValidation, SignerTrust},
};

/// Maximum accepted `COSE_Sign1` input size (32 MiB).
pub const MAX_COSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CBOR_DEPTH: usize = 32;
const MAX_CBOR_COLLECTION_LEN: usize = 4_096;
const MAX_X5CHAIN_CERTS: usize = 16;
const MAX_REVOCATION_VALS: usize = 32;
const MAX_TIMESTAMP_TOKENS: usize = 16;

/// COSE signature algorithm identifier (RFC 9053 / IANA COSE Algorithms registry).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CoseAlgorithm {
    /// ECDSA w/ SHA-256 (P-256, COSE alg `-7`).
    Es256,
    /// ECDSA w/ SHA-384 (P-384, COSE alg `-35`).
    Es384,
    /// ECDSA w/ SHA-512 (P-521, COSE alg `-36`).
    Es512,
    /// RSASSA-PSS w/ SHA-256 (COSE alg `-37`).
    Ps256,
    /// RSASSA-PSS w/ SHA-384 (COSE alg `-38`).
    Ps384,
    /// RSASSA-PSS w/ SHA-512 (COSE alg `-39`).
    Ps512,
    /// RSASSA-PKCS1-v1_5 w/ SHA-256 (COSE alg `-257`).
    Rs256,
    /// RSASSA-PKCS1-v1_5 w/ SHA-384 (COSE alg `-258`).
    Rs384,
    /// RSASSA-PKCS1-v1_5 w/ SHA-512 (COSE alg `-259`).
    Rs512,
    /// Unrecognized COSE algorithm ID.
    Other(i64),
}

impl CoseAlgorithm {
    /// Convert an IANA COSE integer algorithm identifier into [`CoseAlgorithm`].
    pub const fn from_cose_id(id: i64) -> Self {
        match id {
            -7 => Self::Es256,
            -35 => Self::Es384,
            -36 => Self::Es512,
            -37 => Self::Ps256,
            -38 => Self::Ps384,
            -39 => Self::Ps512,
            -257 => Self::Rs256,
            -258 => Self::Rs384,
            -259 => Self::Rs512,
            other => Self::Other(other),
        }
    }

    /// Return the IANA COSE integer algorithm identifier.
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::Ps256 => -37,
            Self::Ps384 => -38,
            Self::Ps512 => -39,
            Self::Rs256 => -257,
            Self::Rs384 => -258,
            Self::Rs512 => -259,
            Self::Other(id) => id,
        }
    }
}

/// Decoded RFC 9052 `COSE_Sign1` structure before cryptographic verification.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCoseSign1 {
    /// Exact serialized protected-header byte string preserved for `Sig_structure`.
    pub protected_header_bytes: Vec<u8>,
    /// Declared COSE signature algorithm (`alg`, header label `1`).
    pub algorithm: CoseAlgorithm,
    /// Optional embedded payload bytes (`None` for C2PA detached signatures).
    pub payload: Option<Vec<u8>>,
    /// Raw signature bytes (IEEE P1363 `(r || s)` for ECDSA; raw octet string for RSA).
    pub signature: Vec<u8>,
    /// X.509 DER certificate chain from `x5chain` (leaf certificate first).
    pub x5chain_ders: Vec<Vec<u8>>,
    /// Legacy C2PA v1 `sigTst` RFC 3161 `TimeStampToken` DER blobs.
    pub sig_tst_tokens: Vec<Vec<u8>>,
    /// C2PA v2 `sigTst2` RFC 3161 `TimeStampToken` DER blobs.
    pub sig_tst2_tokens: Vec<Vec<u8>>,
    /// Stapled RFC 6960 DER `OCSPResponse` blobs from unprotected `rVals.ocspVals`.
    pub stapled_ocsp_responses: Vec<Vec<u8>>,
    /// Optional stapled X.509 CRL DER blobs from unprotected `rVals.crlVals`.
    pub stapled_crls: Vec<Vec<u8>>,
}

/// Complete verification report for an RFC 9052 / C2PA `COSE_Sign1` signature.
#[cfg(feature = "verification")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoseSign1VerificationReport {
    /// Cryptographic integrity of the `COSE_Sign1` signature over `Sig_structure`.
    pub integrity: SignatureCheck,
    /// Signer certificate trust outcome, separate from cryptographic integrity.
    pub signer_trust: SignerTrust,
    /// COSE signature algorithm verified.
    pub algorithm: CoseAlgorithm,
    /// Lowercase hex SHA-256 digest of the leaf signing certificate (`x5chain[0]`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cert_sha256: Option<String>,
    /// Selected signer certificate-path validation report, if a signer validator was configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<CertificatePathReport>,
    /// Historical signer certificate-path report at the earliest authenticated timestamp PoE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_certificate_path: Option<CertificatePathReport>,
    /// Verification reports for embedded RFC 3161 `sigTst2` and `sigTst` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamps: Vec<TimestampEvidence>,
    /// Count of stapled `(ocsp_responses, crls)` extracted from `rVals`.
    pub stapled_revocation_counts: (usize, usize),
    /// Display attributes of the signer and intermediate certificates from `x5chain`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_certificates: Vec<EmbeddedCertificate>,
    /// Optional C2PA X.509 certificate profile report when `c2pa_role` was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2pa_profile: Option<C2paCertProfileReport>,
    /// Optional eIDAS qualification report when a [`TrustListPool`] was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eidas: Option<EidasValidationReport>,
}

/// Build the deterministic CBOR-encoded RFC 9052 §4.4 `Sig_structure` signing input:
/// `["Signature1", bstr(protected_header_bytes), bstr(external_aad), bstr(payload)]`.
pub fn build_cose_sign1_tbs(
    protected_header_bytes: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(32 + protected_header_bytes.len() + external_aad.len() + payload.len());
    encode_cbor_head(4, 4, &mut out);
    encode_cbor_tstr("Signature1", &mut out);
    encode_cbor_bstr(protected_header_bytes, &mut out);
    encode_cbor_bstr(external_aad, &mut out);
    encode_cbor_bstr(payload, &mut out);
    out
}

/// Build the deterministic CBOR-encoded C2PA v2 `sigTst2` four-element `Countersign_structure`
/// timestamp input (RFC 9052 §4.5 with no signer-protected header):
/// `["CounterSignature", bstr(protected_header_bytes), bstr(external_aad), bstr(signature)]`.
pub fn build_c2pa_countersign_tbs(
    protected_header_bytes: &[u8],
    external_aad: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        36 + protected_header_bytes.len() + external_aad.len() + signature.len(),
    );
    encode_cbor_head(4, 4, &mut out);
    encode_cbor_tstr("CounterSignature", &mut out);
    encode_cbor_bstr(protected_header_bytes, &mut out);
    encode_cbor_bstr(external_aad, &mut out);
    encode_cbor_bstr(signature, &mut out);
    out
}

/// Parse an RFC 9052 `COSE_Sign1` (optionally wrapped in CBOR Tag `18`) with strict
/// definite-length CBOR limits, duplicate-key rejection, and C2PA header extraction.
///
/// Does **not** verify the cryptographic signature; use `verify_cose_sign1` (with the
/// `verification` feature) for cryptographic and PKI validation.
pub fn parse_cose_sign1(cose_bytes: &[u8]) -> Result<ParsedCoseSign1, TrustError> {
    if cose_bytes.is_empty() {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 input is empty".into(),
        ));
    }
    if cose_bytes.len() > MAX_COSE_BYTES {
        return Err(TrustError::SizeLimit(format!(
            "COSE_Sign1 input exceeds {MAX_COSE_BYTES} bytes"
        )));
    }

    let mut dec = CborDecoder::new(cose_bytes);
    let top = dec.decode_value(0)?;
    if !dec.is_eof() {
        return Err(TrustError::CertificateValidation(
            "trailing bytes after COSE_Sign1 structure".into(),
        ));
    }

    let arr = match top {
        CborValue::Tag(18, inner) => match *inner {
            CborValue::Array(items) => items,
            _ => {
                return Err(TrustError::CertificateValidation(
                    "CBOR Tag 18 must wrap a COSE_Sign1 4-element array".into(),
                ));
            }
        },
        CborValue::Array(items) => items,
        _ => {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 must be a CBOR 4-element array (optionally Tag 18)".into(),
            ));
        }
    };

    if arr.len() != 4 {
        return Err(TrustError::CertificateValidation(format!(
            "COSE_Sign1 array must have 4 elements, got {}",
            arr.len()
        )));
    }
    let mut iter = arr.into_iter();
    let Some(CborValue::Bytes(protected_header_bytes)) = iter.next() else {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 protected header must be a byte string".into(),
        ));
    };
    let Some(CborValue::Map(unprotected_entries)) = iter.next() else {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 unprotected header must be a CBOR map".into(),
        ));
    };
    let payload = match iter.next() {
        Some(CborValue::Bytes(b)) => Some(b),
        Some(CborValue::Null) => None,
        _ => {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 payload must be a byte string or null".into(),
            ));
        }
    };
    let Some(CborValue::Bytes(signature)) = iter.next() else {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 signature must be a byte string".into(),
        ));
    };

    // Decode protected header map (empty bstr means empty map per RFC 9052 §3).
    let protected_entries = if protected_header_bytes.is_empty() {
        Vec::new()
    } else {
        let mut pdec = CborDecoder::new(&protected_header_bytes);
        let pval = pdec.decode_value(0)?;
        if !pdec.is_eof() {
            return Err(TrustError::CertificateValidation(
                "trailing bytes in COSE_Sign1 protected header map".into(),
            ));
        }
        match pval {
            CborValue::Map(m) => m,
            _ => {
                return Err(TrustError::CertificateValidation(
                    "COSE_Sign1 protected header bytes must decode to a CBOR map".into(),
                ));
            }
        }
    };

    ensure_no_duplicate_keys(&protected_entries, "protected")?;
    ensure_no_duplicate_keys(&unprotected_entries, "unprotected")?;
    for (pk, _) in &protected_entries {
        if unprotected_entries.iter().any(|(uk, _)| uk == pk) {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 header label appears in both protected and unprotected maps".into(),
            ));
        }
    }

    // Reject unknown critical header parameters (label 2).
    if let Some(crit_val) = map_get_int(&protected_entries, 2) {
        let CborValue::Array(crit_items) = crit_val else {
            return Err(TrustError::CertificateValidation(
                "COSE crit header (label 2) must be a non-empty array".into(),
            ));
        };
        if crit_items.is_empty() {
            return Err(TrustError::CertificateValidation(
                "COSE crit header (label 2) must not be empty".into(),
            ));
        }
        for item in crit_items {
            let understood = matches!(item, CborValue::Int(1 | 3 | 4 | 33));
            if !understood {
                return Err(TrustError::Unsupported(format!(
                    "unsupported critical COSE header parameter: {item:?}"
                )));
            }
        }
    }

    // Extract algorithm (label 1) — must be present in protected header for C2PA/COSE_Sign1.
    let alg_id =
        match map_get_int(&protected_entries, 1).or_else(|| map_get_int(&unprotected_entries, 1)) {
            Some(CborValue::Int(id)) => *id,
            _ => {
                return Err(TrustError::CertificateValidation(
                    "COSE_Sign1 is missing integer alg header (label 1)".into(),
                ));
            }
        };
    let algorithm = CoseAlgorithm::from_cose_id(alg_id);

    // Extract x5chain: prefer integer label 33 over legacy string "x5chain" per C2PA Spec 2.3–2.5.
    let x5chain_val = map_get_int(&protected_entries, 33)
        .or_else(|| map_get_int(&unprotected_entries, 33))
        .or_else(|| map_get_text(&protected_entries, "x5chain"))
        .or_else(|| map_get_text(&unprotected_entries, "x5chain"));
    let x5chain_ders = match x5chain_val {
        Some(val) => extract_x5chain(val)?,
        None => Vec::new(),
    };

    // Extract C2PA unprotected timestamps (`sigTst2` and legacy `sigTst`).
    let sig_tst_tokens = map_get_text(&unprotected_entries, "sigTst")
        .map(extract_tst_container)
        .transpose()?
        .unwrap_or_default();
    let sig_tst2_tokens = map_get_text(&unprotected_entries, "sigTst2")
        .map(extract_tst_container)
        .transpose()?
        .unwrap_or_default();

    // Extract C2PA unprotected `rVals` (ocspVals / crlVals).
    let rvals = map_get_text(&unprotected_entries, "rVals")
        .map(extract_rvals)
        .transpose()?
        .unwrap_or_default();

    Ok(ParsedCoseSign1 {
        protected_header_bytes,
        algorithm,
        payload,
        signature,
        x5chain_ders,
        sig_tst_tokens,
        sig_tst2_tokens,
        stapled_ocsp_responses: rvals.ocsp_responses,
        stapled_crls: rvals.crls,
    })
}

/// Cryptographically verify a `COSE_Sign1` structure (such as a C2PA Claim signature or CAWG
/// X.509 identity assertion), verify embedded `sigTst2` / `sigTst` RFC 3161 timestamps, apply
/// stapled `rVals` OCSP/CRL evidence to the configured validators, and optionally inspect
/// the C2PA certificate profile and eIDAS qualification status.
#[cfg(feature = "verification")]
#[allow(clippy::too_many_arguments)]
pub fn verify_cose_sign1(
    cose_bytes: &[u8],
    detached_payload: Option<&[u8]>,
    external_aad: &[u8],
    validation: SignatureValidation<'_>,
    c2pa_role: Option<C2paCertRole>,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
) -> Result<CoseSign1VerificationReport, TrustError> {
    use certval::{PkiEnvironment, util::verify_signature_message_rust_crypto};
    use x509_cert::{
        Certificate,
        der::{
            Any, Decode,
            asn1::{BitString, ObjectIdentifier},
        },
        spki::AlgorithmIdentifierOwned,
    };

    let parsed = parse_cose_sign1(cose_bytes)?;
    let effective_payload: &[u8] = match (parsed.payload.as_deref(), detached_payload) {
        (Some(attached), None) => attached,
        (None, Some(detached)) => detached,
        (Some(_), Some(_)) => {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 has an embedded payload; do not also supply a detached payload".into(),
            ));
        }
        (None, None) => {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 has null payload and no detached payload was supplied".into(),
            ));
        }
    };

    let Some((leaf_der, intermediates)) = parsed.x5chain_ders.split_first() else {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 is missing x5chain signing certificate".into(),
        ));
    };

    let signer_cert_sha256 = Some(sha256_hex(leaf_der));
    let embedded_certificates =
        EmbeddedCertificate::for_signers(std::slice::from_ref(leaf_der), intermediates);
    let c2pa_profile = match c2pa_role {
        Some(role) => Some(inspect_c2pa_cert_profile(leaf_der, role)?),
        None => None,
    };
    let stapled_revocation_counts = (
        parsed.stapled_ocsp_responses.len(),
        parsed.stapled_crls.len(),
    );

    let cert = Certificate::from_der(leaf_der).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid COSE x5chain[0] DER: {err}"))
    })?;
    let spki = cert.tbs_certificate().subject_public_key_info();

    let (alg_id, sig_bytes): (AlgorithmIdentifierOwned, Vec<u8>) = match parsed.algorithm {
        CoseAlgorithm::Es256 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 32)?,
        ),
        CoseAlgorithm::Es384 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 48)?,
        ),
        CoseAlgorithm::Es512 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 66)?,
        ),
        CoseAlgorithm::Ps256 => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.1", 32)?,
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Ps384 => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.2", 48)?,
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Ps512 => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.3", 64)?,
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Rs256 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Rs384 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Rs512 => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        CoseAlgorithm::Other(id) => {
            return Err(TrustError::Unsupported(format!(
                "unsupported COSE_Sign1 algorithm id {id}"
            )));
        }
    };

    let sig_structure = build_cose_sign1_tbs(
        &parsed.protected_header_bytes,
        external_aad,
        effective_payload,
    );
    let sig_bits = BitString::from_bytes(&sig_bytes).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid COSE signature encoding: {err}"))
    })?;
    let env = PkiEnvironment::new();
    let crypto_ok =
        verify_signature_message_rust_crypto(&env, &sig_structure, &sig_bits, &alg_id, spki)
            .is_ok();

    if !crypto_ok {
        let eidas = trust_pool.map(|pool| {
            let stub_path = CertificatePathReport {
                verification_time_unix_seconds: validation
                    .signer
                    .map(|v| v.verification_time())
                    .unwrap_or(0),
                status: CertificatePathStatus::Indeterminate,
                chain: Vec::new(),
                revocation: RevocationStatus::NotChecked,
                reason: None,
                matched_anchor_sha256: None,
                direct_trust_anchor: false,
            };
            evaluate_eidas_signature(
                &SignatureCheck::Mismatch,
                &stub_path,
                leaf_der,
                None,
                pool,
                crypto_policy,
            )
        });
        return Ok(CoseSign1VerificationReport {
            integrity: SignatureCheck::Mismatch,
            signer_trust: SignerTrust::NotEvaluated,
            algorithm: parsed.algorithm,
            signer_cert_sha256,
            certificate_path: None,
            historical_certificate_path: None,
            timestamps: Vec::new(),
            stapled_revocation_counts,
            embedded_certificates,
            c2pa_profile,
            eidas,
        });
    }

    // Augment validators with stapled C2PA rVals OCSP responses and CRLs.
    let augmented_signer = validation
        .signer
        .map(|v| v.with_embedded_ltv(&[], &parsed.stapled_crls, &parsed.stapled_ocsp_responses));
    let augmented_tsa = validation
        .tsa
        .map(|v| v.with_embedded_ltv(&[], &parsed.stapled_crls, &parsed.stapled_ocsp_responses));

    // Verify embedded RFC 3161 timestamps (`sigTst2` over Countersign_structure; `sigTst` over Sig_structure / payload).
    let mut timestamps: Vec<TimestampEvidence> = Vec::new();
    if !parsed.sig_tst2_tokens.is_empty() {
        let countersign_tbs = build_c2pa_countersign_tbs(
            &parsed.protected_header_bytes,
            external_aad,
            &parsed.signature,
        );
        for tok in &parsed.sig_tst2_tokens {
            timestamps.push(timestamp::verify_timestamp_token(
                tok,
                &countersign_tbs,
                augmented_tsa.as_ref(),
            ));
        }
    }
    for tok in &parsed.sig_tst_tokens {
        let ev = timestamp::verify_timestamp_token(tok, &sig_structure, augmented_tsa.as_ref());
        if ev.check == SignatureCheck::Mismatch {
            timestamps.push(timestamp::verify_timestamp_token(
                tok,
                effective_payload,
                augmented_tsa.as_ref(),
            ));
        } else {
            timestamps.push(ev);
        }
    }

    let best_ts = timestamps
        .iter()
        .filter(|ev| ev.trusted_interval().is_some())
        .min_by_key(|ev| ev.latest_unix_seconds.unwrap_or(u64::MAX));
    let poe_interval = best_ts.and_then(TimestampEvidence::trusted_interval);

    let (certificate_path, historical_certificate_path) = match augmented_signer.as_ref() {
        Some(validator) => {
            let (selected, historical) =
                timestamp::signer_paths(validator, leaf_der, intermediates, poe_interval);
            (Some(selected), historical)
        }
        None => (None, None),
    };

    let signer_trust = certificate_path
        .as_ref()
        .map(SignerTrust::from_path)
        .unwrap_or(SignerTrust::NotEvaluated);

    let eidas = match (trust_pool, certificate_path.as_ref()) {
        (Some(pool), Some(path)) => Some(evaluate_eidas_signature(
            &SignatureCheck::Match,
            path,
            leaf_der,
            best_ts,
            pool,
            crypto_policy,
        )),
        _ => None,
    };

    Ok(CoseSign1VerificationReport {
        integrity: SignatureCheck::Match,
        signer_trust,
        algorithm: parsed.algorithm,
        signer_cert_sha256,
        certificate_path,
        historical_certificate_path,
        timestamps,
        stapled_revocation_counts,
        embedded_certificates,
        c2pa_profile,
        eidas,
    })
}

// --- Minimal bounded definite-length CBOR decoder & encoder (RFC 8949) ---

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborValue {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag(u64, Box<CborValue>),
    Bool(bool),
    Null,
    OtherSimple,
}

struct CborDecoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> CborDecoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.input.len()
    }

    fn read_byte(&mut self) -> Result<u8, TrustError> {
        let &b = self.input.get(self.pos).ok_or_else(|| {
            TrustError::CertificateValidation("unexpected EOF in CBOR input".into())
        })?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], TrustError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| TrustError::SizeLimit("CBOR length overflow".into()))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| TrustError::CertificateValidation("truncated CBOR payload".into()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, TrustError> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => Ok(u64::from(self.read_byte()?)),
            25 => {
                let b = self.read_exact(2)?;
                Ok(u64::from(u16::from_be_bytes([b[0], b[1]])))
            }
            26 => {
                let b = self.read_exact(4)?;
                Ok(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
            }
            27 => {
                let b = self.read_exact(8)?;
                Ok(u64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
            31 => Err(TrustError::CertificateValidation(
                "indefinite-length CBOR items are prohibited in COSE_Sign1".into(),
            )),
            _ => Err(TrustError::CertificateValidation(format!(
                "invalid CBOR additional info {ai}"
            ))),
        }
    }

    fn decode_value(&mut self, depth: usize) -> Result<CborValue, TrustError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(TrustError::SizeLimit(format!(
                "CBOR nesting exceeds {MAX_CBOR_DEPTH} levels"
            )));
        }
        let initial = self.read_byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;
        match major {
            0 => {
                let n = self.read_arg(ai)?;
                let i = i64::try_from(n).map_err(|_| {
                    TrustError::CertificateValidation("CBOR integer exceeds i64 range".into())
                })?;
                Ok(CborValue::Int(i))
            }
            1 => {
                let n = self.read_arg(ai)?;
                let i = i64::try_from(n).map_err(|_| {
                    TrustError::CertificateValidation("CBOR negative integer out of range".into())
                })?;
                let neg = (-1i64).checked_sub(i).ok_or_else(|| {
                    TrustError::CertificateValidation("CBOR negative integer underflow".into())
                })?;
                Ok(CborValue::Int(neg))
            }
            2 => {
                let len = usize::try_from(self.read_arg(ai)?).map_err(|_| {
                    TrustError::SizeLimit("CBOR byte string length overflow".into())
                })?;
                if len > MAX_COSE_BYTES {
                    return Err(TrustError::SizeLimit(
                        "CBOR byte string exceeds maximum size".into(),
                    ));
                }
                Ok(CborValue::Bytes(self.read_exact(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?).map_err(|_| {
                    TrustError::SizeLimit("CBOR text string length overflow".into())
                })?;
                if len > MAX_COSE_BYTES {
                    return Err(TrustError::SizeLimit(
                        "CBOR text string exceeds maximum size".into(),
                    ));
                }
                let raw = self.read_exact(len)?;
                let s = std::str::from_utf8(raw).map_err(|_| {
                    TrustError::CertificateValidation("invalid UTF-8 in CBOR text string".into())
                })?;
                Ok(CborValue::Text(s.to_owned()))
            }
            4 => {
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| TrustError::SizeLimit("CBOR array length overflow".into()))?;
                if count > MAX_CBOR_COLLECTION_LEN {
                    return Err(TrustError::SizeLimit(format!(
                        "CBOR array exceeds {MAX_CBOR_COLLECTION_LEN} items"
                    )));
                }
                let mut items = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    items.push(self.decode_value(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| TrustError::SizeLimit("CBOR map length overflow".into()))?;
                if count > MAX_CBOR_COLLECTION_LEN {
                    return Err(TrustError::SizeLimit(format!(
                        "CBOR map exceeds {MAX_CBOR_COLLECTION_LEN} entries"
                    )));
                }
                let mut entries = Vec::with_capacity(count.min(32));
                for _ in 0..count {
                    let k = self.decode_value(depth + 1)?;
                    let v = self.decode_value(depth + 1)?;
                    entries.push((k, v));
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let tag = self.read_arg(ai)?;
                let inner = self.decode_value(depth + 1)?;
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            7 => match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 | 23 => Ok(CborValue::Null),
                24 => {
                    let _ = self.read_byte()?;
                    Ok(CborValue::OtherSimple)
                }
                25 => {
                    let _ = self.read_exact(2)?;
                    Ok(CborValue::OtherSimple)
                }
                26 => {
                    let _ = self.read_exact(4)?;
                    Ok(CborValue::OtherSimple)
                }
                27 => {
                    let _ = self.read_exact(8)?;
                    Ok(CborValue::OtherSimple)
                }
                0..=19 => Ok(CborValue::OtherSimple),
                _ => Err(TrustError::CertificateValidation(format!(
                    "invalid CBOR simple value {ai}"
                ))),
            },
            _ => Err(TrustError::CertificateValidation(
                "invalid CBOR major type".into(),
            )),
        }
    }
}

fn encode_cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor_bstr(bytes: &[u8], out: &mut Vec<u8>) {
    encode_cbor_head(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn encode_cbor_tstr(text: &str, out: &mut Vec<u8>) {
    encode_cbor_head(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn ensure_no_duplicate_keys(
    entries: &[(CborValue, CborValue)],
    map_name: &str,
) -> Result<(), TrustError> {
    for (idx, (k, _)) in entries.iter().enumerate() {
        if entries[..idx].iter().any(|(prev, _)| prev == k) {
            return Err(TrustError::CertificateValidation(format!(
                "duplicate key in COSE_Sign1 {map_name} header map"
            )));
        }
    }
    Ok(())
}

fn map_get_int(entries: &[(CborValue, CborValue)], key: i64) -> Option<&CborValue> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, CborValue::Int(i) if *i == key))
        .map(|(_, v)| v)
}

fn map_get_text<'a>(entries: &'a [(CborValue, CborValue)], key: &str) -> Option<&'a CborValue> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, CborValue::Text(s) if s == key))
        .map(|(_, v)| v)
}

fn extract_x5chain(val: &CborValue) -> Result<Vec<Vec<u8>>, TrustError> {
    match val {
        CborValue::Bytes(der) => {
            if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
                return Err(TrustError::SizeLimit(
                    "COSE x5chain certificate size out of bounds".into(),
                ));
            }
            Ok(vec![der.clone()])
        }
        CborValue::Array(items) => {
            if items.is_empty() {
                return Err(TrustError::CertificateValidation(
                    "COSE x5chain array must not be empty".into(),
                ));
            }
            if items.len() > MAX_X5CHAIN_CERTS {
                return Err(TrustError::SizeLimit(format!(
                    "COSE x5chain exceeds {MAX_X5CHAIN_CERTS} certificates"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let CborValue::Bytes(der) = item else {
                    return Err(TrustError::CertificateValidation(
                        "COSE x5chain elements must be DER byte strings".into(),
                    ));
                };
                if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
                    return Err(TrustError::SizeLimit(
                        "COSE x5chain certificate size out of bounds".into(),
                    ));
                }
                out.push(der.clone());
            }
            Ok(out)
        }
        _ => Err(TrustError::CertificateValidation(
            "COSE x5chain must be a byte string or array of byte strings".into(),
        )),
    }
}

fn extract_tst_container(val: &CborValue) -> Result<Vec<Vec<u8>>, TrustError> {
    let CborValue::Map(entries) = val else {
        return Err(TrustError::CertificateValidation(
            "C2PA sigTst/sigTst2 value must be a CBOR map".into(),
        ));
    };
    let Some(CborValue::Array(tokens)) = map_get_text(entries, "tstTokens") else {
        return Err(TrustError::CertificateValidation(
            "C2PA tstContainer is missing tstTokens array".into(),
        ));
    };
    if tokens.len() > MAX_TIMESTAMP_TOKENS {
        return Err(TrustError::SizeLimit(format!(
            "C2PA tstTokens exceeds {MAX_TIMESTAMP_TOKENS} entries"
        )));
    }
    let mut out = Vec::with_capacity(tokens.len());
    for entry in tokens {
        let CborValue::Map(tok_map) = entry else {
            return Err(TrustError::CertificateValidation(
                "C2PA tstTokens entry must be a CBOR map".into(),
            ));
        };
        let Some(CborValue::Bytes(der)) = map_get_text(tok_map, "val") else {
            return Err(TrustError::CertificateValidation(
                "C2PA tstTokens entry is missing byte string 'val'".into(),
            ));
        };
        if !der.is_empty() {
            out.push(der.clone());
        }
    }
    Ok(out)
}

#[derive(Default)]
struct StapledRevocationValues {
    ocsp_responses: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
}

fn extract_rvals(val: &CborValue) -> Result<StapledRevocationValues, TrustError> {
    let CborValue::Map(entries) = val else {
        return Err(TrustError::CertificateValidation(
            "C2PA rVals header must be a CBOR map".into(),
        ));
    };
    let mut ocsp_responses = Vec::new();
    if let Some(CborValue::Array(arr)) = map_get_text(entries, "ocspVals") {
        for item in arr.iter().take(MAX_REVOCATION_VALS) {
            if let CborValue::Bytes(der) = item
                && !der.is_empty()
            {
                ocsp_responses.push(der.clone());
            }
        }
    }
    let mut crls = Vec::new();
    if let Some(CborValue::Array(arr)) = map_get_text(entries, "crlVals") {
        for item in arr.iter().take(MAX_REVOCATION_VALS) {
            if let CborValue::Bytes(der) = item
                && !der.is_empty()
            {
                crls.push(der.clone());
            }
        }
    }
    Ok(StapledRevocationValues {
        ocsp_responses,
        crls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_exact_rfc9052_sig_structure_and_c2pa_countersign_structure() {
        let tbs = build_cose_sign1_tbs(b"\xA1\x01\x26", b"", b"claim");
        // Array(4), Text("Signature1"), Bytes(3), Bytes(0), Bytes(5)
        assert_eq!(tbs[0], 0x84);
        assert_eq!(&tbs[1..12], b"\x6ASignature1");

        let ctbs = build_c2pa_countersign_tbs(b"\xA1\x01\x26", b"", b"sig");
        assert_eq!(ctbs[0], 0x84);
        assert_eq!(&ctbs[1..18], b"\x70CounterSignature");
    }

    #[test]
    fn rejects_indefinite_length_cbor_and_duplicate_keys() {
        // Indefinite-length array 0x9F ... 0xFF
        assert!(parse_cose_sign1(&[0x9F, 0xFF]).is_err());

        // Duplicate key 1 in protected map: A2 01 26 01 26
        let mut cose = Vec::new();
        encode_cbor_head(4, 4, &mut cose);
        encode_cbor_bstr(&[0xA2, 0x01, 0x26, 0x01, 0x26], &mut cose);
        cose.push(0xA0); // empty unprotected map
        cose.push(0xF6); // null payload
        encode_cbor_bstr(&[0u8; 64], &mut cose);
        assert!(parse_cose_sign1(&cose).is_err());
    }
}
