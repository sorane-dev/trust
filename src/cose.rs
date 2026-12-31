// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO, zero-dependency, bounded RFC 9052 `COSE_Sign1` parser, verifier, and two-phase
//! builder tailored for C2PA Content Credentials (`C2PA Technical Specification 2.2–2.5`)
//! and CAWG identity signatures.
//!
//! Supports:
//! - Tagged (`CBOR Tag 18`) and untagged `COSE_Sign1` structures (definite-length CBOR only).
//! - Detached and attached payloads with exact RFC 9052 `Sig_structure` reconstruction.
//! - `ES256`, `ES384`, `ES512`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`.
//! - `x5chain` extraction and encoding (RFC 9360 integer header label `33`).
//! - Unprotected C2PA `sigTst2` (v2 4-element `CounterSignature` RFC 3161 timestamps) and
//!   legacy `sigTst` RFC 3161 timestamps.
//! - Unprotected C2PA `rVals` stapled OCSP responses (`ocspVals`) and CRLs (`crlVals`) and
//!   optional `"pad"` reservation bytes.

use serde::{Deserialize, Serialize};

use crate::{error::TrustError, jades::der_ecdsa_sig_to_p1363, x509::MAX_CERT_DER_BYTES};

#[cfg(feature = "verification")]
use crate::{
    c2pa::{C2paCertProfileReport, C2paCertRole, inspect_c2pa_cert_profile},
    certificate::EmbeddedCertificate,
    cms_sign::{DigestAlgorithm, build_timestamp_req_der},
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
const MAX_PAD_BYTES: usize = 1024 * 1024;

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
    /// ML-DSA-44 (FIPS 204, COSE alg `-48`).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204, COSE alg `-49`).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, COSE alg `-50`).
    MlDsa87,
    /// SLH-DSA-SHA2-128f (FIPS 205, Sorane/IANA provisional COSE alg `-65538`).
    SlhDsaSha2_128f,
    /// SLH-DSA-SHAKE-128f (FIPS 205, Sorane/IANA provisional COSE alg `-65543`).
    SlhDsaShake128f,
    /// SLH-DSA-SHA2-256f (FIPS 205, Sorane/IANA provisional COSE alg `-65544`).
    SlhDsaSha2_256f,
    /// SLH-DSA-SHAKE-256f (FIPS 205, Sorane/IANA provisional COSE alg `-65545`).
    SlhDsaShake256f,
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
            -48 => Self::MlDsa44,
            -49 => Self::MlDsa65,
            -50 => Self::MlDsa87,
            -257 => Self::Rs256,
            -258 => Self::Rs384,
            -259 => Self::Rs512,
            -65538 => Self::SlhDsaSha2_128f,
            -65543 => Self::SlhDsaShake128f,
            -65544 => Self::SlhDsaSha2_256f,
            -65545 => Self::SlhDsaShake256f,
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
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
            Self::Rs256 => -257,
            Self::Rs384 => -258,
            Self::Rs512 => -259,
            Self::SlhDsaSha2_128f => -65538,
            Self::SlhDsaShake128f => -65543,
            Self::SlhDsaSha2_256f => -65544,
            Self::SlhDsaShake256f => -65545,
            Self::Other(id) => id,
        }
    }

    /// Returns `true` for NIST FIPS 204/205 post-quantum signature algorithms.
    pub const fn is_pqc(self) -> bool {
        matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaShake128f
                | Self::SlhDsaSha2_256f
                | Self::SlhDsaShake256f
        )
    }

    /// Return the IEEE P1363 ECDSA coordinate byte length (`32`, `48`, or `66`) for ECDSA
    /// algorithms, or `None` for RSA / PQC / other algorithms.
    pub const fn ecdsa_coord_len(self) -> Option<usize> {
        match self {
            Self::Es256 => Some(32),
            Self::Es384 => Some(48),
            Self::Es512 => Some(66),
            _ => None,
        }
    }

    /// Return a canonical algorithm identifier string suitable for [`crate::CryptoPolicy::check_algorithm`].
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
            Self::Other(_) => "OTHER",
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

    // RFC 9052 §3.1: crit (label 2) must only appear in protected headers, must be a non-empty
    // array of unique understood labels, and every listed label must exist in protected headers.
    if map_get_int(&unprotected_entries, 2).is_some() {
        return Err(TrustError::CertificateValidation(
            "COSE crit header (label 2) must not appear in unprotected header".into(),
        ));
    }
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
        for (idx, item) in crit_items.iter().enumerate() {
            if crit_items[..idx].iter().any(|prev| prev == item) {
                return Err(TrustError::CertificateValidation(format!(
                    "duplicate COSE crit header parameter: {item:?}"
                )));
            }
            let understood = match item {
                CborValue::Int(1 | 33) => true,
                CborValue::Text(s) => s == "x5chain",
                _ => false,
            };
            if !understood {
                return Err(TrustError::Unsupported(format!(
                    "unsupported critical COSE header parameter: {item:?}"
                )));
            }
            if !protected_entries.iter().any(|(k, _)| k == item) {
                return Err(TrustError::CertificateValidation(format!(
                    "COSE crit header references label {item:?} not present in protected header"
                )));
            }
        }
    }

    // Extract algorithm (label 1) — must be present in protected header only.
    let alg_id = match map_get_int(&protected_entries, 1) {
        Some(CborValue::Int(id)) => *id,
        _ => {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 protected header is missing integer alg header (label 1)".into(),
            ));
        }
    };
    let algorithm = CoseAlgorithm::from_cose_id(alg_id);

    // Extract x5chain: reject dual label 33 + string "x5chain" across headers, and prefer
    // protected headers over unprotected headers.
    let prot_33 = map_get_int(&protected_entries, 33);
    let prot_str = map_get_text(&protected_entries, "x5chain");
    let unprot_33 = map_get_int(&unprotected_entries, 33);
    let unprot_str = map_get_text(&unprotected_entries, "x5chain");
    if (prot_33.is_some() || unprot_33.is_some()) && (prot_str.is_some() || unprot_str.is_some()) {
        return Err(TrustError::CertificateValidation(
            "COSE_Sign1 must not contain both x5chain label 33 and string \"x5chain\"".into(),
        ));
    }
    let x5chain_val = prot_33.or(prot_str).or(unprot_33).or(unprot_str);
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
        pqc if pqc.is_pqc() => {
            return Err(TrustError::Unsupported(format!(
                "PQC COSE_Sign1 algorithm {} requires an external/PQC verifier backend",
                pqc.as_str()
            )));
        }
        other => {
            return Err(TrustError::Unsupported(format!(
                "unsupported COSE_Sign1 algorithm {}",
                other.as_str()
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

    // Verify embedded RFC 3161 timestamps (`sigTst2` over Countersign_structure; `sigTst` over Sig_structure).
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
        timestamps.push(timestamp::verify_timestamp_token(
            tok,
            &sig_structure,
            augmented_tsa.as_ref(),
        ));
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
        (Some(pool), Some(path)) => Some(crate::eidas::evaluate_eidas_signature_with_algs(
            &SignatureCheck::Match,
            path,
            leaf_der,
            best_ts,
            pool,
            crypto_policy,
            &[parsed.algorithm.as_str()],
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

fn encode_cbor_int(val: i64, out: &mut Vec<u8>) {
    if val >= 0 {
        encode_cbor_head(0, val as u64, out);
    } else {
        // CBOR major type 1 encodes negative integer n as (-1 - n).
        let encoded = (-1i128 - i128::from(val)) as u64;
        encode_cbor_head(1, encoded, out);
    }
}

fn encode_cbor_x5chain(certs: &[Vec<u8>], out: &mut Vec<u8>) {
    if certs.len() == 1 {
        encode_cbor_bstr(&certs[0], out);
    } else {
        encode_cbor_head(4, certs.len() as u64, out);
        for cert in certs {
            encode_cbor_bstr(cert, out);
        }
    }
}

/// Options controlling Sans-IO RFC 9052 / C2PA `COSE_Sign1` generation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseSign1Options {
    /// COSE signature algorithm (`alg`, protected header label `1`).
    pub algorithm: CoseAlgorithm,
    /// Wrap the `COSE_Sign1` 4-element array in CBOR Tag `18` (`0xD2`, default: `true`).
    pub use_tag_18: bool,
    /// Omit the payload from the `COSE_Sign1` array (encode CBOR `null`), signing the payload
    /// as a detached byte slice in `Sig_structure` (default: `true`, standard in C2PA).
    pub detached_payload: bool,
    /// Optional RFC 9052 `external_aad` bytes included in `Sig_structure` (default: empty).
    pub external_aad: Vec<u8>,
    /// Optional COSE key identifier (`kid`, protected header label `4`).
    pub kid: Option<Vec<u8>>,
    /// Place `x5chain` (RFC 9360 label `33`) in the protected header (default: `true` per
    /// C2PA Spec 2.2+). When `false`, places label `33` in the unprotected header.
    pub x5chain_in_protected: bool,
    /// Optional stapled RFC 6960 DER `OCSPResponse` blobs placed in unprotected `rVals.ocspVals`.
    pub stapled_ocsp_responses: Vec<Vec<u8>>,
    /// Optional stapled X.509 CRL DER blobs placed in unprotected `rVals.crlVals`.
    pub stapled_crls: Vec<Vec<u8>>,
    /// Optional zero-byte padding length placed in unprotected `"pad"` (useful for C2PA
    /// fixed-size JUMBF signature box reservation).
    pub pad_size: Option<usize>,
}

impl CoseSign1Options {
    /// Create C2PA-standard `COSE_Sign1` signing options (Tag 18, detached payload, protected
    /// `x5chain` under label `33`) for the given algorithm.
    pub fn new(algorithm: CoseAlgorithm) -> Self {
        Self {
            algorithm,
            use_tag_18: true,
            detached_payload: true,
            external_aad: Vec::new(),
            kid: None,
            x5chain_in_protected: true,
            stapled_ocsp_responses: Vec::new(),
            stapled_crls: Vec::new(),
            pad_size: None,
        }
    }
}

/// Prepared two-phase RFC 9052 / C2PA `COSE_Sign1` signing state (Sans-IO).
///
/// 1. Pass [`PreparedCoseSign1::tbs_bytes`] (`Sig_structure`) to an external signer
///    (Cloud KMS, HSM/PKCS#11, WebCrypto).
/// 2. Optionally build a C2PA v2 `sigTst2` timestamp request over
///    [`PreparedCoseSign1::countersign_tbs`] (or `PreparedCoseSign1::build_sig_tst2_request`
///    when the `verification` feature is enabled).
/// 3. Assemble the final CBOR `COSE_Sign1` via [`PreparedCoseSign1::finalize`] (or
///    [`PreparedCoseSign1::finalize_der_ecdsa`] when an ECDSA KMS returns ASN.1 DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCoseSign1 {
    algorithm: CoseAlgorithm,
    protected_header_bytes: Vec<u8>,
    external_aad: Vec<u8>,
    embedded_payload: Option<Vec<u8>>,
    tbs_sig_structure: Vec<u8>,
    unprotected_x5chain: Vec<Vec<u8>>,
    stapled_ocsp_responses: Vec<Vec<u8>>,
    stapled_crls: Vec<Vec<u8>>,
    use_tag_18: bool,
    pad_size: Option<usize>,
}

impl PreparedCoseSign1 {
    /// Exact RFC 9052 §4.4 CBOR `Sig_structure` bytes that the signing key must sign.
    pub fn tbs_bytes(&self) -> &[u8] {
        &self.tbs_sig_structure
    }

    /// Exact serialized CBOR protected-header bytes.
    pub fn protected_header_bytes(&self) -> &[u8] {
        &self.protected_header_bytes
    }

    /// Configured COSE signature algorithm.
    pub const fn algorithm(&self) -> CoseAlgorithm {
        self.algorithm
    }

    /// Build the C2PA v2 `sigTst2` 4-element `CounterSignature` CBOR TBS bytes over the
    /// computed `raw_signature` bytes (`["CounterSignature", protected, aad, signature]`).
    pub fn countersign_tbs(&self, raw_signature: &[u8]) -> Vec<u8> {
        build_c2pa_countersign_tbs(
            &self.protected_header_bytes,
            &self.external_aad,
            raw_signature,
        )
    }

    /// Build a DER-encoded RFC 3161 `TimeStampReq` for C2PA v2 `sigTst2` over the computed
    /// `raw_signature` bytes (IEEE P1363 `(r || s)` for ECDSA).
    #[cfg(feature = "verification")]
    pub fn build_sig_tst2_request(
        &self,
        digest_alg: DigestAlgorithm,
        raw_signature: &[u8],
    ) -> Result<Vec<u8>, TrustError> {
        if raw_signature.is_empty() {
            return Err(TrustError::CertificateValidation(
                "COSE signature bytes must not be empty".into(),
            ));
        }
        let countersign_tbs = self.countersign_tbs(raw_signature);
        build_timestamp_req_der(digest_alg, &countersign_tbs)
    }

    /// Assemble the final CBOR-encoded RFC 9052 / C2PA `COSE_Sign1` structure from
    /// `raw_signature` (IEEE P1363 `(r || s)` for ECDSA; raw octet string for RSA) and
    /// optional C2PA v2 `sigTst2` RFC 3161 `TimeStampToken` DER blobs.
    pub fn finalize(
        self,
        raw_signature: &[u8],
        sig_tst2_tokens: &[Vec<u8>],
    ) -> Result<Vec<u8>, TrustError> {
        if raw_signature.is_empty() {
            return Err(TrustError::CertificateValidation(
                "COSE_Sign1 signature bytes must not be empty".into(),
            ));
        }
        if let Some(coord_len) = self.algorithm.ecdsa_coord_len()
            && raw_signature.len() != coord_len * 2
        {
            return Err(TrustError::CertificateValidation(format!(
                "invalid {} COSE signature length: expected {} bytes (IEEE P1363 r||s), got {}",
                self.algorithm.as_str(),
                coord_len * 2,
                raw_signature.len()
            )));
        }
        if sig_tst2_tokens.len() > MAX_TIMESTAMP_TOKENS {
            return Err(TrustError::SizeLimit(format!(
                "C2PA sigTst2 exceeds {MAX_TIMESTAMP_TOKENS} timestamp tokens"
            )));
        }
        for tok in sig_tst2_tokens {
            if tok.is_empty() {
                return Err(TrustError::CertificateValidation(
                    "C2PA sigTst2 token DER must not be empty".into(),
                ));
            }
        }

        // Count unprotected header map entries.
        let has_unprot_x5chain = !self.unprotected_x5chain.is_empty();
        let has_sig_tst2 = !sig_tst2_tokens.is_empty();
        let has_rvals = !self.stapled_ocsp_responses.is_empty() || !self.stapled_crls.is_empty();
        let has_pad = self.pad_size.is_some();
        let unprot_len = usize::from(has_unprot_x5chain)
            + usize::from(has_sig_tst2)
            + usize::from(has_rvals)
            + usize::from(has_pad);

        let mut out = Vec::with_capacity(
            64 + self.protected_header_bytes.len()
                + self.embedded_payload.as_ref().map_or(0, Vec::len)
                + raw_signature.len()
                + self.pad_size.unwrap_or(0),
        );

        if self.use_tag_18 {
            encode_cbor_head(6, 18, &mut out);
        }
        encode_cbor_head(4, 4, &mut out);

        // [0] protected header bstr
        encode_cbor_bstr(&self.protected_header_bytes, &mut out);

        // [1] unprotected header map
        encode_cbor_head(5, unprot_len as u64, &mut out);
        if has_unprot_x5chain {
            encode_cbor_int(33, &mut out);
            encode_cbor_x5chain(&self.unprotected_x5chain, &mut out);
        }
        if has_sig_tst2 {
            encode_cbor_tstr("sigTst2", &mut out);
            encode_cbor_head(5, 1, &mut out);
            encode_cbor_tstr("tstTokens", &mut out);
            encode_cbor_head(4, sig_tst2_tokens.len() as u64, &mut out);
            for tok in sig_tst2_tokens {
                encode_cbor_head(5, 1, &mut out);
                encode_cbor_tstr("val", &mut out);
                encode_cbor_bstr(tok, &mut out);
            }
        }
        if has_rvals {
            encode_cbor_tstr("rVals", &mut out);
            let rvals_len = usize::from(!self.stapled_ocsp_responses.is_empty())
                + usize::from(!self.stapled_crls.is_empty());
            encode_cbor_head(5, rvals_len as u64, &mut out);
            if !self.stapled_ocsp_responses.is_empty() {
                encode_cbor_tstr("ocspVals", &mut out);
                encode_cbor_head(4, self.stapled_ocsp_responses.len() as u64, &mut out);
                for ocsp in &self.stapled_ocsp_responses {
                    encode_cbor_bstr(ocsp, &mut out);
                }
            }
            if !self.stapled_crls.is_empty() {
                encode_cbor_tstr("crlVals", &mut out);
                encode_cbor_head(4, self.stapled_crls.len() as u64, &mut out);
                for crl in &self.stapled_crls {
                    encode_cbor_bstr(crl, &mut out);
                }
            }
        }
        if let Some(pad_len) = self.pad_size {
            encode_cbor_tstr("pad", &mut out);
            let pad = vec![0u8; pad_len];
            encode_cbor_bstr(&pad, &mut out);
        }

        // [2] payload (bstr or null)
        match &self.embedded_payload {
            Some(payload) => encode_cbor_bstr(payload, &mut out),
            None => out.push(0xF6), // CBOR null
        }

        // [3] signature bstr
        encode_cbor_bstr(raw_signature, &mut out);

        if out.len() > MAX_COSE_BYTES {
            return Err(TrustError::SizeLimit(format!(
                "COSE_Sign1 output exceeds {MAX_COSE_BYTES} bytes"
            )));
        }
        Ok(out)
    }

    /// Convenience finalizer for external ECDSA signers (KMS / PKCS#11 / OpenSSL) that return
    /// ASN.1 DER `Ecdsa-Sig-Value` instead of RFC 9053 IEEE P1363 `(r || s)` bytes.
    pub fn finalize_der_ecdsa(
        self,
        der_signature: &[u8],
        sig_tst2_tokens: &[Vec<u8>],
    ) -> Result<Vec<u8>, TrustError> {
        let Some(coord_len) = self.algorithm.ecdsa_coord_len() else {
            return Err(TrustError::Unsupported(format!(
                "finalize_der_ecdsa is only valid for ECDSA algorithms, not {}",
                self.algorithm.as_str()
            )));
        };
        let p1363 = der_ecdsa_sig_to_p1363(der_signature, coord_len)?;
        self.finalize(&p1363, sig_tst2_tokens)
    }
}

/// Prepare a two-phase RFC 9052 / C2PA `COSE_Sign1` signing structure without invoking any
/// signing key.
pub fn prepare_cose_sign1(
    payload: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &CoseSign1Options,
) -> Result<PreparedCoseSign1, TrustError> {
    if matches!(options.algorithm, CoseAlgorithm::Other(_)) {
        return Err(TrustError::Unsupported(format!(
            "unsupported COSE_Sign1 signing algorithm id {}",
            options.algorithm.cose_id()
        )));
    }
    if signer_cert_der.is_empty() || signer_cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(TrustError::SizeLimit(
            "COSE_Sign1 signer certificate DER size out of bounds".into(),
        ));
    }
    if options.stapled_ocsp_responses.len() > MAX_REVOCATION_VALS
        || options.stapled_crls.len() > MAX_REVOCATION_VALS
    {
        return Err(TrustError::SizeLimit(format!(
            "COSE_Sign1 rVals exceeds {MAX_REVOCATION_VALS} entries"
        )));
    }
    if let Some(pad_len) = options.pad_size
        && pad_len > MAX_PAD_BYTES
    {
        return Err(TrustError::SizeLimit(format!(
            "COSE_Sign1 pad_size exceeds {MAX_PAD_BYTES} bytes"
        )));
    }

    let mut x5chain = Vec::with_capacity(1 + chain_certs_der.len());
    x5chain.push(signer_cert_der.to_vec());
    for extra in chain_certs_der {
        if extra.as_slice() == signer_cert_der {
            continue;
        }
        if extra.is_empty() || extra.len() > MAX_CERT_DER_BYTES {
            return Err(TrustError::SizeLimit(
                "COSE_Sign1 chain certificate DER size out of bounds".into(),
            ));
        }
        if x5chain.len() >= MAX_X5CHAIN_CERTS {
            return Err(TrustError::SizeLimit(format!(
                "COSE_Sign1 x5chain exceeds {MAX_X5CHAIN_CERTS} certificates"
            )));
        }
        x5chain.push(extra.clone());
    }

    // Encode deterministic protected header CBOR map: { 1: alg, [4: kid], [33: x5chain] }.
    let prot_entries =
        1usize + usize::from(options.kid.is_some()) + usize::from(options.x5chain_in_protected);
    let mut protected_header_bytes = Vec::with_capacity(32 + signer_cert_der.len());
    encode_cbor_head(5, prot_entries as u64, &mut protected_header_bytes);
    encode_cbor_int(1, &mut protected_header_bytes);
    encode_cbor_int(options.algorithm.cose_id(), &mut protected_header_bytes);
    if let Some(ref kid) = options.kid {
        encode_cbor_int(4, &mut protected_header_bytes);
        encode_cbor_bstr(kid, &mut protected_header_bytes);
    }
    let unprotected_x5chain = if options.x5chain_in_protected {
        encode_cbor_int(33, &mut protected_header_bytes);
        encode_cbor_x5chain(&x5chain, &mut protected_header_bytes);
        Vec::new()
    } else {
        x5chain
    };

    let tbs_sig_structure =
        build_cose_sign1_tbs(&protected_header_bytes, &options.external_aad, payload);
    let embedded_payload = (!options.detached_payload).then(|| payload.to_vec());

    Ok(PreparedCoseSign1 {
        algorithm: options.algorithm,
        protected_header_bytes,
        external_aad: options.external_aad.clone(),
        embedded_payload,
        tbs_sig_structure,
        unprotected_x5chain,
        stapled_ocsp_responses: options.stapled_ocsp_responses.clone(),
        stapled_crls: options.stapled_crls.clone(),
        use_tag_18: options.use_tag_18,
        pad_size: options.pad_size,
    })
}

/// Synchronously sign a `COSE_Sign1` structure using a Sans-IO signer closure
/// (`sign_fn` receives `Sig_structure` TBS bytes and returns raw COSE signature bytes).
pub fn sign_cose_sign1_with<F>(
    payload: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &CoseSign1Options,
    sig_tst2_tokens: &[Vec<u8>],
    sign_fn: F,
) -> Result<Vec<u8>, TrustError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, TrustError>,
{
    let prepared = prepare_cose_sign1(payload, signer_cert_der, chain_certs_der, options)?;
    let sig = sign_fn(prepared.tbs_bytes())?;
    prepared.finalize(&sig, sig_tst2_tokens)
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

    #[test]
    fn prepares_and_finalizes_c2pa_cose_sign1_roundtrip_parse() {
        let mut opts = CoseSign1Options::new(CoseAlgorithm::Es256);
        opts.stapled_ocsp_responses = vec![b"mock-ocsp-der".to_vec()];
        opts.stapled_crls = vec![b"mock-crl-der".to_vec()];
        opts.pad_size = Some(16);

        let prepared = prepare_cose_sign1(
            b"c2pa-claim-bytes",
            b"leaf-cert-der",
            &[b"interm-cert-der".to_vec()],
            &opts,
        )
        .expect("prepare cose");
        assert_eq!(prepared.algorithm(), CoseAlgorithm::Es256);
        // Wrong ECDSA length rejected.
        assert!(prepared.clone().finalize(&[0xAAu8; 32], &[]).is_err());

        let sig = [0x42u8; 64];
        let cose_bytes = prepared
            .finalize(&sig, &[b"mock-tst2-der".to_vec()])
            .expect("finalize cose");
        assert_eq!(cose_bytes[0], 0xD2); // CBOR Tag 18

        let parsed = parse_cose_sign1(&cose_bytes).expect("parse built cose");
        assert_eq!(parsed.algorithm, CoseAlgorithm::Es256);
        assert_eq!(parsed.payload, None); // detached C2PA payload
        assert_eq!(parsed.signature, sig.to_vec());
        assert_eq!(
            parsed.x5chain_ders,
            vec![b"leaf-cert-der".to_vec(), b"interm-cert-der".to_vec()]
        );
        assert_eq!(parsed.sig_tst2_tokens, vec![b"mock-tst2-der".to_vec()]);
        assert_eq!(
            parsed.stapled_ocsp_responses,
            vec![b"mock-ocsp-der".to_vec()]
        );
        assert_eq!(parsed.stapled_crls, vec![b"mock-crl-der".to_vec()]);
    }

    #[test]
    fn rejects_unprotected_alg_dual_x5chain_shadowing_and_invalid_crit() {
        let make_cose = |prot_map: &[u8], unprot_map: &[u8]| -> Vec<u8> {
            let mut cose = Vec::new();
            encode_cbor_head(4, 4, &mut cose);
            encode_cbor_bstr(prot_map, &mut cose);
            cose.extend_from_slice(unprot_map);
            cose.push(0xF6); // null payload
            encode_cbor_bstr(&[0u8; 64], &mut cose);
            cose
        };

        // 1. alg (label 1) in unprotected header only must be rejected.
        let mut unprot_alg = Vec::new();
        encode_cbor_head(5, 1, &mut unprot_alg);
        encode_cbor_int(1, &mut unprot_alg);
        encode_cbor_int(-7, &mut unprot_alg);
        assert!(parse_cose_sign1(&make_cose(&[], &unprot_alg)).is_err());

        // 2. Protected "x5chain" shadowed by unprotected label 33 must be rejected.
        let mut prot_str_x5 = Vec::new();
        encode_cbor_head(5, 2, &mut prot_str_x5);
        encode_cbor_int(1, &mut prot_str_x5);
        encode_cbor_int(-7, &mut prot_str_x5);
        encode_cbor_tstr("x5chain", &mut prot_str_x5);
        encode_cbor_bstr(b"real-cert", &mut prot_str_x5);

        let mut unprot_33 = Vec::new();
        encode_cbor_head(5, 1, &mut unprot_33);
        encode_cbor_int(33, &mut unprot_33);
        encode_cbor_bstr(b"attacker-cert", &mut unprot_33);
        assert!(parse_cose_sign1(&make_cose(&prot_str_x5, &unprot_33)).is_err());

        // Protected "x5chain" alone is accepted.
        let parsed_str_x5 = parse_cose_sign1(&make_cose(&prot_str_x5, &[0xA0])).expect("prot str");
        assert_eq!(parsed_str_x5.x5chain_ders, vec![b"real-cert".to_vec()]);

        // 3. crit (label 2) in unprotected header must be rejected.
        let mut prot_alg_only = Vec::new();
        encode_cbor_head(5, 1, &mut prot_alg_only);
        encode_cbor_int(1, &mut prot_alg_only);
        encode_cbor_int(-7, &mut prot_alg_only);

        let mut unprot_crit = Vec::new();
        encode_cbor_head(5, 1, &mut unprot_crit);
        encode_cbor_int(2, &mut unprot_crit);
        encode_cbor_head(4, 1, &mut unprot_crit);
        encode_cbor_int(1, &mut unprot_crit);
        assert!(parse_cose_sign1(&make_cose(&prot_alg_only, &unprot_crit)).is_err());

        // 4. crit listing label 33 when 33 is NOT in protected header must be rejected.
        let mut prot_crit_missing = Vec::new();
        encode_cbor_head(5, 2, &mut prot_crit_missing);
        encode_cbor_int(1, &mut prot_crit_missing);
        encode_cbor_int(-7, &mut prot_crit_missing);
        encode_cbor_int(2, &mut prot_crit_missing);
        encode_cbor_head(4, 1, &mut prot_crit_missing);
        encode_cbor_int(33, &mut prot_crit_missing);
        assert!(parse_cose_sign1(&make_cose(&prot_crit_missing, &unprot_33)).is_err());

        // 5. crit listing unimplemented label 3 or 4 must be rejected even if present in protected.
        let mut prot_crit_unimpl = Vec::new();
        encode_cbor_head(5, 3, &mut prot_crit_unimpl);
        encode_cbor_int(1, &mut prot_crit_unimpl);
        encode_cbor_int(-7, &mut prot_crit_unimpl);
        encode_cbor_int(3, &mut prot_crit_unimpl);
        encode_cbor_tstr("application/cbor", &mut prot_crit_unimpl);
        encode_cbor_int(2, &mut prot_crit_unimpl);
        encode_cbor_head(4, 1, &mut prot_crit_unimpl);
        encode_cbor_int(3, &mut prot_crit_unimpl);
        assert!(parse_cose_sign1(&make_cose(&prot_crit_unimpl, &[0xA0])).is_err());

        // 6. crit listing label 33 when 33 IS in protected header is accepted.
        let mut prot_crit_ok = Vec::new();
        encode_cbor_head(5, 3, &mut prot_crit_ok);
        encode_cbor_int(1, &mut prot_crit_ok);
        encode_cbor_int(-7, &mut prot_crit_ok);
        encode_cbor_int(33, &mut prot_crit_ok);
        encode_cbor_bstr(b"leaf-cert", &mut prot_crit_ok);
        encode_cbor_int(2, &mut prot_crit_ok);
        encode_cbor_head(4, 1, &mut prot_crit_ok);
        encode_cbor_int(33, &mut prot_crit_ok);
        let ok = parse_cose_sign1(&make_cose(&prot_crit_ok, &[0xA0])).expect("valid crit");
        assert_eq!(ok.x5chain_ders, vec![b"leaf-cert".to_vec()]);
    }

    #[test]
    fn cose_pqc_algorithm_ids_roundtrip_and_prepare() {
        let profile = crate::CryptoProfile::pqc_hybrid_2026_12();
        assert_eq!(profile.id, crate::PROFILE_PQC_HYBRID_2026_12);
        assert_eq!(profile.kem_sunset_date, "2031-12-31");
        assert_eq!(profile.signature_sunset_date, "2035-12-31");
        for alg in [
            CoseAlgorithm::MlDsa44,
            CoseAlgorithm::MlDsa65,
            CoseAlgorithm::MlDsa87,
            CoseAlgorithm::SlhDsaSha2_128f,
            CoseAlgorithm::SlhDsaShake128f,
            CoseAlgorithm::SlhDsaSha2_256f,
            CoseAlgorithm::SlhDsaShake256f,
        ] {
            assert!(alg.is_pqc());
            assert_eq!(CoseAlgorithm::from_cose_id(alg.cose_id()), alg);
            assert!(
                profile
                    .policy
                    .check_algorithm(alg.as_str(), None, 1_900_000_000)
                    .acceptable
            );
        }
        assert!(
            profile
                .policy
                .check_algorithm("X-Wing", None, 1_900_000_000)
                .acceptable
        );
        let opts = CoseSign1Options::new(CoseAlgorithm::MlDsa87);
        let prepared =
            prepare_cose_sign1(b"payload", b"leaf-cert-der", &[], &opts).expect("prepare pqc cose");
        assert_eq!(prepared.algorithm(), CoseAlgorithm::MlDsa87);
        let built = prepared
            .finalize(&[0x5a; 32], &[])
            .expect("finalize pqc cose");
        let parsed = parse_cose_sign1(&built).expect("parse pqc cose");
        assert_eq!(parsed.algorithm, CoseAlgorithm::MlDsa87);
    }
}
