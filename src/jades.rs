// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO Compact JAdES Baseline B (`ETSI TS 119 182-1` / RFC 7515) parser, verifier,
//! and two-phase builder (`prepare_compact_jades` / `PreparedCompactJades::finalize`).
//!
//! Used to sign and authenticate JSON Lists of Trusted Entities (`ETSI TS 119 602` LoTE) and
//! other JSON Advanced Electronic Signatures without adding external JWS/JOSE crates.

use serde::{Deserialize, Serialize};

use crate::{
    error::TrustError,
    hash::{base64_encode, decode_standard_base64, sha256_bytes},
    x509::{MAX_CERT_DER_BYTES, read_tlv},
};

#[cfg(feature = "verification")]
use crate::{
    eidas::{CryptoPolicy, EidasValidationReport, evaluate_eidas_signature_with_algs},
    hash::sha256_hex,
    pki::{CertificatePathReport, CertificateValidator},
    trust_list::TrustListPool,
    validation::SignatureCheck,
};

/// Maximum accepted Compact JAdES input size (32 MiB).
pub const MAX_JADES_BYTES: usize = 32 * 1024 * 1024;
const MAX_X5C_CERTS: usize = 16;

/// Parsed Compact JAdES / JWS protected header (`ETSI TS 119 182-1`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JadesProtectedHeader {
    /// JWS `alg` parameter (e.g. `"ES256"`, `"ES384"`, `"ES512"`, `"RS256"`, `"PS256"`).
    pub alg: String,
    /// Optional `typ` header (e.g. `"JAdES"`, `"jose"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Optional `cty` content type header (e.g. `"application/json"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cty: Option<String>,
    /// Optional `kid` key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Optional X.509 certificate chain (`x5c`, standard Base64 DER strings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub x5c: Vec<String>,
    /// Optional Base64url-encoded SHA-256 certificate thumbprint (`x5t#S256`).
    #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
    /// Optional JAdES signing time (`sigT`, ISO-8601 UTC timestamp).
    #[serde(rename = "sigT", default, skip_serializing_if = "Option::is_none")]
    pub sig_t: Option<String>,
    /// Optional JWS critical header parameter list (`crit`, RFC 7515 §4.1.11).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crit: Vec<String>,
    /// Optional JAdES signature policy identifier (`sigPId`).
    #[serde(rename = "sigPId", default, skip_serializing_if = "Option::is_none")]
    pub sig_pid: Option<serde_json::Value>,
    /// Optional RFC 7797 `b64` flag (must be `true` or absent for standard Compact JAdES).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64: Option<bool>,
}

/// Decoded Compact JAdES / JWS structure before cryptographic verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCompactJades {
    /// Decoded JWS protected header.
    pub header: JadesProtectedHeader,
    /// ASCII signing input (`<base64url(header)>.<base64url(payload)>`).
    pub signing_input: String,
    /// Decoded JWS payload bytes.
    pub payload: Vec<u8>,
    /// Decoded raw JWS signature bytes.
    pub signature: Vec<u8>,
    /// Decoded X.509 DER certificates from `header.x5c` (leaf first).
    pub x5c_ders: Vec<Vec<u8>>,
}

/// Result of cryptographically verifying a Compact JAdES signature.
#[cfg(feature = "verification")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JadesVerificationResult {
    /// Verified protected header.
    pub header: JadesProtectedHeader,
    /// Verified payload bytes.
    pub payload: Vec<u8>,
    /// Raw DER bytes of the matched authorized signing certificate.
    pub signer_cert_der: Vec<u8>,
    /// Lowercase hex SHA-256 digest of `signer_cert_der`.
    pub signer_cert_sha256: String,
}

/// Result of verifying a Compact JAdES signature with full X.509 `x5c` PKI path
/// validation and optional eIDAS qualification evaluation.
#[cfg(feature = "verification")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JadesPathVerificationResult {
    /// Cryptographically verified JAdES header, payload, and leaf certificate.
    pub verified: JadesVerificationResult,
    /// X.509 certificate path validation report for `x5c[0]` (with `x5c[1..]` as intermediates).
    pub certificate_path: CertificatePathReport,
    /// Optional eIDAS qualification report when a [`TrustListPool`] was supplied.
    pub eidas: Option<EidasValidationReport>,
}

/// Strict RFC 4648 §5 Base64url encoder (without `=` padding).
pub fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

/// Strict RFC 4648 §5 Base64url decoder (unpadded).
pub fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    // Reject non-zero trailing pad bits.
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// Parse a Compact JAdES / JWS token (`header.payload.signature`) with bounded limits and
/// RFC 7515 `crit` / `x5t#S256` structural checks (does NOT verify the cryptographic signature).
pub fn parse_compact_jades(compact: &str) -> Result<ParsedCompactJades, TrustError> {
    let trimmed = compact.trim();
    if trimmed.len() > MAX_JADES_BYTES {
        return Err(TrustError::SizeLimit(format!(
            "Compact JAdES input exceeds {MAX_JADES_BYTES} bytes"
        )));
    }
    let mut parts = trimmed.split('.');
    let header_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrustError::CertificateValidation("missing JWS protected header".into()))?;
    let payload_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrustError::CertificateValidation("missing JWS payload".into()))?;
    let sig_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TrustError::CertificateValidation("missing JWS signature".into()))?;
    if parts.next().is_some() {
        return Err(TrustError::CertificateValidation(
            "Compact JAdES must contain exactly 3 dot-separated segments".into(),
        ));
    }

    let header_bytes = decode_base64url(header_b64).ok_or_else(|| {
        TrustError::CertificateValidation("invalid base64url in JWS protected header".into())
    })?;
    let header_value: serde_json::Value = serde_json::from_slice(&header_bytes).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid JAdES protected header JSON: {err}"))
    })?;
    let Some(header_obj) = header_value.as_object() else {
        return Err(TrustError::CertificateValidation(
            "JAdES protected header must be a JSON object".into(),
        ));
    };
    let has_crit_key = header_obj.contains_key("crit");
    let header: JadesProtectedHeader =
        serde_json::from_value(header_value.clone()).map_err(|err| {
            TrustError::CertificateValidation(format!("invalid JAdES protected header JSON: {err}"))
        })?;
    if header.alg.trim().is_empty() || header.alg.eq_ignore_ascii_case("none") {
        return Err(TrustError::CertificateValidation(
            "JAdES header must specify a cryptographic alg (not 'none')".into(),
        ));
    }
    if header.b64 == Some(false) {
        return Err(TrustError::Unsupported(
            "unencoded detached RFC 7797 payloads (b64=false) are not supported".into(),
        ));
    }
    if let Some(ref sig_t) = header.sig_t
        && crate::trust_list::parse_iso8601_utc_unix(sig_t).is_none()
    {
        return Err(TrustError::CertificateValidation(
            "JAdES sigT header is not a valid ISO-8601 timestamp".into(),
        ));
    }
    if let Some(ref sig_pid) = header.sig_pid
        && !sig_pid.is_object()
    {
        return Err(TrustError::CertificateValidation(
            "JAdES sigPId header must be a JSON object".into(),
        ));
    }
    // RFC 7515 §4.1.11: crit must be a non-empty array of unique non-standard extension names,
    // every listed name must be present in the protected header object, and every listed
    // extension must actually be understood and validated by this verifier.
    if has_crit_key {
        if header.crit.is_empty() {
            return Err(TrustError::CertificateValidation(
                "JAdES crit header must not be empty".into(),
            ));
        }
        let mut seen = std::collections::HashSet::with_capacity(header.crit.len());
        for crit_param in &header.crit {
            if !seen.insert(crit_param.as_str()) {
                return Err(TrustError::CertificateValidation(format!(
                    "duplicate JAdES crit header parameter: '{crit_param}'"
                )));
            }
            let is_standard_jose = matches!(
                crit_param.as_str(),
                "alg"
                    | "jku"
                    | "jwk"
                    | "kid"
                    | "x5u"
                    | "x5c"
                    | "x5t"
                    | "x5t#S256"
                    | "typ"
                    | "cty"
                    | "crit"
                    | "enc"
                    | "zip"
                    | "epk"
                    | "apu"
                    | "apv"
                    | "iv"
                    | "tag"
                    | "p2s"
                    | "p2c"
            );
            if is_standard_jose {
                return Err(TrustError::CertificateValidation(format!(
                    "standard JOSE header parameter '{crit_param}' must not appear in crit"
                )));
            }
            let supported = matches!(crit_param.as_str(), "sigT" | "sigPId" | "b64");
            if !supported {
                return Err(TrustError::Unsupported(format!(
                    "unsupported critical JAdES header parameter: '{crit_param}'"
                )));
            }
            if header_obj
                .get(crit_param.as_str())
                .is_none_or(|v| v.is_null())
            {
                return Err(TrustError::CertificateValidation(format!(
                    "JAdES crit header parameter '{crit_param}' is not present in protected header"
                )));
            }
        }
    }

    if header.x5c.len() > MAX_X5C_CERTS {
        return Err(TrustError::SizeLimit(format!(
            "JAdES x5c chain exceeds {MAX_X5C_CERTS} certificates"
        )));
    }
    let mut x5c_ders = Vec::with_capacity(header.x5c.len());
    for (idx, b64) in header.x5c.iter().enumerate() {
        let clean: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der = decode_standard_base64(&clean).ok_or_else(|| {
            TrustError::CertificateValidation(format!("invalid Base64 in JAdES x5c[{idx}]"))
        })?;
        if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
            return Err(TrustError::SizeLimit(format!(
                "JAdES x5c[{idx}] certificate size out of bounds"
            )));
        }
        x5c_ders.push(der);
    }

    // If both x5c and x5t#S256 are present, enforce exact thumbprint binding.
    if let (Some(leaf_der), Some(expected_thumb)) = (x5c_ders.first(), header.x5t_s256.as_deref()) {
        let actual_thumb = encode_base64url(&sha256_bytes(leaf_der));
        if actual_thumb != expected_thumb {
            return Err(TrustError::CertificateValidation(
                "JAdES x5t#S256 thumbprint does not match x5c[0] certificate".into(),
            ));
        }
    }

    let payload = decode_base64url(payload_b64).ok_or_else(|| {
        TrustError::CertificateValidation("invalid base64url in JWS payload".into())
    })?;
    let signature = decode_base64url(sig_b64).ok_or_else(|| {
        TrustError::CertificateValidation("invalid base64url in JWS signature".into())
    })?;

    Ok(ParsedCompactJades {
        header,
        signing_input: format!("{header_b64}.{payload_b64}"),
        payload,
        signature,
        x5c_ders,
    })
}

/// Cryptographically verify a Compact JAdES Baseline B token against an explicit set of
/// authorized signer certificates (for example, pinned EC/LOTL LoTE signer certificates).
#[cfg(feature = "verification")]
pub fn verify_compact_jades(
    compact: &str,
    authorized_signer_ders: &[Vec<u8>],
) -> Result<JadesVerificationResult, TrustError> {
    if authorized_signer_ders.is_empty() {
        return Err(TrustError::CertificateValidation(
            "at least one authorized signer certificate is required to verify Compact JAdES".into(),
        ));
    }

    let parsed = parse_compact_jades(compact)?;

    // Select an authorized signer certificate matching x5c[0] or x5t#S256.
    let signer_cert_der: Vec<u8> = if let Some(leaf) = parsed.x5c_ders.first() {
        if !authorized_signer_ders.iter().any(|auth| auth == leaf) {
            return Err(TrustError::CertificateValidation(
                "JAdES x5c[0] signing certificate is not in the authorized signer set".into(),
            ));
        }
        leaf.clone()
    } else if let Some(thumb) = parsed.header.x5t_s256.as_deref() {
        authorized_signer_ders
            .iter()
            .find(|auth| encode_base64url(&sha256_bytes(auth)) == thumb)
            .cloned()
            .ok_or_else(|| {
                TrustError::CertificateValidation(
                    "no authorized signer certificate matches JAdES x5t#S256 thumbprint".into(),
                )
            })?
    } else if authorized_signer_ders.len() == 1 {
        authorized_signer_ders[0].clone()
    } else {
        return Err(TrustError::CertificateValidation(
            "JAdES header lacks x5c/x5t#S256 to select among multiple authorized signers".into(),
        ));
    };

    verify_parsed_jades_with_cert(parsed, signer_cert_der)
}

/// Cryptographically verify a Compact JAdES Baseline B token using its embedded `x5c`
/// certificate chain and validate `x5c[0]` (with `x5c[1..]` as untrusted intermediates)
/// against an explicit [`CertificateValidator`].
///
/// When `trust_pool` is supplied, also computes an eIDAS [`EidasValidationReport`] for the
/// validated signer certificate and chain.
#[cfg(feature = "verification")]
pub fn verify_compact_jades_with_validator(
    compact: &str,
    validator: &CertificateValidator,
    trust_pool: Option<&TrustListPool>,
    crypto_policy: Option<&CryptoPolicy>,
) -> Result<JadesPathVerificationResult, TrustError> {
    let parsed = parse_compact_jades(compact)?;
    let Some((leaf, intermediates)) = parsed.x5c_ders.split_first() else {
        return Err(TrustError::CertificateValidation(
            "Compact JAdES x5c certificate chain is required for PKI path validation".into(),
        ));
    };
    let leaf_der = leaf.clone();
    let intermediate_ders = intermediates.to_vec();

    let verified = verify_parsed_jades_with_cert(parsed, leaf_der)?;
    let certificate_path = validator.validate_signer(&verified.signer_cert_der, &intermediate_ders);
    if !certificate_path.meets_trust_requirements() {
        let reason = certificate_path
            .reason
            .clone()
            .unwrap_or_else(|| "JAdES x5c certificate chain failed trust validation".into());
        return Err(TrustError::CertificateValidation(reason));
    }

    let eidas = trust_pool.map(|pool| {
        evaluate_eidas_signature_with_algs(
            &SignatureCheck::Match,
            &certificate_path,
            &verified.signer_cert_der,
            None,
            pool,
            crypto_policy,
            &[verified.header.alg.as_str()],
        )
    });

    Ok(JadesPathVerificationResult {
        verified,
        certificate_path,
        eidas,
    })
}

#[cfg(feature = "verification")]
fn verify_parsed_jades_with_cert(
    parsed: ParsedCompactJades,
    signer_cert_der: Vec<u8>,
) -> Result<JadesVerificationResult, TrustError> {
    use certval::{PkiEnvironment, util::verify_signature_message_rust_crypto};
    use x509_cert::{
        Certificate,
        der::{
            Any, Decode,
            asn1::{BitString, ObjectIdentifier},
        },
        spki::AlgorithmIdentifierOwned,
    };

    let cert = Certificate::from_der(&signer_cert_der).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid JAdES signer certificate DER: {err}"))
    })?;
    let spki = cert.tbs_certificate().subject_public_key_info();

    let (alg_id, sig_bytes): (AlgorithmIdentifierOwned, Vec<u8>) = match parsed.header.alg.as_str()
    {
        "RS256" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        "RS384" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        "RS512" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13"),
                parameters: Some(Any::null()),
            },
            parsed.signature.clone(),
        ),
        "PS256" => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.1", 32)?,
            parsed.signature.clone(),
        ),
        "PS384" => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.2", 48)?,
            parsed.signature.clone(),
        ),
        "PS512" => (
            rsassa_pss_alg_id("2.16.840.1.101.3.4.2.3", 64)?,
            parsed.signature.clone(),
        ),
        "ES256" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 32)?,
        ),
        "ES384" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 48)?,
        ),
        "ES512" => (
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4"),
                parameters: None,
            },
            p1363_to_der_ecdsa_sig(&parsed.signature, 66)?,
        ),
        other => {
            return Err(TrustError::Unsupported(format!(
                "unsupported Compact JAdES alg '{other}'"
            )));
        }
    };

    let sig_bits = BitString::from_bytes(&sig_bytes).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid JAdES signature encoding: {err}"))
    })?;
    let env = PkiEnvironment::new();
    verify_signature_message_rust_crypto(
        &env,
        parsed.signing_input.as_bytes(),
        &sig_bits,
        &alg_id,
        spki,
    )
    .map_err(|_| {
        TrustError::CertificateValidation("Compact JAdES cryptographic signature mismatch".into())
    })?;

    Ok(JadesVerificationResult {
        header: parsed.header,
        payload: parsed.payload,
        signer_cert_sha256: sha256_hex(&signer_cert_der),
        signer_cert_der,
    })
}

/// Convert IEEE P1363 fixed-width `(r || s)` ECDSA JWS/COSE signature to ASN.1 DER `Ecdsa-Sig-Value`.
#[cfg(feature = "verification")]
pub(crate) fn p1363_to_der_ecdsa_sig(raw: &[u8], coord_len: usize) -> Result<Vec<u8>, TrustError> {
    if raw.len() != coord_len * 2 {
        return Err(TrustError::CertificateValidation(format!(
            "invalid ECDSA signature length: expected {}, got {}",
            coord_len * 2,
            raw.len()
        )));
    }
    let r = encode_der_unsigned_int(&raw[..coord_len]);
    let s = encode_der_unsigned_int(&raw[coord_len..]);
    let body_len = r.len() + s.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.push(0x30);
    push_der_len(body_len, &mut out);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

#[cfg(feature = "verification")]
fn encode_der_unsigned_int(be: &[u8]) -> Vec<u8> {
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let trimmed = &be[first_nonzero..];
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    push_der_len(len, &mut out);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

#[cfg(feature = "verification")]
fn push_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

#[cfg(feature = "verification")]
pub(crate) fn rsassa_pss_alg_id(
    hash_oid_str: &str,
    salt_len: u8,
) -> Result<x509_cert::spki::AlgorithmIdentifierOwned, TrustError> {
    use x509_cert::der::{Any, Decode, Encode, asn1::ObjectIdentifier};
    let hash_oid = ObjectIdentifier::new(hash_oid_str)
        .map_err(|err| TrustError::CertificateValidation(format!("invalid hash OID: {err}")))?;
    let mgf1_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
    let hash_oid_der = hash_oid
        .to_der()
        .map_err(|err| TrustError::CertificateValidation(format!("encode hash OID: {err}")))?;
    let mgf1_oid_der = mgf1_oid
        .to_der()
        .map_err(|err| TrustError::CertificateValidation(format!("encode mgf1 OID: {err}")))?;

    // hashAlgorithm AlgorithmIdentifier = SEQUENCE { hashOid, NULL }
    let mut hash_alg_body = hash_oid_der;
    hash_alg_body.extend_from_slice(&[0x05, 0x00]);
    let mut hash_alg = vec![0x30];
    push_der_len(hash_alg_body.len(), &mut hash_alg);
    hash_alg.extend_from_slice(&hash_alg_body);

    // [0] EXPLICIT hashAlgorithm
    let mut ctx0 = vec![0xA0];
    push_der_len(hash_alg.len(), &mut ctx0);
    ctx0.extend_from_slice(&hash_alg);

    // maskGenAlgorithm = SEQUENCE { id-mgf1, hashAlgorithm }
    let mut mgf1_body = mgf1_oid_der;
    mgf1_body.extend_from_slice(&hash_alg);
    let mut mgf1_alg = vec![0x30];
    push_der_len(mgf1_body.len(), &mut mgf1_alg);
    mgf1_alg.extend_from_slice(&mgf1_body);

    // [1] EXPLICIT maskGenAlgorithm
    let mut ctx1 = vec![0xA1];
    push_der_len(mgf1_alg.len(), &mut ctx1);
    ctx1.extend_from_slice(&mgf1_alg);

    // [2] EXPLICIT saltLength INTEGER
    let ctx2 = vec![0xA2, 0x03, 0x02, 0x01, salt_len];

    let mut params_body = Vec::new();
    params_body.extend_from_slice(&ctx0);
    params_body.extend_from_slice(&ctx1);
    params_body.extend_from_slice(&ctx2);
    let mut params_seq = vec![0x30];
    push_der_len(params_body.len(), &mut params_seq);
    params_seq.extend_from_slice(&params_body);

    let params = Any::from_der(&params_seq)
        .map_err(|err| TrustError::CertificateValidation(format!("PSS params decode: {err}")))?;

    Ok(x509_cert::spki::AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
        parameters: Some(params),
    })
}

/// Supported JWS / Compact JAdES signature algorithms (`RFC 7518` / `ETSI TS 119 182-1`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum JadesAlgorithm {
    /// RSASSA-PKCS1-v1_5 using SHA-256 (`RS256`).
    Rs256,
    /// RSASSA-PKCS1-v1_5 using SHA-384 (`RS384`).
    Rs384,
    /// RSASSA-PKCS1-v1_5 using SHA-512 (`RS512`).
    Rs512,
    /// RSASSA-PSS using SHA-256 and MGF1-SHA256 (`PS256`).
    Ps256,
    /// RSASSA-PSS using SHA-384 and MGF1-SHA384 (`PS384`).
    Ps384,
    /// RSASSA-PSS using SHA-512 and MGF1-SHA512 (`PS512`).
    Ps512,
    /// ECDSA using P-256 and SHA-256 (`ES256`).
    Es256,
    /// ECDSA using P-384 and SHA-384 (`ES384`).
    Es384,
    /// ECDSA using P-521 and SHA-512 (`ES512`).
    Es512,
    /// ML-DSA-44 (`FIPS 204`).
    MlDsa44,
    /// ML-DSA-65 (`FIPS 204`).
    MlDsa65,
    /// ML-DSA-87 (`FIPS 204`).
    MlDsa87,
    /// SLH-DSA-SHA2-128f (`FIPS 205`).
    SlhDsaSha2_128f,
    /// SLH-DSA-SHAKE-128f (`FIPS 205`).
    SlhDsaShake128f,
    /// SLH-DSA-SHA2-256f (`FIPS 205`).
    SlhDsaSha2_256f,
    /// SLH-DSA-SHAKE-256f (`FIPS 205`).
    SlhDsaShake256f,
}

/// Returns `true` when `alg` names a supported FIPS 204/205 post-quantum JAdES algorithm.
pub fn is_pqc_jades_alg(alg: &str) -> bool {
    matches!(
        alg,
        "ML-DSA-44"
            | "ML-DSA-65"
            | "ML-DSA-87"
            | "SLH-DSA-SHA2-128f"
            | "SLH-DSA-SHAKE-128f"
            | "SLH-DSA-SHA2-256f"
            | "SLH-DSA-SHAKE-256f"
    )
}

impl JadesAlgorithm {
    /// Return the standard RFC 7518 / PQC `alg` header string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::SlhDsaSha2_256f => "SLH-DSA-SHA2-256f",
            Self::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// Parse a standard RFC 7518 / PQC `alg` header string.
    pub fn from_alg_str(alg: &str) -> Option<Self> {
        match alg {
            "RS256" => Some(Self::Rs256),
            "RS384" => Some(Self::Rs384),
            "RS512" => Some(Self::Rs512),
            "PS256" => Some(Self::Ps256),
            "PS384" => Some(Self::Ps384),
            "PS512" => Some(Self::Ps512),
            "ES256" => Some(Self::Es256),
            "ES384" => Some(Self::Es384),
            "ES512" => Some(Self::Es512),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            "SLH-DSA-SHA2-128f" => Some(Self::SlhDsaSha2_128f),
            "SLH-DSA-SHAKE-128f" => Some(Self::SlhDsaShake128f),
            "SLH-DSA-SHA2-256f" => Some(Self::SlhDsaSha2_256f),
            "SLH-DSA-SHAKE-256f" => Some(Self::SlhDsaShake256f),
            _ => None,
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
    /// algorithms, or `None` for RSA / PQC algorithms.
    pub const fn ecdsa_coord_len(self) -> Option<usize> {
        match self {
            Self::Es256 => Some(32),
            Self::Es384 => Some(48),
            Self::Es512 => Some(66),
            _ => None,
        }
    }
}

/// Options controlling Sans-IO Compact JAdES Baseline B (`ETSI TS 119 182-1`) generation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JadesSignOptions {
    /// JWS `alg` parameter.
    pub algorithm: JadesAlgorithm,
    /// Optional `typ` header (defaults to `Some("JAdES")`).
    pub typ: Option<String>,
    /// Optional `cty` content type header (e.g., `Some("application/json")`).
    pub cty: Option<String>,
    /// Optional `kid` key identifier.
    pub kid: Option<String>,
    /// Optional signing time in UTC Unix seconds encoded as ISO-8601 `sigT` (automatically
    /// listed in `crit` per `ETSI TS 119 182-1` §5.2.1).
    pub signing_time_unix: Option<u64>,
    /// Embed the signer leaf and intermediate chain in `x5c` (default: `true`).
    pub embed_x5c: bool,
    /// Embed the Base64url SHA-256 thumbprint of the signer leaf certificate in `x5t#S256`
    /// (default: `true`, recommended by JAdES Baseline B).
    pub embed_x5t_s256: bool,
    /// Optional JAdES `sigPId` JSON value (automatically listed in `crit` when set).
    pub sig_pid: Option<serde_json::Value>,
    /// Optional extra `crit` parameter names (must be understood by JAdES verifiers).
    pub extra_crit: Vec<String>,
}

impl JadesSignOptions {
    /// Create default Compact JAdES Baseline B signing options for the given algorithm.
    pub fn new(algorithm: JadesAlgorithm) -> Self {
        Self {
            algorithm,
            typ: Some("JAdES".into()),
            cty: None,
            kid: None,
            signing_time_unix: None,
            embed_x5c: true,
            embed_x5t_s256: true,
            sig_pid: None,
            extra_crit: Vec::new(),
        }
    }
}

/// Prepared two-phase Compact JAdES Baseline B signing state (Sans-IO).
///
/// Pass [`PreparedCompactJades::signing_input_bytes`] to an external signer (Cloud KMS,
/// HSM/PKCS#11, CSC API, WebCrypto) and assemble the Compact JWS string via
/// [`PreparedCompactJades::finalize`] (or [`PreparedCompactJades::finalize_der_ecdsa`] when
/// the external ECDSA signer returns ASN.1 DER `Ecdsa-Sig-Value`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCompactJades {
    header: JadesProtectedHeader,
    algorithm: JadesAlgorithm,
    signing_input: String,
}

impl PreparedCompactJades {
    /// Return the ASCII JWS signing input (`<base64url(header)>.<base64url(payload)>`).
    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }

    /// Return the exact UTF-8/ASCII bytes that the signing key must sign.
    pub fn signing_input_bytes(&self) -> &[u8] {
        self.signing_input.as_bytes()
    }

    /// Return the constructed protected header.
    pub fn protected_header(&self) -> &JadesProtectedHeader {
        &self.header
    }

    /// Return the configured JAdES signature algorithm.
    pub const fn algorithm(&self) -> JadesAlgorithm {
        self.algorithm
    }

    /// Assemble the final Compact JAdES string (`<header>.<payload>.<signature>`) from raw
    /// JWS signature bytes (IEEE P1363 `(r || s)` for `ES256`/`ES384`/`ES512`; raw octet
    /// string for `RS*`/`PS*`).
    pub fn finalize(self, raw_signature: &[u8]) -> Result<String, TrustError> {
        if raw_signature.is_empty() {
            return Err(TrustError::CertificateValidation(
                "JAdES signature bytes must not be empty".into(),
            ));
        }
        if let Some(coord_len) = self.algorithm.ecdsa_coord_len()
            && raw_signature.len() != coord_len * 2
        {
            return Err(TrustError::CertificateValidation(format!(
                "invalid {} signature length: expected {} bytes (IEEE P1363 r||s), got {}",
                self.algorithm.as_str(),
                coord_len * 2,
                raw_signature.len()
            )));
        }
        let sig_b64 = encode_base64url(raw_signature);
        let compact = format!("{}.{sig_b64}", self.signing_input);
        if compact.len() > MAX_JADES_BYTES {
            return Err(TrustError::SizeLimit(format!(
                "Compact JAdES output exceeds {MAX_JADES_BYTES} bytes"
            )));
        }
        Ok(compact)
    }

    /// Convenience finalizer for external ECDSA signers (KMS / PKCS#11 / OpenSSL) that return
    /// ASN.1 DER `Ecdsa-Sig-Value` instead of RFC 7518 IEEE P1363 `(r || s)` bytes.
    pub fn finalize_der_ecdsa(self, der_signature: &[u8]) -> Result<String, TrustError> {
        let Some(coord_len) = self.algorithm.ecdsa_coord_len() else {
            return Err(TrustError::Unsupported(format!(
                "finalize_der_ecdsa is only valid for ECDSA algorithms, not {}",
                self.algorithm.as_str()
            )));
        };
        let p1363 = der_ecdsa_sig_to_p1363(der_signature, coord_len)?;
        self.finalize(&p1363)
    }
}

/// Prepare a two-phase Compact JAdES Baseline B token without invoking any signing key.
pub fn prepare_compact_jades(
    payload: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &JadesSignOptions,
) -> Result<PreparedCompactJades, TrustError> {
    if payload.is_empty() {
        return Err(TrustError::CertificateValidation(
            "JAdES payload must not be empty".into(),
        ));
    }
    if signer_cert_der.is_empty() || signer_cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(TrustError::SizeLimit(
            "JAdES signer certificate DER size out of bounds".into(),
        ));
    }
    if !options.embed_x5c && !options.embed_x5t_s256 {
        return Err(TrustError::CertificateValidation(
            "JAdES Baseline B requires at least one of embed_x5c or embed_x5t_s256".into(),
        ));
    }

    let mut x5c = Vec::new();
    if options.embed_x5c {
        let mut chain_total = 1usize;
        x5c.push(base64_encode(signer_cert_der));
        for extra in chain_certs_der {
            if extra.as_slice() == signer_cert_der {
                continue;
            }
            if extra.is_empty() || extra.len() > MAX_CERT_DER_BYTES {
                return Err(TrustError::SizeLimit(
                    "JAdES intermediate certificate DER size out of bounds".into(),
                ));
            }
            chain_total += 1;
            if chain_total > MAX_X5C_CERTS {
                return Err(TrustError::SizeLimit(format!(
                    "JAdES x5c chain exceeds {MAX_X5C_CERTS} certificates"
                )));
            }
            x5c.push(base64_encode(extra));
        }
    }

    let x5t_s256 = options
        .embed_x5t_s256
        .then(|| encode_base64url(&sha256_bytes(signer_cert_der)));

    let sig_t = options
        .signing_time_unix
        .map(format_unix_iso8601_utc)
        .transpose()?;

    let mut crit: Vec<String> = Vec::new();
    if sig_t.is_some() {
        crit.push("sigT".into());
    }
    if options.sig_pid.is_some() {
        crit.push("sigPId".into());
    }
    for extra in &options.extra_crit {
        if !extra.is_empty() && !crit.iter().any(|c| c == extra) {
            crit.push(extra.clone());
        }
    }

    let header = JadesProtectedHeader {
        alg: options.algorithm.as_str().to_owned(),
        typ: options.typ.clone(),
        cty: options.cty.clone(),
        kid: options.kid.clone(),
        x5c,
        x5t_s256,
        sig_t,
        crit,
        sig_pid: options.sig_pid.clone(),
        b64: None,
    };

    let header_json = serde_json::to_vec(&header).map_err(|err| {
        TrustError::CertificateValidation(format!("failed to serialize JAdES header JSON: {err}"))
    })?;
    let protected_header_b64 = encode_base64url(&header_json);
    let payload_b64 = encode_base64url(payload);
    let signing_input = format!("{protected_header_b64}.{payload_b64}");
    if signing_input.len() > MAX_JADES_BYTES {
        return Err(TrustError::SizeLimit(format!(
            "Compact JAdES signing input exceeds {MAX_JADES_BYTES} bytes"
        )));
    }

    Ok(PreparedCompactJades {
        header,
        algorithm: options.algorithm,
        signing_input,
    })
}

/// Synchronously sign a Compact JAdES Baseline B token using a Sans-IO signer closure
/// (`sign_fn` receives `signing_input_bytes` and returns raw JWS signature bytes).
pub fn sign_compact_jades_with<F>(
    payload: &[u8],
    signer_cert_der: &[u8],
    chain_certs_der: &[Vec<u8>],
    options: &JadesSignOptions,
    sign_fn: F,
) -> Result<String, TrustError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, TrustError>,
{
    let prepared = prepare_compact_jades(payload, signer_cert_der, chain_certs_der, options)?;
    let sig = sign_fn(prepared.signing_input_bytes())?;
    prepared.finalize(&sig)
}

/// Convert an ASN.1 DER-encoded ECDSA signature (`SEQUENCE { r INTEGER, s INTEGER }`) into
/// fixed-width IEEE P1363 `(r || s)` format required by RFC 7518 (JWS / JAdES) and RFC 9053
/// (COSE_Sign1 / C2PA).
///
/// Typical `coord_len` values: `32` (`ES256` / P-256), `48` (`ES384` / P-384), `66` (`ES512` / P-521).
pub fn der_ecdsa_sig_to_p1363(der: &[u8], coord_len: usize) -> Result<Vec<u8>, TrustError> {
    if coord_len == 0 || coord_len > 128 {
        return Err(TrustError::CertificateValidation(
            "invalid ECDSA coordinate length".into(),
        ));
    }
    let Some((0x30, body, trailing)) = read_tlv(der) else {
        return Err(TrustError::CertificateValidation(
            "invalid DER ECDSA signature: expected ASN.1 SEQUENCE".into(),
        ));
    };
    if !trailing.is_empty() {
        return Err(TrustError::CertificateValidation(
            "trailing bytes after DER ECDSA signature SEQUENCE".into(),
        ));
    }
    let Some((0x02, r_raw, rest)) = read_tlv(body) else {
        return Err(TrustError::CertificateValidation(
            "invalid DER ECDSA signature: missing INTEGER r".into(),
        ));
    };
    let Some((0x02, s_raw, end)) = read_tlv(rest) else {
        return Err(TrustError::CertificateValidation(
            "invalid DER ECDSA signature: missing INTEGER s".into(),
        ));
    };
    if !end.is_empty() {
        return Err(TrustError::CertificateValidation(
            "trailing elements inside DER ECDSA signature SEQUENCE".into(),
        ));
    }

    let mut out = vec![0u8; coord_len * 2];
    copy_der_uint_padded(r_raw, &mut out[..coord_len])?;
    copy_der_uint_padded(s_raw, &mut out[coord_len..])?;
    Ok(out)
}

fn copy_der_uint_padded(raw: &[u8], dest: &mut [u8]) -> Result<(), TrustError> {
    if raw.is_empty() {
        return Err(TrustError::CertificateValidation(
            "DER ECDSA integer is empty".into(),
        ));
    }
    if (raw[0] & 0x80) != 0 {
        return Err(TrustError::CertificateValidation(
            "DER ECDSA integer must be non-negative".into(),
        ));
    }
    let stripped = if raw[0] == 0x00 {
        if raw.len() == 1 {
            return Err(TrustError::CertificateValidation(
                "DER ECDSA integer must be positive".into(),
            ));
        }
        &raw[1..]
    } else {
        raw
    };
    if stripped.len() > dest.len() {
        return Err(TrustError::CertificateValidation(format!(
            "DER ECDSA integer length {} exceeds coordinate size {}",
            stripped.len(),
            dest.len()
        )));
    }
    if stripped.iter().all(|&b| b == 0) {
        return Err(TrustError::CertificateValidation(
            "DER ECDSA integer must be non-zero".into(),
        ));
    }
    let offset = dest.len() - stripped.len();
    dest[offset..].copy_from_slice(stripped);
    Ok(())
}

pub(crate) fn format_unix_iso8601_utc(unix_secs: u64) -> Result<String, TrustError> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    if !(0..=9999).contains(&year) {
        return Err(TrustError::CertificateValidation(
            "signing_time_unix is out of ISO-8601 range".into(),
        ));
    }
    Ok(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_roundtrip_and_strict_rejection() {
        let data = b"{\"alg\":\"ES256\",\"typ\":\"JAdES\"}";
        let enc = encode_base64url(data);
        assert!(!enc.contains('='));
        assert_eq!(decode_base64url(&enc).as_deref(), Some(data.as_slice()));
        assert!(decode_base64url("abc=").is_none());
        assert!(decode_base64url("a").is_none());
    }

    #[test]
    fn parses_compact_jades_and_rejects_unknown_crit_or_alg_none() {
        let hdr = encode_base64url(
            br#"{"alg":"ES256","typ":"JAdES","sigT":"2026-06-01T00:00:00Z","crit":["sigT"]}"#,
        );
        let pay = encode_base64url(br#"{"hello":"lote"}"#);
        let sig = encode_base64url(&[0x11u8; 64]);
        let parsed = parse_compact_jades(&format!("{hdr}.{pay}.{sig}")).expect("parse jades");
        assert_eq!(parsed.header.alg, "ES256");
        assert_eq!(parsed.header.sig_t.as_deref(), Some("2026-06-01T00:00:00Z"));
        assert_eq!(parsed.payload, br#"{"hello":"lote"}"#);

        // Unknown critical header must be rejected.
        let bad_crit = encode_base64url(br#"{"alg":"ES256","crit":["unknownExt"]}"#);
        assert!(parse_compact_jades(&format!("{bad_crit}.{pay}.{sig}")).is_err());

        // alg: "none" must be rejected.
        let none_hdr = encode_base64url(br#"{"alg":"none"}"#);
        assert!(parse_compact_jades(&format!("{none_hdr}.{pay}.{sig}")).is_err());
    }

    #[test]
    fn enforces_strict_rfc7515_crit_header_rules() {
        let pay = encode_base64url(br#"{"ok":true}"#);
        let sig = encode_base64url(&[0x22u8; 64]);
        let make = |hdr: &[u8]| format!("{}.{pay}.{sig}", encode_base64url(hdr));

        // Empty crit array must be rejected.
        assert!(parse_compact_jades(&make(br#"{"alg":"ES256","crit":[]}"#)).is_err());

        // Duplicate crit entries must be rejected.
        assert!(
            parse_compact_jades(&make(
                br#"{"alg":"ES256","sigT":"2026-06-01T00:00:00Z","crit":["sigT","sigT"]}"#
            ))
            .is_err()
        );

        // Standard RFC 7515 headers must not appear in crit.
        for std_hdr in [
            br#"{"alg":"ES256","cty":"application/json","crit":["cty"]}"#.as_slice(),
            br#"{"alg":"ES256","typ":"JAdES","crit":["typ"]}"#.as_slice(),
            br#"{"alg":"ES256","kid":"k1","crit":["kid"]}"#.as_slice(),
            br#"{"alg":"ES256","crit":["alg"]}"#.as_slice(),
            br#"{"alg":"ES256","crit":["crit"]}"#.as_slice(),
        ] {
            assert!(parse_compact_jades(&make(std_hdr)).is_err());
        }

        // Unparsed/unvalidated extensions must be rejected in crit.
        for unparsed in [
            br#"{"alg":"ES256","x5t#o":{},"crit":["x5t#o"]}"#.as_slice(),
            br#"{"alg":"ES256","sigX5ts":[],"crit":["sigX5ts"]}"#.as_slice(),
            br#"{"alg":"ES256","srCms":[],"crit":["srCms"]}"#.as_slice(),
            br#"{"alg":"ES256","iat":12345,"crit":["iat"]}"#.as_slice(),
        ] {
            assert!(parse_compact_jades(&make(unparsed)).is_err());
        }

        // crit referencing a parameter absent (or null) in protected header must be rejected.
        assert!(parse_compact_jades(&make(br#"{"alg":"ES256","crit":["sigT"]}"#)).is_err());
        assert!(
            parse_compact_jades(&make(br#"{"alg":"ES256","sigT":null,"crit":["sigT"]}"#)).is_err()
        );

        // Malformed sigT or non-object sigPId must be rejected.
        assert!(
            parse_compact_jades(&make(
                br#"{"alg":"ES256","sigT":"not-a-timestamp","crit":["sigT"]}"#
            ))
            .is_err()
        );
        assert!(
            parse_compact_jades(&make(
                br#"{"alg":"ES256","sigPId":"not-obj","crit":["sigPId"]}"#
            ))
            .is_err()
        );

        // Valid crit with all actually parsed & validated extensions succeeds.
        let valid = parse_compact_jades(&make(
            br#"{"alg":"ES256","sigT":"2026-06-01T00:00:00Z","sigPId":{"id":"urn:example:pol"},"b64":true,"crit":["sigT","sigPId","b64"]}"#,
        ))
        .expect("valid crit");
        assert_eq!(valid.header.crit, vec!["sigT", "sigPId", "b64"]);
    }

    #[test]
    fn prepares_and_finalizes_compact_jades_and_converts_der_ecdsa() {
        let mut opts = JadesSignOptions::new(JadesAlgorithm::Es256);
        opts.cty = Some("application/json".into());
        opts.signing_time_unix = Some(1_780_272_000); // 2026-06-01T00:00:00Z

        let prepared = prepare_compact_jades(br#"{"lote":true}"#, b"fake-cert-der", &[], &opts)
            .expect("prepare");
        assert_eq!(
            prepared.protected_header().sig_t.as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        assert_eq!(prepared.protected_header().crit, vec!["sigT"]);

        // Wrong P1363 length rejected.
        assert!(prepared.clone().finalize(&[0x11u8; 32]).is_err());

        // DER ECDSA conversion round-trip.
        let mut p1363 = [0u8; 64];
        p1363[0] = 0x80; // needs leading 0x00 in DER
        p1363[31] = 0x01;
        p1363[63] = 0x02; // short integer in DER
        let der_sig = {
            // SEQUENCE { INTEGER (0x00, 0x80, ... 0x01), INTEGER (0x02) }
            let mut r = vec![0x02, 33, 0x00];
            r.extend_from_slice(&p1363[..32]);
            let s = vec![0x02, 1, 0x02];
            let mut seq = vec![0x30, (r.len() + s.len()) as u8];
            seq.extend_from_slice(&r);
            seq.extend_from_slice(&s);
            seq
        };
        assert_eq!(
            der_ecdsa_sig_to_p1363(&der_sig, 32).expect("der to p1363"),
            p1363.to_vec()
        );

        let compact = prepared
            .finalize_der_ecdsa(&der_sig)
            .expect("finalize der ecdsa");
        let parsed = parse_compact_jades(&compact).expect("parse built jades");
        assert_eq!(parsed.signature, p1363.to_vec());
        assert_eq!(parsed.payload, br#"{"lote":true}"#);
        assert_eq!(parsed.x5c_ders, vec![b"fake-cert-der".to_vec()]);
    }
}
