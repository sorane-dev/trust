// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO Compact JAdES Baseline B (`ETSI TS 119 182-1` / RFC 7515) parser and verifier.
//!
//! Used to authenticate JSON Lists of Trusted Entities (`ETSI TS 119 602` LoTE) and
//! other JSON Advanced Electronic Signatures without adding external JWS/JOSE crates.

use serde::{Deserialize, Serialize};

use crate::{
    error::TrustError,
    hash::{decode_standard_base64, sha256_bytes},
    x509::MAX_CERT_DER_BYTES,
};

#[cfg(feature = "verification")]
use crate::{
    eidas::{CryptoPolicy, EidasValidationReport, evaluate_eidas_signature},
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
    let header: JadesProtectedHeader = serde_json::from_slice(&header_bytes).map_err(|err| {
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
    // RFC 7515 §4.1.11: reject any critical header parameter not understood by this verifier.
    for crit_param in &header.crit {
        let supported = matches!(
            crit_param.as_str(),
            "sigT" | "sigPId" | "x5t#o" | "sigX5ts" | "srCms" | "iat" | "cty" | "b64"
        );
        if !supported {
            return Err(TrustError::Unsupported(format!(
                "unsupported critical JAdES header parameter: '{crit_param}'"
            )));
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
        evaluate_eidas_signature(
            &SignatureCheck::Match,
            &certificate_path,
            &verified.signer_cert_der,
            None,
            pool,
            crypto_policy,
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
}
