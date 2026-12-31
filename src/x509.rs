// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-dependency, bounded pure-Rust X.509 DER/ASN.1 certificate metadata reader.
//!
//! Extracts display metadata only (subject, issuer, Japanese CA hint, serial number,
//! validity period, and signature algorithm). Does **not** perform cryptographic
//! signature verification or trust-chain validation.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// Parsed metadata summary of an embedded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X509CertSummary {
    /// Certificate serial number as colon-separated uppercase hex.
    pub serial_number: Option<String>,
    /// Formatted Subject Distinguished Name (e.g., `CN=..., O=..., C=JP`).
    pub subject: Option<String>,
    /// Subject Common Name (`CN`).
    pub subject_cn: Option<String>,
    /// Subject Organization (`O`).
    pub subject_org: Option<String>,
    /// Formatted Issuer Distinguished Name.
    pub issuer: Option<String>,
    /// Issuer Common Name (`CN`).
    pub issuer_cn: Option<String>,
    /// Issuer Organization (`O`).
    pub issuer_org: Option<String>,
    /// Recognized Japanese public / government CA label, if matched.
    pub authority_hint: Option<String>,
    /// Validity start timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_before: Option<String>,
    /// Validity end timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub not_after: Option<String>,
    /// Certificate signature algorithm name or dotted OID.
    pub signature_algorithm: Option<String>,
}

/// Maximum decoded DER certificate size accepted (64 KiB).
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;

/// Parse Base64-encoded X.509 DER bytes (ignoring ASCII whitespace) into [`X509CertSummary`].
///
/// Returns `None` on invalid Base64, oversized input, or malformed ASN.1 DER structure.
pub fn parse_x509_base64(raw_b64: &str) -> Option<X509CertSummary> {
    let der = decode_base64_bounded(raw_b64, MAX_CERT_DER_BYTES)?;
    parse_x509_der(&der)
}

/// Parse raw X.509 v1/v2/v3 DER certificate bytes into [`X509CertSummary`].
///
/// Returns `None` on oversized input or malformed ASN.1 DER structure.
pub fn parse_x509_der(der: &[u8]) -> Option<X509CertSummary> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return None;
    }
    let (cert_tag, cert_val, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional explicit [0] version
    if let Some((tag, _, rest)) = read_tlv(tbs)
        && tag == 0xA0
    {
        tbs = rest;
    }

    // serialNumber INTEGER
    let (serial_tag, serial_val, rest) = read_tlv(tbs)?;
    if serial_tag != 0x02 {
        return None;
    }
    let serial_number = format_serial_hex(serial_val);
    tbs = rest;

    // signature AlgorithmIdentifier SEQUENCE
    let (sig_tag, sig_val, rest) = read_tlv(tbs)?;
    if sig_tag != 0x30 {
        return None;
    }
    let signature_algorithm = parse_algorithm_identifier(sig_val);
    tbs = rest;

    // issuer Name SEQUENCE
    let (issuer_tag, issuer_val, rest) = read_tlv(tbs)?;
    if issuer_tag != 0x30 {
        return None;
    }
    let issuer_name = parse_name(issuer_val)?;
    tbs = rest;

    // validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, rest) = read_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_val, after_nb) = read_tlv(val_body)?;
    let (na_tag, na_val, _) = read_tlv(after_nb)?;
    let not_before = parse_time(nb_tag, nb_val);
    let not_after = parse_time(na_tag, na_val);
    tbs = rest;

    // subject Name SEQUENCE
    let (subj_tag, subj_val, _) = read_tlv(tbs)?;
    if subj_tag != 0x30 {
        return None;
    }
    let subject_name = parse_name(subj_val)?;

    let authority_hint =
        detect_japanese_authority_hint(issuer_name.dn.as_deref(), subject_name.dn.as_deref());

    Some(X509CertSummary {
        serial_number,
        subject: subject_name.dn,
        subject_cn: subject_name.cn,
        subject_org: subject_name.org,
        issuer: issuer_name.dn,
        issuer_cn: issuer_name.cn,
        issuer_org: issuer_name.org,
        authority_hint,
        not_before,
        not_after,
        signature_algorithm,
    })
}

/// Infer a human-readable Japanese government / public CA label from DN strings.
pub fn detect_japanese_authority_hint(
    issuer: Option<&str>,
    subject: Option<&str>,
) -> Option<String> {
    let combined = format!("{} {}", issuer.unwrap_or(""), subject.unwrap_or(""));
    let lower = combined.to_ascii_lowercase();

    if lower.contains("jpki")
        || lower.contains("japanese public key infrastructure")
        || lower.contains("japan agency for local authority information systems")
        || combined.contains("地方公共団体情報システム機構")
    {
        return Some("公的個人認証サービス (JPKI)".to_owned());
    }
    if lower.contains("commercial registration")
        || lower.contains("legal affairs bureau")
        || lower.contains("ministry of justice")
        || combined.contains("商業登記")
        || combined.contains("法務局")
    {
        return Some("法務省 登記官 / 商業登記認証局".to_owned());
    }
    if lower.contains("lgpki")
        || lower.contains("local government public key infrastructure")
        || combined.contains("総合行政ネットワーク")
    {
        return Some("地方公共団体組織認証基盤 (LGPKI)".to_owned());
    }
    if lower.contains("gpki")
        || lower.contains("government public key infrastructure")
        || lower.contains("japanese government root ca")
        || lower.contains("officialstatus sub ca")
        || lower.contains("organization sub ca")
        || lower.contains("ntrjp-8000012010038")
        || lower.contains("applicationca")
        || lower.contains("bridgeca")
        || combined.contains("政府認証基盤")
    {
        return Some("政府認証基盤 (GPKI)".to_owned());
    }
    if lower.contains("national tax agency") || combined.contains("国税庁") {
        return Some("国税庁認証局 (e-Tax)".to_owned());
    }
    if lower.contains("japan pension service") || combined.contains("日本年金機構") {
        return Some("日本年金機構".to_owned());
    }
    if lower.contains("notary") || combined.contains("公証人") {
        return Some("電子公証認証局".to_owned());
    }
    None
}

struct ParsedName {
    dn: Option<String>,
    cn: Option<String>,
    org: Option<String>,
}

fn parse_name(mut body: &[u8]) -> Option<ParsedName> {
    let mut parts = Vec::new();
    let mut cn = None;
    let mut org = None;

    while !body.is_empty() {
        let (set_tag, mut set_body, next_set) = read_tlv(body)?;
        if set_tag != 0x31 {
            return None;
        }
        body = next_set;

        while !set_body.is_empty() {
            let (seq_tag, seq_body, next_attr) = read_tlv(set_body)?;
            if seq_tag != 0x30 {
                return None;
            }
            set_body = next_attr;

            let (oid_tag, oid_val, after_oid) = read_tlv(seq_body)?;
            if oid_tag != 0x06 {
                return None;
            }
            let (val_tag, val_bytes, _) = read_tlv(after_oid)?;
            let oid = decode_oid(oid_val)?;
            let label = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.5" => "serialNumber",
                "2.5.4.9" => "street",
                "2.5.4.97" => "organizationIdentifier",
                "1.2.840.113549.1.9.1" => "emailAddress",
                other => other,
            };
            let value = decode_asn1_string(val_tag, val_bytes)?;
            if cn.is_none() && oid == "2.5.4.3" {
                cn = Some(value.clone());
            }
            if org.is_none() && oid == "2.5.4.10" {
                org = Some(value.clone());
            }
            parts.push(format!("{label}={value}"));
        }
    }

    let dn = (!parts.is_empty()).then(|| parts.join(", "));
    Some(ParsedName { dn, cn, org })
}

/// Map a known X.509 signature or public-key algorithm OID to its standard name.
///
/// Includes classical RSA/ECDSA/EdDSA OIDs (including FIPS 202 / RFC 9688 SHA-3
/// and RFC 8692 SHAKE variants) as well as post-quantum algorithms
/// standardized in FIPS 203 (RFC 9935 ML-KEM), FIPS 204 (RFC 9881 ML-DSA),
/// FIPS 205 (RFC 9909 SLH-DSA), and RFC 10073 (Composite ML-DSA).
pub fn algorithm_oid_name(oid: &str) -> Option<&'static str> {
    let name = match oid {
        // Classical RSA / ECDSA / EdDSA
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "ecPublicKey",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        // FIPS 202 / RFC 9688 / RFC 8692: SHA-3 & SHAKE signature algorithms
        "2.16.840.1.101.3.4.3.9" => "ecdsa-with-SHA3-224",
        "2.16.840.1.101.3.4.3.10" => "ecdsa-with-SHA3-256",
        "2.16.840.1.101.3.4.3.11" => "ecdsa-with-SHA3-384",
        "2.16.840.1.101.3.4.3.12" => "ecdsa-with-SHA3-512",
        "2.16.840.1.101.3.4.3.13" => "rsassa-pkcs1-v1_5-with-SHA3-224",
        "2.16.840.1.101.3.4.3.14" => "rsassa-pkcs1-v1_5-with-SHA3-256",
        "2.16.840.1.101.3.4.3.15" => "rsassa-pkcs1-v1_5-with-SHA3-384",
        "2.16.840.1.101.3.4.3.16" => "rsassa-pkcs1-v1_5-with-SHA3-512",
        "1.3.6.1.5.5.7.6.30" => "RSASSA-PSS-SHAKE128",
        "1.3.6.1.5.5.7.6.31" => "RSASSA-PSS-SHAKE256",
        "1.3.6.1.5.5.7.6.32" => "ecdsa-with-SHAKE128",
        "1.3.6.1.5.5.7.6.33" => "ecdsa-with-SHAKE256",
        // FIPS 204 / RFC 9881: ML-DSA & HashML-DSA
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.3.32" => "HashML-DSA-44-with-SHA512",
        "2.16.840.1.101.3.4.3.33" => "HashML-DSA-65-with-SHA512",
        "2.16.840.1.101.3.4.3.34" => "HashML-DSA-87-with-SHA512",
        // FIPS 205 / RFC 9909: SLH-DSA & HashSLH-DSA
        "2.16.840.1.101.3.4.3.20" => "SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.21" => "SLH-DSA-SHA2-128f",
        "2.16.840.1.101.3.4.3.22" => "SLH-DSA-SHA2-192s",
        "2.16.840.1.101.3.4.3.23" => "SLH-DSA-SHA2-192f",
        "2.16.840.1.101.3.4.3.24" => "SLH-DSA-SHA2-256s",
        "2.16.840.1.101.3.4.3.25" => "SLH-DSA-SHA2-256f",
        "2.16.840.1.101.3.4.3.26" => "SLH-DSA-SHAKE-128s",
        "2.16.840.1.101.3.4.3.27" => "SLH-DSA-SHAKE-128f",
        "2.16.840.1.101.3.4.3.28" => "SLH-DSA-SHAKE-192s",
        "2.16.840.1.101.3.4.3.29" => "SLH-DSA-SHAKE-192f",
        "2.16.840.1.101.3.4.3.30" => "SLH-DSA-SHAKE-256s",
        "2.16.840.1.101.3.4.3.31" => "SLH-DSA-SHAKE-256f",
        "2.16.840.1.101.3.4.3.35" => "HashSLH-DSA-SHA2-128s-with-SHA256",
        "2.16.840.1.101.3.4.3.36" => "HashSLH-DSA-SHA2-128f-with-SHA256",
        "2.16.840.1.101.3.4.3.37" => "HashSLH-DSA-SHA2-192s-with-SHA512",
        "2.16.840.1.101.3.4.3.38" => "HashSLH-DSA-SHA2-192f-with-SHA512",
        "2.16.840.1.101.3.4.3.39" => "HashSLH-DSA-SHA2-256s-with-SHA512",
        "2.16.840.1.101.3.4.3.40" => "HashSLH-DSA-SHA2-256f-with-SHA512",
        "2.16.840.1.101.3.4.3.41" => "HashSLH-DSA-SHAKE-128s-with-SHAKE128",
        "2.16.840.1.101.3.4.3.42" => "HashSLH-DSA-SHAKE-128f-with-SHAKE128",
        "2.16.840.1.101.3.4.3.43" => "HashSLH-DSA-SHAKE-192s-with-SHAKE256",
        "2.16.840.1.101.3.4.3.44" => "HashSLH-DSA-SHAKE-192f-with-SHAKE256",
        "2.16.840.1.101.3.4.3.45" => "HashSLH-DSA-SHAKE-256s-with-SHAKE256",
        "2.16.840.1.101.3.4.3.46" => "HashSLH-DSA-SHAKE-256f-with-SHAKE256",
        // FIPS 203 / RFC 9935: ML-KEM
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        // RFC 10073: Composite ML-DSA
        "1.3.6.1.5.5.7.6.37" => "MLDSA44-RSA2048-PSS-SHA256",
        "1.3.6.1.5.5.7.6.38" => "MLDSA44-RSA2048-PKCS15-SHA256",
        "1.3.6.1.5.5.7.6.39" => "MLDSA44-Ed25519-SHA512",
        "1.3.6.1.5.5.7.6.40" => "MLDSA44-ECDSA-P256-SHA256",
        "1.3.6.1.5.5.7.6.41" => "MLDSA65-RSA3072-PSS-SHA512",
        "1.3.6.1.5.5.7.6.42" => "MLDSA65-RSA3072-PKCS15-SHA512",
        "1.3.6.1.5.5.7.6.43" => "MLDSA65-RSA4096-PSS-SHA512",
        "1.3.6.1.5.5.7.6.44" => "MLDSA65-RSA4096-PKCS15-SHA512",
        "1.3.6.1.5.5.7.6.45" => "MLDSA65-ECDSA-P256-SHA512",
        "1.3.6.1.5.5.7.6.46" => "MLDSA65-ECDSA-P384-SHA512",
        "1.3.6.1.5.5.7.6.47" => "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        "1.3.6.1.5.5.7.6.48" => "MLDSA65-Ed25519-SHA512",
        "1.3.6.1.5.5.7.6.49" => "MLDSA87-ECDSA-P384-SHA512",
        "1.3.6.1.5.5.7.6.50" => "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
        "1.3.6.1.5.5.7.6.51" => "MLDSA87-Ed448-SHAKE256",
        "1.3.6.1.5.5.7.6.52" => "MLDSA87-RSA3072-PSS-SHA512",
        "1.3.6.1.5.5.7.6.53" => "MLDSA87-RSA4096-PSS-SHA512",
        "1.3.6.1.5.5.7.6.54" => "MLDSA87-ECDSA-P521-SHA512",
        _ => return None,
    };
    Some(name)
}

fn parse_algorithm_identifier(body: &[u8]) -> Option<String> {
    let (oid_tag, oid_val, _) = read_tlv(body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let oid = decode_oid(oid_val)?;
    Some(
        algorithm_oid_name(oid.as_str())
            .map(str::to_owned)
            .unwrap_or(oid),
    )
}

pub(crate) fn decode_oid(bytes: &[u8]) -> Option<String> {
    let &first = bytes.first()?;
    let (arc0, arc1) = if first < 40 {
        (0u64, u64::from(first))
    } else if first < 80 {
        (1u64, u64::from(first - 40))
    } else {
        (2u64, u64::from(first - 80))
    };
    let mut out = format!("{arc0}.{arc1}");
    let mut i = 1usize;
    while i < bytes.len() {
        let mut val: u128 = 0;
        let mut terminated = false;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            val = val.checked_shl(7)?.checked_add(u128::from(b & 0x7F))?;
            if b & 0x80 == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return None;
        }
        let _ = write!(out, ".{val}");
    }
    Some(out)
}

pub(crate) fn decode_asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String, PrintableString, IA5String
        0x0C | 0x13 | 0x16 => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // TeletexString (T61String): prefer UTF-8, otherwise Latin-1
        0x14 => match std::str::from_utf8(bytes) {
            Ok(s) => Some(s.to_owned()),
            Err(_) => Some(bytes.iter().map(|&b| char::from(b)).collect()),
        },
        // BMPString (UTF-16BE), heavily used by Japanese GPKI/JPKI/MOJ certificates
        0x1E => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let units = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            let s: String = char::decode_utf16(units)
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect();
            Some(s)
        }
        // Fallback for uncommon string tags if valid UTF-8
        _ => std::str::from_utf8(bytes).ok().map(str::to_owned),
    }
}

fn parse_time(tag: u8, bytes: &[u8]) -> Option<String> {
    let raw = std::str::from_utf8(bytes).ok()?;
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if raw.len() >= 13 && raw.ends_with('Z') => {
            let yy: u32 = raw.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let mm = raw.get(2..4)?;
            let dd = raw.get(4..6)?;
            let hh = raw.get(6..8)?;
            let mi = raw.get(8..10)?;
            let ss = raw.get(10..12)?;
            if !validate_date_parts(mm, dd, hh, mi, ss) {
                return None;
            }
            Some(format!("{year:04}-{mm}-{dd}T{hh}:{mi}:{ss}Z"))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if raw.len() >= 15 && raw.ends_with('Z') => {
            let year = raw.get(0..4)?;
            if !year.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mm = raw.get(4..6)?;
            let dd = raw.get(6..8)?;
            let hh = raw.get(8..10)?;
            let mi = raw.get(10..12)?;
            let ss = raw.get(12..14)?;
            if !validate_date_parts(mm, dd, hh, mi, ss) {
                return None;
            }
            Some(format!("{year}-{mm}-{dd}T{hh}:{mi}:{ss}Z"))
        }
        _ => None,
    }
}

fn validate_date_parts(mm: &str, dd: &str, hh: &str, mi: &str, ss: &str) -> bool {
    let (Ok(m), Ok(d), Ok(h), Ok(n), Ok(s)) = (
        mm.parse::<u8>(),
        dd.parse::<u8>(),
        hh.parse::<u8>(),
        mi.parse::<u8>(),
        ss.parse::<u8>(),
    ) else {
        return false;
    };
    (1..=12).contains(&m) && (1..=31).contains(&d) && h <= 23 && n <= 59 && s <= 60
}

fn format_serial_hex(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let slice = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    let mut out = String::with_capacity(slice.len() * 3);
    for (idx, &b) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    Some(out)
}

/// Read one definite-length ASN.1 DER TLV returning `(tag, value, rest)`.
pub(crate) fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        // Reject indefinite length (0) and overly wide lengths (>4 bytes).
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = data.get(2..2 + count)?;
        let mut val = 0usize;
        for &b in len_bytes {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    let value = data.get(header_len..end)?;
    let rest = data.get(end..)?;
    Some((tag, value, rest))
}

/// Bounded RFC 4648 standard Base64 decoder ignoring ASCII whitespace.
fn decode_base64_bounded(input: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        clean.push(b);
        // Reject absurdly large inputs before allocating decoded buffer.
        if (clean.len() / 4) * 3 > max_bytes.saturating_add(3) {
            return None;
        }
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        if c_pad && !d_pad {
            return None;
        }
        let c = if c_pad { 0 } else { b64_val(chunk[2])? };
        let d = if d_pad { 0 } else { b64_val(chunk[3])? };

        let n = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((n >> 16) & 0xFF) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !d_pad {
            out.push((n & 0xFF) as u8);
        }
        if out.len() > max_bytes {
            return None;
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Qualified Certificate type from ETSI EN 319 412-5 `id-etsi-qcs-QcType` (`0.4.0.1862.1.6`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QcType {
    /// Qualified certificate for electronic signatures (`0.4.0.1862.1.6.1`).
    ESign,
    /// Qualified certificate for electronic seals (`0.4.0.1862.1.6.2`).
    ESeal,
    /// Qualified certificate for website authentication (`0.4.0.1862.1.6.3`).
    Web,
    /// Unrecognized `QcType` OID.
    Other(String),
}

/// Monetary transaction limit from ETSI EN 319 412-5 `id-etsi-qcs-QcLimitValue` (`0.4.0.1862.1.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcLimitValue {
    /// ISO 4217 currency code (alphabetic such as `"EUR"` or numeric string such as `"978"`).
    pub currency: String,
    /// Significand `amount`.
    pub amount: i64,
    /// Base-10 `exponent` (value = `amount * 10^exponent`).
    pub exponent: i64,
}

/// PKI Disclosure Statement (PDS) location from ETSI EN 319 412-5 `id-etsi-qcs-QcPDS` (`0.4.0.1862.1.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcPdsLocation {
    /// Published PDS document URL.
    pub url: String,
    /// ISO 639-1 two-letter language code (e.g. `"en"`, `"de"`, `"fr"`).
    pub language: String,
}

/// Parsed ETSI EN 319 412-5 / RFC 3739 `QCStatements` extension (`1.3.6.1.5.5.7.1.3`).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QcStatements {
    /// `id-etsi-qcs-QcCompliance` (`0.4.0.1862.1.1`): certificate claims to be an EU Qualified Certificate.
    pub qc_compliance: bool,
    /// `id-etsi-qcs-QcLimitValue` (`0.4.0.1862.1.2`): optional relying-party monetary limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qc_limit_value: Option<QcLimitValue>,
    /// `id-etsi-qcs-QcRetentionPeriod` (`0.4.0.1862.1.3`): retention period in years after expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qc_retention_period: Option<u64>,
    /// `id-etsi-qcs-QcSSCD` / `QcQSCD` (`0.4.0.1862.1.4`): private key claimed to reside in a QSCD.
    pub qc_sscd: bool,
    /// `id-etsi-qcs-QcPDS` (`0.4.0.1862.1.5`): PKI Disclosure Statement URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qc_pds_locations: Vec<QcPdsLocation>,
    /// `id-etsi-qcs-QcType` (`0.4.0.1862.1.6`): declared certificate purpose(s) (`esign`, `eseal`, `web`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qc_types: Vec<QcType>,
    /// `id-etsi-qcs-QcCClegislation` (`0.4.0.1862.1.7`): ISO 3166-1 alpha-2 country codes of applicable legislation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qc_cc_legislation: Vec<String>,
    /// All raw `statementId` OIDs found in the `QCStatements` sequence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_statement_oids: Vec<String>,
}

/// Authority Information Access (AIA) and CRL Distribution Points (CDP) URLs extracted from an X.509 certificate.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAccessInfo {
    /// OCSP responder URIs from AIA (`1.3.6.1.5.5.7.48.1`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ocsp_urls: Vec<String>,
    /// Issuing CA certificate URIs from AIA (`1.3.6.1.5.5.7.48.2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca_issuers_urls: Vec<String>,
    /// CRL distribution point URIs from CDP (`2.5.29.31`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crl_distribution_points: Vec<String>,
}

impl AuthorityAccessInfo {
    /// Return true when no AIA or CDP URIs were extracted.
    pub fn is_empty(&self) -> bool {
        self.ocsp_urls.is_empty()
            && self.ca_issuers_urls.is_empty()
            && self.crl_distribution_points.is_empty()
    }
}

/// Structured ETSI EN 319 412-1 semantic identifier parsed from `organizationIdentifier` (`2.5.4.97`)
/// or `serialNumber` (`2.5.4.5`), such as `NTRJP-8000012010038`, `VATDE-123456789`, or `PNOSE-198001011234`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticIdentifier {
    /// Source X.509 DN attribute (`"organizationIdentifier"` or `"serialNumber"`).
    pub attribute: String,
    /// Three-letter ETSI semantic prefix (e.g. `"NTR"`, `"VAT"`, `"PSD"`, `"LEI"`, `"PAS"`, `"IDC"`, `"PNO"`, `"TIN"`).
    pub prefix: String,
    /// Two-letter ISO 3166-1 alpha-2 country code (or `"XG"` for global LEI).
    pub country_code: String,
    /// Identifier value after `<prefix><country>-`.
    pub value: String,
    /// Original raw attribute string.
    pub raw: String,
}

/// Parse an ETSI EN 319 412-1 semantic identifier string (e.g. `"NTRJP-8000012010038"` or `"VATDE-123456789"`).
pub fn parse_semantic_identifier(attribute: &str, raw: &str) -> Option<SemanticIdentifier> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.get(5) != Some(&b'-') {
        return None;
    }
    let prefix = trimmed.get(0..3)?;
    let country_code = trimmed.get(3..5)?;
    let value = trimmed.get(6..)?;
    if value.is_empty()
        || !prefix.bytes().all(|b| b.is_ascii_uppercase())
        || !country_code.bytes().all(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let known = matches!(
        prefix,
        "NTR" | "VAT" | "PSD" | "LEI" | "PAS" | "IDC" | "PNO" | "TIN" | "EID" | "GOV"
    );
    if !known {
        return None;
    }
    Some(SemanticIdentifier {
        attribute: attribute.to_owned(),
        prefix: prefix.to_owned(),
        country_code: country_code.to_owned(),
        value: value.to_owned(),
        raw: trimmed.to_owned(),
    })
}

/// Extract ETSI EN 319 412-1 semantic identifiers from a DER-encoded X.509 certificate's Subject DN.
pub fn extract_subject_semantic_identifiers_from_der(der: &[u8]) -> Vec<SemanticIdentifier> {
    let Some(mut tbs) = extract_tbs_body(der) else {
        return Vec::new();
    };
    // Skip [0] version, serial, sig, issuer, validity
    if let Some((0xA0, _, rest)) = read_tlv(tbs) {
        tbs = rest;
    }
    for _ in 0..4 {
        let Some((_, _, rest)) = read_tlv(tbs) else {
            return Vec::new();
        };
        tbs = rest;
    }
    let Some((0x30, mut subj_body, _)) = read_tlv(tbs) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while !subj_body.is_empty() {
        let Some((0x31, mut set_body, next_set)) = read_tlv(subj_body) else {
            break;
        };
        subj_body = next_set;
        while !set_body.is_empty() {
            let Some((0x30, seq_body, next_attr)) = read_tlv(set_body) else {
                break;
            };
            set_body = next_attr;
            let Some((0x06, oid_val, after_oid)) = read_tlv(seq_body) else {
                continue;
            };
            let Some((val_tag, val_bytes, _)) = read_tlv(after_oid) else {
                continue;
            };
            let Some(oid) = decode_oid(oid_val) else {
                continue;
            };
            let attr = match oid.as_str() {
                "2.5.4.97" => "organizationIdentifier",
                "2.5.4.5" => "serialNumber",
                _ => continue,
            };
            if let Some(value) = decode_asn1_string(val_tag, val_bytes)
                && let Some(id) = parse_semantic_identifier(attr, &value)
            {
                out.push(id);
            }
        }
    }
    out
}

/// Parse ETSI EN 319 412-5 `QCStatements` (`1.3.6.1.5.5.7.1.3`) from raw X.509 DER bytes.
///
/// Returns `None` if the certificate is malformed or does not contain a `QCStatements` extension.
pub fn parse_qc_statements_from_der(der: &[u8]) -> Option<QcStatements> {
    let ext_value = find_x509_extension_value(der, "1.3.6.1.5.5.7.1.3")?;
    let (0x30, mut seq, _) = read_tlv(ext_value)? else {
        return None;
    };
    let mut qc = QcStatements::default();
    while !seq.is_empty() {
        let (0x30, stmt_body, rest) = read_tlv(seq)? else {
            return None;
        };
        seq = rest;
        let (0x06, oid_bytes, info_rest) = read_tlv(stmt_body)? else {
            return None;
        };
        let oid = decode_oid(oid_bytes)?;
        qc.raw_statement_oids.push(oid.clone());
        match oid.as_str() {
            "0.4.0.1862.1.1" => qc.qc_compliance = true,
            "0.4.0.1862.1.2" => {
                if let Some((0x30, mv_body, _)) = read_tlv(info_rest)
                    && let Some(limit) = parse_monetary_value(mv_body)
                {
                    qc.qc_limit_value = Some(limit);
                }
            }
            "0.4.0.1862.1.3" => {
                if let Some((0x02, int_bytes, _)) = read_tlv(info_rest)
                    && let Some(years) =
                        decode_der_i64(int_bytes).and_then(|v| u64::try_from(v).ok())
                {
                    qc.qc_retention_period = Some(years);
                }
            }
            "0.4.0.1862.1.4" => qc.qc_sscd = true,
            "0.4.0.1862.1.5" => {
                if let Some((0x30, mut pds_seq, _)) = read_tlv(info_rest) {
                    while !pds_seq.is_empty() {
                        let Some((0x30, loc_body, next)) = read_tlv(pds_seq) else {
                            break;
                        };
                        pds_seq = next;
                        if let Some((url_tag, url_bytes, after_url)) = read_tlv(loc_body)
                            && let Some((lang_tag, lang_bytes, _)) = read_tlv(after_url)
                            && let Some(url) = decode_asn1_string(url_tag, url_bytes)
                            && let Some(language) = decode_asn1_string(lang_tag, lang_bytes)
                            && is_safe_http_url(&url)
                        {
                            qc.qc_pds_locations.push(QcPdsLocation { url, language });
                        }
                    }
                }
            }
            "0.4.0.1862.1.6" => {
                if let Some((0x30, mut type_seq, _)) = read_tlv(info_rest) {
                    while !type_seq.is_empty() {
                        let Some((0x06, t_oid_bytes, next)) = read_tlv(type_seq) else {
                            break;
                        };
                        type_seq = next;
                        if let Some(t_oid) = decode_oid(t_oid_bytes) {
                            let kind = match t_oid.as_str() {
                                "0.4.0.1862.1.6.1" => QcType::ESign,
                                "0.4.0.1862.1.6.2" => QcType::ESeal,
                                "0.4.0.1862.1.6.3" => QcType::Web,
                                _ => QcType::Other(t_oid),
                            };
                            if !qc.qc_types.contains(&kind) {
                                qc.qc_types.push(kind);
                            }
                        }
                    }
                }
            }
            "0.4.0.1862.1.7" => {
                if let Some((0x30, mut cc_seq, _)) = read_tlv(info_rest) {
                    while !cc_seq.is_empty() {
                        let Some((tag, cc_bytes, next)) = read_tlv(cc_seq) else {
                            break;
                        };
                        cc_seq = next;
                        if let Some(cc) = decode_asn1_string(tag, cc_bytes)
                            && !qc.qc_cc_legislation.contains(&cc)
                        {
                            qc.qc_cc_legislation.push(cc);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(qc)
}

/// Validate that `url` is a safe `http://` or `https://` URI with a non-empty host
/// and without ASCII/Unicode control characters, whitespace, or authority userinfo (`@`).
///
/// Rejects non-HTTP(S) schemes (such as `file://`, `ldap://`, `gopher://`, `javascript:`),
/// CRLF / control-character injection in any URI component, and embedded credentials.
pub fn is_safe_http_url(url: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    if url.chars().any(|c| {
        c.is_ascii_control() || c.is_ascii_whitespace() || c.is_control() || c.is_whitespace()
    }) {
        return false;
    }
    let bytes = url.as_bytes();
    let after_scheme = if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        &url[8..]
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        &url[7..]
    } else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let Some((addr, after_bracket)) = ipv6_rest.split_once(']') else {
            return false;
        };
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        if !after_bracket.is_empty() {
            let Some(port) = after_bracket.strip_prefix(':') else {
                return false;
            };
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err()
            {
                return false;
            }
        }
        return true;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return false;
    }
    true
}

/// Parse Authority Information Access (AIA: OCSP & CA Issuers) and CRL Distribution Points (CDP)
/// URIs from raw X.509 DER bytes.
///
/// Only safe `http://` and `https://` URIs accepted by [`is_safe_http_url`] are retained.
pub fn parse_authority_access_from_der(der: &[u8]) -> Option<AuthorityAccessInfo> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return None;
    }
    let mut info = AuthorityAccessInfo::default();

    // AIA: 1.3.6.1.5.5.7.1.1
    if let Some(aia_val) = find_x509_extension_value(der, "1.3.6.1.5.5.7.1.1")
        && let Some((0x30, mut seq, _)) = read_tlv(aia_val)
    {
        while !seq.is_empty() {
            let Some((0x30, desc_body, rest)) = read_tlv(seq) else {
                break;
            };
            seq = rest;
            let Some((0x06, method_bytes, after_method)) = read_tlv(desc_body) else {
                continue;
            };
            let Some((loc_tag, loc_bytes, _)) = read_tlv(after_method) else {
                continue;
            };
            if loc_tag != 0x86 {
                continue;
            }
            let Some(method_oid) = decode_oid(method_bytes) else {
                continue;
            };
            let Ok(uri) = std::str::from_utf8(loc_bytes) else {
                continue;
            };
            if !is_safe_http_url(uri) {
                continue;
            }
            let uri = uri.to_owned();
            match method_oid.as_str() {
                "1.3.6.1.5.5.7.48.1" if !info.ocsp_urls.contains(&uri) => {
                    info.ocsp_urls.push(uri);
                }
                "1.3.6.1.5.5.7.48.2" if !info.ca_issuers_urls.contains(&uri) => {
                    info.ca_issuers_urls.push(uri);
                }
                _ => {}
            }
        }
    }

    // CDP: 2.5.29.31
    if let Some(cdp_val) = find_x509_extension_value(der, "2.5.29.31")
        && let Some((0x30, mut dp_seq, _)) = read_tlv(cdp_val)
    {
        while !dp_seq.is_empty() {
            let Some((0x30, dp_body, rest)) = read_tlv(dp_seq) else {
                break;
            };
            dp_seq = rest;
            if let Some((0xA0, dpn_body, _)) = read_tlv(dp_body)
                && let Some((0xA0, mut general_names, _)) = read_tlv(dpn_body)
            {
                while !general_names.is_empty() {
                    let Some((gn_tag, gn_bytes, next_gn)) = read_tlv(general_names) else {
                        break;
                    };
                    general_names = next_gn;
                    if gn_tag == 0x86
                        && let Ok(uri) = std::str::from_utf8(gn_bytes)
                        && is_safe_http_url(uri)
                    {
                        let uri = uri.to_owned();
                        if !info.crl_distribution_points.contains(&uri) {
                            info.crl_distribution_points.push(uri);
                        }
                    }
                }
            }
        }
    }

    if info.is_empty() { None } else { Some(info) }
}

fn parse_monetary_value(body: &[u8]) -> Option<QcLimitValue> {
    let (cur_tag, cur_bytes, rest) = read_tlv(body)?;
    let currency = match cur_tag {
        0x02 => decode_der_i64(cur_bytes)?.to_string(),
        0x13 | 0x0C | 0x16 => decode_asn1_string(cur_tag, cur_bytes)?,
        _ => return None,
    };
    let (0x02, amt_bytes, rest) = read_tlv(rest)? else {
        return None;
    };
    let (0x02, exp_bytes, _) = read_tlv(rest)? else {
        return None;
    };
    Some(QcLimitValue {
        currency,
        amount: decode_der_i64(amt_bytes)?,
        exponent: decode_der_i64(exp_bytes)?,
    })
}

fn decode_der_i64(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut val: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | i64::from(b);
    }
    Some(val)
}

fn extract_tbs_body(der: &[u8]) -> Option<&[u8]> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return None;
    }
    let (0x30, cert_val, _) = read_tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = read_tlv(cert_val)? else {
        return None;
    };
    Some(tbs)
}

pub(crate) fn find_x509_extension_value<'a>(der: &'a [u8], target_oid: &str) -> Option<&'a [u8]> {
    find_x509_extension_with_critical(der, target_oid).map(|(_, value)| value)
}

pub(crate) fn find_x509_extension_with_critical<'a>(
    der: &'a [u8],
    target_oid: &str,
) -> Option<(bool, &'a [u8])> {
    let mut tbs = extract_tbs_body(der)?;
    // Optional [0] version
    if let Some((0xA0, _, rest)) = read_tlv(tbs) {
        tbs = rest;
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo (6 mandatory fields)
    for _ in 0..6 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions
    while !tbs.is_empty() {
        let (tag, body, rest) = read_tlv(tbs)?;
        tbs = rest;
        if tag == 0xA3 {
            let (0x30, mut exts_seq, _) = read_tlv(body)? else {
                return None;
            };
            while !exts_seq.is_empty() {
                let (0x30, ext_body, next_ext) = read_tlv(exts_seq)? else {
                    return None;
                };
                exts_seq = next_ext;
                let (0x06, oid_bytes, after_oid) = read_tlv(ext_body)? else {
                    return None;
                };
                let (next_tag, next_val, after_next) = read_tlv(after_oid)?;
                let (critical, value_bytes) = if next_tag == 0x01 {
                    let is_crit = next_val.first().copied().unwrap_or(0) != 0;
                    let (0x04, octets, _) = read_tlv(after_next)? else {
                        return None;
                    };
                    (is_crit, octets)
                } else if next_tag == 0x04 {
                    (false, next_val)
                } else {
                    return None;
                };
                if decode_oid(oid_bytes).as_deref() == Some(target_oid) {
                    return Some((critical, value_bytes));
                }
            }
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_etsi_semantic_identifiers() {
        let ntr = parse_semantic_identifier("organizationIdentifier", "NTRJP-8000012010038")
            .expect("NTRJP");
        assert_eq!(ntr.prefix, "NTR");
        assert_eq!(ntr.country_code, "JP");
        assert_eq!(ntr.value, "8000012010038");

        let vat =
            parse_semantic_identifier("organizationIdentifier", "VATDE-123456789").expect("VATDE");
        assert_eq!(vat.prefix, "VAT");
        assert_eq!(vat.country_code, "DE");
        assert_eq!(vat.value, "123456789");

        assert!(parse_semantic_identifier("organizationIdentifier", "plain-org").is_none());
    }

    #[test]
    fn validates_safe_http_urls_and_rejects_dangerous_uris() {
        assert!(is_safe_http_url("https://ocsp.example.eu/status"));
        assert!(is_safe_http_url("http://crl.example.com:8080/ca.crl?v=1"));
        assert!(is_safe_http_url("HTTPS://EXAMPLE.COM/pds.pdf"));
        assert!(is_safe_http_url("http://[2001:db8::1]:8080/ocsp"));
        assert!(is_safe_http_url(
            "https://example.com/path?contact=a@b.example"
        ));

        assert!(!is_safe_http_url(""));
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("ldap://ldap.example.com/cn=ca"));
        assert!(!is_safe_http_url("gopher://127.0.0.1:70/_"));
        assert!(!is_safe_http_url("javascript:alert(1)"));
        assert!(!is_safe_http_url("https://user:pass@example.com/ocsp"));
        assert!(!is_safe_http_url("https://example.com\r\nX-Injected: 1"));
        assert!(!is_safe_http_url("https://example.com/crl\n"));
        assert!(!is_safe_http_url("https://example.com/path?x=1\x00"));
        assert!(!is_safe_http_url("https://example.com/has space"));
        assert!(!is_safe_http_url("https://"));
        assert!(!is_safe_http_url("https:///no-host"));
        assert!(!is_safe_http_url("https://evil.com\\@good.com"));
        assert!(!is_safe_http_url("https://example.com:99999/bad-port"));
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        tlv(0x30, &body)
    }

    fn build_minimal_cert_with_extensions(exts: &[Vec<u8>]) -> Vec<u8> {
        let tbs = seq(&[
            tlv(0xA0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            seq(&[tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]),
            seq(&[]),
            seq(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"300101000000Z")]),
            seq(&[]),
            seq(&[]),
            tlv(0xA3, &seq(exts)),
        ]);
        seq(&[tbs, seq(&[]), tlv(0x03, &[0x00])])
    }

    #[test]
    fn filters_unsafe_uris_from_aia_cdp_and_qc_pds() {
        let oid_ocsp = tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01]);
        let oid_ca_issuers = tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02]);
        let aia = seq(&[
            tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]),
            tlv(
                0x04,
                &seq(&[
                    seq(&[oid_ocsp.clone(), tlv(0x86, b"https://ocsp.good.example")]),
                    seq(&[oid_ocsp.clone(), tlv(0x86, b"file:///etc/passwd")]),
                    seq(&[
                        oid_ocsp,
                        tlv(0x86, b"https://ocsp.bad.example\r\nHost: evil"),
                    ]),
                    seq(&[
                        oid_ca_issuers.clone(),
                        tlv(0x86, b"http://ca.good.example/issuer.cer"),
                    ]),
                    seq(&[
                        oid_ca_issuers,
                        tlv(0x86, b"https://user:pass@ca.bad.example/issuer.cer"),
                    ]),
                ]),
            ),
        ]);
        let dp = seq(&[tlv(
            0xA0,
            &tlv(
                0xA0,
                &[
                    tlv(0x86, b"ldap://ldap.example/cn=crl"),
                    tlv(0x86, b"gopher://127.0.0.1:70/_crl"),
                    tlv(0x86, b"https://crl.good.example/ca.crl"),
                ]
                .concat(),
            ),
        )]);
        let cdp = seq(&[tlv(0x06, &[0x55, 0x1D, 0x1F]), tlv(0x04, &seq(&[dp]))]);

        let pds_stmt = seq(&[
            tlv(0x06, &[0x04, 0x00, 0x8E, 0x46, 0x01, 0x05]),
            seq(&[
                seq(&[
                    tlv(0x16, b"https://pds.good.example/en.pdf"),
                    tlv(0x13, b"en"),
                ]),
                seq(&[tlv(0x16, b"file:///etc/shadow"), tlv(0x13, b"de")]),
                seq(&[
                    tlv(0x16, b"https://pds.bad.example/fr.pdf\r\n"),
                    tlv(0x13, b"fr"),
                ]),
            ]),
        ]);
        let qc_ext = seq(&[
            tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03]),
            tlv(0x04, &seq(&[pds_stmt])),
        ]);

        let cert_der = build_minimal_cert_with_extensions(&[aia, cdp, qc_ext]);
        let access = parse_authority_access_from_der(&cert_der).expect("aia/cdp");
        assert_eq!(access.ocsp_urls, vec!["https://ocsp.good.example"]);
        assert_eq!(
            access.ca_issuers_urls,
            vec!["http://ca.good.example/issuer.cer"]
        );
        assert_eq!(
            access.crl_distribution_points,
            vec!["https://crl.good.example/ca.crl"]
        );

        let qc = parse_qc_statements_from_der(&cert_der).expect("qc");
        assert_eq!(
            qc.qc_pds_locations,
            vec![QcPdsLocation {
                url: "https://pds.good.example/en.pdf".to_owned(),
                language: "en".to_owned(),
            }]
        );
    }
}
