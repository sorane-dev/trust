// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal pure-Rust RFC 4880/9580 ASCII armor, CRC-24, packet framing, and
//! message header inspection helpers shared by [`crate::openpgp_sym`].

use base64::{Engine, engine::general_purpose::STANDARD};

pub(crate) const MAX_ARMOR_BYTES: usize = 2 * 1024 * 1024;
const MAX_PARTIAL_CHUNKS: usize = 1024;

/// Decoded ASCII-armored OpenPGP block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArmorBlock {
    /// Armor header label (e.g. `"PGP MESSAGE"`).
    pub label: String,
    /// Decoded raw OpenPGP packet bytes.
    pub body: Vec<u8>,
}

/// Raw OpenPGP packet `(tag, body)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpPacket {
    /// OpenPGP packet tag.
    pub tag: u8,
    /// Raw packet body bytes.
    pub body: Vec<u8>,
}

/// Lightweight summary of encryption packets observed in an OpenPGP message header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpMessageSummary {
    /// Key IDs observed in Tag 1 (PKESK) packets.
    pub pkesk_recipient_key_ids: Vec<String>,
    /// True when at least one Tag 3 (SKESK) password-encrypted packet is present.
    pub has_skesk_password: bool,
    /// Cipher names observed in Tag 3 (SKESK) packets.
    pub skesk_ciphers: Vec<String>,
    /// Version of Tag 18 (SEIPD) packet, if present (`1` or `2`).
    pub seipd_version: Option<u8>,
    /// Symmetric cipher name of Tag 18 v2 (SEIPD) packet, if present.
    pub seipd_cipher: Option<String>,
}

/// Compute RFC 4880 §6.1 CRC-24 checksum over `data`.
pub fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in data {
        crc ^= (b as u32) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Encode binary OpenPGP packets as RFC 4880 ASCII Armor with CRC-24 checksum.
pub fn encode_ascii_armor(label: &str, body: &[u8]) -> String {
    let b64 = STANDARD.encode(body);
    let mut out = format!("-----BEGIN {label}-----\n\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push('\n');
        }
    }
    let crc = crc24_openpgp(body);
    let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
    out.push('=');
    out.push_str(&STANDARD.encode(crc_bytes));
    out.push('\n');
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Decode an ASCII-armored OpenPGP block (`-----BEGIN PGP ...-----`) and verify its CRC-24.
pub fn decode_ascii_armor(input: &[u8]) -> Result<ArmorBlock, String> {
    if input.len() > MAX_ARMOR_BYTES {
        return Err("armored OpenPGP input exceeds size limit".to_string());
    }
    let text = std::str::from_utf8(input).map_err(|_| "armored OpenPGP input is not UTF-8")?;
    let mut lines = text.lines();
    let mut label = None;
    for line in &mut lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(inner) = rest.strip_suffix("-----")
            && inner.starts_with("PGP ")
        {
            label = Some(inner.to_string());
            break;
        }
    }
    let label = label.ok_or_else(|| "missing BEGIN PGP armor header".to_string())?;
    let end_marker = format!("-----END {label}-----");

    let mut b64 = String::new();
    let mut expected_crc: Option<u32> = None;
    let mut in_headers = true;
    let mut found_end = false;

    for line in lines {
        let trimmed = line.trim();
        if trimmed == end_marker {
            found_end = true;
            break;
        }
        if in_headers {
            if trimmed.is_empty() {
                in_headers = false;
                continue;
            }
            if trimmed.contains(':') {
                continue;
            }
            in_headers = false;
        }
        if let Some(crc_b64) = trimmed.strip_prefix('=') {
            if expected_crc.is_some() {
                return Err("duplicate OpenPGP armor CRC-24 line".to_string());
            }
            if crc_b64.len() != 4 {
                return Err("invalid OpenPGP armor CRC-24 length".to_string());
            }
            let bytes = STANDARD
                .decode(crc_b64)
                .map_err(|e| format!("invalid armor CRC-24 base64: {e}"))?;
            if bytes.len() != 3 {
                return Err("invalid OpenPGP armor CRC-24 byte length".to_string());
            }
            expected_crc =
                Some(((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32));
            continue;
        }
        b64.push_str(trimmed);
    }
    if !found_end {
        return Err(format!("missing {end_marker}"));
    }
    if b64.is_empty() {
        return Err("empty OpenPGP armor body".to_string());
    }
    let body = STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("invalid OpenPGP armor base64: {e}"))?;
    if let Some(crc) = expected_crc {
        let actual = crc24_openpgp(&body);
        if actual != crc {
            return Err(format!(
                "OpenPGP armor CRC-24 mismatch (expected {crc:06X}, got {actual:06X})"
            ));
        }
    }
    Ok(ArmorBlock { label, body })
}

/// Parse a sequence of binary OpenPGP packets (RFC 4880/9580 old/new format, including partial body).
pub fn parse_openpgp_packets(data: &[u8]) -> Result<Vec<OpenPgpPacket>, String> {
    if data.len() > MAX_ARMOR_BYTES {
        return Err("OpenPGP packet input exceeds size limit".to_string());
    }
    let mut pos = 0usize;
    let mut packets = Vec::new();
    while pos < data.len() {
        let first = data[pos];
        if (first & 0x80) == 0 {
            return Err(format!(
                "invalid OpenPGP packet header byte 0x{first:02x} at {pos}"
            ));
        }
        pos += 1;
        let is_new = (first & 0x40) != 0;
        let (tag, body) = if is_new {
            let tag = first & 0x3F;
            let mut body = Vec::new();
            let mut partial_chunks = 0usize;
            loop {
                let Some(&l0) = data.get(pos) else {
                    return Err("truncated new-format OpenPGP packet length".to_string());
                };
                pos += 1;
                if l0 < 192 {
                    let len = l0 as usize;
                    let end = pos
                        .checked_add(len)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let chunk = data
                        .get(pos..end)
                        .ok_or_else(|| "truncated OpenPGP packet body".to_string())?;
                    if body.len().saturating_add(chunk.len()) > MAX_ARMOR_BYTES {
                        return Err("OpenPGP packet body exceeds size limit".to_string());
                    }
                    body.extend_from_slice(chunk);
                    pos = end;
                    break;
                } else if l0 < 224 {
                    let Some(&l1) = data.get(pos) else {
                        return Err("truncated 2-byte OpenPGP packet length".to_string());
                    };
                    pos += 1;
                    let len = (((l0 as usize) - 192) << 8) + (l1 as usize) + 192;
                    let end = pos
                        .checked_add(len)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let chunk = data
                        .get(pos..end)
                        .ok_or_else(|| "truncated OpenPGP packet body".to_string())?;
                    if body.len().saturating_add(chunk.len()) > MAX_ARMOR_BYTES {
                        return Err("OpenPGP packet body exceeds size limit".to_string());
                    }
                    body.extend_from_slice(chunk);
                    pos = end;
                    break;
                } else if l0 == 255 {
                    let hdr_end = pos
                        .checked_add(4)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let len_bytes: [u8; 4] = data
                        .get(pos..hdr_end)
                        .ok_or_else(|| "truncated 5-byte OpenPGP packet length".to_string())?
                        .try_into()
                        .map_err(|_| "truncated 5-byte OpenPGP packet length".to_string())?;
                    let len = usize::try_from(u32::from_be_bytes(len_bytes))
                        .map_err(|_| "OpenPGP packet length overflow".to_string())?;
                    pos = hdr_end;
                    let end = pos
                        .checked_add(len)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let chunk = data
                        .get(pos..end)
                        .ok_or_else(|| "truncated OpenPGP packet body".to_string())?;
                    if body.len().saturating_add(chunk.len()) > MAX_ARMOR_BYTES {
                        return Err("OpenPGP packet body exceeds size limit".to_string());
                    }
                    body.extend_from_slice(chunk);
                    pos = end;
                    break;
                } else {
                    partial_chunks += 1;
                    if partial_chunks > MAX_PARTIAL_CHUNKS {
                        return Err("OpenPGP partial-body chunk limit exceeded".to_string());
                    }
                    let len = 1usize
                        .checked_shl(u32::from(l0 & 0x1F))
                        .ok_or_else(|| "OpenPGP partial-body length overflow".to_string())?;
                    let end = pos
                        .checked_add(len)
                        .ok_or_else(|| "OpenPGP partial-body length overflow".to_string())?;
                    let chunk = data
                        .get(pos..end)
                        .ok_or_else(|| "truncated partial-body OpenPGP packet".to_string())?;
                    if body.len().saturating_add(chunk.len()) > MAX_ARMOR_BYTES {
                        return Err("OpenPGP packet body exceeds size limit".to_string());
                    }
                    body.extend_from_slice(chunk);
                    pos = end;
                }
            }
            (tag, body)
        } else {
            let tag = (first >> 2) & 0x0F;
            let len_type = first & 0x03;
            let len = match len_type {
                0 => {
                    let Some(&l) = data.get(pos) else {
                        return Err("truncated old-format 1-byte length".to_string());
                    };
                    pos += 1;
                    l as usize
                }
                1 => {
                    let hdr_end = pos
                        .checked_add(2)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let len_bytes: [u8; 2] = data
                        .get(pos..hdr_end)
                        .ok_or_else(|| "truncated old-format 2-byte length".to_string())?
                        .try_into()
                        .map_err(|_| "truncated old-format 2-byte length".to_string())?;
                    pos = hdr_end;
                    u16::from_be_bytes(len_bytes) as usize
                }
                2 => {
                    let hdr_end = pos
                        .checked_add(4)
                        .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
                    let len_bytes: [u8; 4] = data
                        .get(pos..hdr_end)
                        .ok_or_else(|| "truncated old-format 4-byte length".to_string())?
                        .try_into()
                        .map_err(|_| "truncated old-format 4-byte length".to_string())?;
                    pos = hdr_end;
                    usize::try_from(u32::from_be_bytes(len_bytes))
                        .map_err(|_| "OpenPGP packet length overflow".to_string())?
                }
                _ => data.len().saturating_sub(pos),
            };
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "OpenPGP packet length overflow".to_string())?;
            let body = data
                .get(pos..end)
                .ok_or_else(|| "truncated old-format OpenPGP packet body".to_string())?
                .to_vec();
            pos = end;
            (tag, body)
        };
        packets.push(OpenPgpPacket { tag, body });
        if packets.len() > 1024 {
            return Err("OpenPGP packet count limit exceeded".to_string());
        }
    }
    Ok(packets)
}

/// Map an RFC 4880/9580 symmetric cipher algorithm ID to its display name.
pub fn openpgp_cipher_algo_name(algo: u8) -> &'static str {
    match algo {
        0 => "Plaintext",
        2 => "TripleDES",
        3 => "CAST5",
        7 => "AES-128",
        8 => "AES-192",
        9 => "AES-256",
        10 => "Twofish",
        11 => "Camellia-128",
        12 => "Camellia-192",
        13 => "Camellia-256",
        _ => "Unknown",
    }
}

/// Inspect an OpenPGP message header without decrypting it.
pub fn inspect_openpgp_message(input: &[u8]) -> Result<OpenPgpMessageSummary, String> {
    if input.len() > MAX_ARMOR_BYTES {
        return Err("OpenPGP input exceeds size limit".to_string());
    }
    let raw = if let Ok(armor) = decode_ascii_armor(input) {
        armor.body
    } else {
        input.to_vec()
    };
    let packets = parse_openpgp_packets(&raw)?;
    let mut summary = OpenPgpMessageSummary {
        pkesk_recipient_key_ids: Vec::new(),
        has_skesk_password: false,
        skesk_ciphers: Vec::new(),
        seipd_version: None,
        seipd_cipher: None,
    };
    for pkt in packets {
        match pkt.tag {
            1 => {
                if pkt.body.len() >= 10 && pkt.body[0] == 3 {
                    summary
                        .pkesk_recipient_key_ids
                        .push(hex_upper(&pkt.body[1..9]));
                } else if pkt.body.len() >= 2 && pkt.body[0] == 6 {
                    let key_info_len = pkt.body[1] as usize;
                    if key_info_len > 1 && 2 + key_info_len <= pkt.body.len() {
                        summary
                            .pkesk_recipient_key_ids
                            .push(hex_upper(&pkt.body[3..2 + key_info_len]));
                    } else {
                        summary
                            .pkesk_recipient_key_ids
                            .push("anonymous".to_string());
                    }
                }
            }
            3 => {
                summary.has_skesk_password = true;
                if pkt.body.len() >= 2 {
                    let cipher = openpgp_cipher_algo_name(pkt.body[1]).to_string();
                    if !summary.skesk_ciphers.contains(&cipher) {
                        summary.skesk_ciphers.push(cipher);
                    }
                }
            }
            18 => {
                if let Some(&ver) = pkt.body.first() {
                    summary.seipd_version = Some(ver);
                    if ver == 2 && pkt.body.len() >= 2 {
                        summary.seipd_cipher =
                            Some(openpgp_cipher_algo_name(pkt.body[1]).to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if summary.pkesk_recipient_key_ids.is_empty()
        && !summary.has_skesk_password
        && summary.seipd_version.is_none()
    {
        return Err("no OpenPGP encryption packets (PKESK/SKESK/SEIPD) found".to_string());
    }
    Ok(summary)
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openpgp_packet_parser_rejects_max_lengths_and_oversized_inputs() {
        // New-format 5-byte length = u32::MAX
        let new_max = [0xC3u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
        assert!(parse_openpgp_packets(&new_max).is_err());

        // Old-format 4-byte length = u32::MAX
        let old_max = [0x8Eu8, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
        assert!(parse_openpgp_packets(&old_max).is_err());

        // New-format partial-body max exponent (l0 = 254 -> 1 << 30)
        let partial_max = [0xC3u8, 0xFE, 0x00];
        assert!(parse_openpgp_packets(&partial_max).is_err());

        // Upfront size limit
        let oversized = vec![0xC3u8; MAX_ARMOR_BYTES + 1];
        assert!(parse_openpgp_packets(&oversized).is_err());
        assert!(inspect_openpgp_message(&oversized).is_err());
    }
}
