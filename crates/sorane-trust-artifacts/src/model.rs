// SPDX-License-Identifier: MIT OR Apache-2.0

//! Format-agnostic observation model for offline cryptographic artifact inspection.

use serde::{Deserialize, Serialize};

/// Maximum rows emitted per table in an [`ArtifactObject`].
pub const MAX_ROWS: usize = 50;

/// Maximum input bytes accepted by [`crate::inspect_artifact`].
pub const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;

/// Classification of an inspected cryptographic artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// Sigstore Bundle (`v0.1`–`v0.3`, including `.intoto.jsonl`).
    SigstoreBundle,
    /// in-toto Attestation Statement or DSSE envelope.
    InTotoAttestation,
    /// JSON Web Key or JWK Set (`JWK` / `JWKS`).
    JwkSet,
    /// OpenSSH public key.
    SshKey,
    /// OpenSSH certificate (`*-cert-v01@openssh.com`).
    SshCertificate,
    /// X.509 certificate metadata summary (parsed via `sorane-trust`).
    X509Certificate,
    /// RFC 3161 timestamp token observation.
    TimestampToken,
}

impl ArtifactKind {
    /// Human-readable label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::SigstoreBundle => "Sigstore Bundle",
            Self::InTotoAttestation => "in-toto Attestation",
            Self::JwkSet => "JSON Web Key (JWK / JWKS)",
            Self::SshKey => "OpenSSH public key",
            Self::SshCertificate => "OpenSSH certificate",
            Self::X509Certificate => "X.509 certificate",
            Self::TimestampToken => "RFC 3161 timestamp token",
        }
    }
}

/// Top-level inspection result returned by [`crate::inspect_artifact`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInspection {
    /// Total input length in bytes.
    pub byte_size: usize,
    /// Top-level warnings emitted across all observed objects.
    pub warnings: Vec<String>,
    /// Observed cryptographic objects.
    pub objects: Vec<ArtifactObject>,
}

/// Structured tabular section within an [`ArtifactObject`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactTable {
    /// Section title.
    pub title: String,
    /// Column headers.
    pub columns: Vec<String>,
    /// Data rows (capped at [`MAX_ROWS`]).
    pub rows: Vec<Vec<String>>,
    /// Total number of items observed before truncation.
    pub total: usize,
}

/// Structured observation of a single cryptographic artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactObject {
    /// Kind of artifact observed.
    pub kind: ArtifactKind,
    /// Human-readable source description (e.g. `"File bytes"` or `"JSONL entry 1"`).
    pub source: String,
    /// Byte length of the inspected object.
    pub byte_size: usize,
    /// Ordered key-value metadata fields.
    pub fields: Vec<(String, String)>,
    /// Tabular detail sections.
    pub tables: Vec<ArtifactTable>,
    /// Non-fatal observation warnings (weak algorithms, redacted secrets, unverified trust).
    pub warnings: Vec<String>,
    /// Embedded objects (e.g. Fulcio certificates or RFC 3161 timestamp tokens).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub embedded: Vec<ArtifactObject>,
}

impl ArtifactObject {
    /// Create a new empty observation record.
    pub fn new(kind: ArtifactKind, source: impl Into<String>, byte_size: usize) -> Self {
        Self {
            kind,
            source: source.into(),
            byte_size,
            fields: Vec::new(),
            tables: Vec::new(),
            warnings: Vec::new(),
            embedded: Vec::new(),
        }
    }

    /// Append a key-value metadata field.
    pub fn field(&mut self, key: impl Into<String>, value: impl ToString) {
        self.fields.push((key.into(), value.to_string()));
    }

    /// Append a new table section and return a mutable reference to it.
    pub fn table(&mut self, title: &str, columns: &[&str], total: usize) -> &mut ArtifactTable {
        self.tables.push(ArtifactTable {
            title: title.to_owned(),
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows: Vec::new(),
            total,
        });
        // SAFETY/LINT: we just pushed an element above, so `last_mut` is guaranteed `Some`.
        match self.tables.last_mut() {
            Some(table) => table,
            None => unreachable!(),
        }
    }
}

/// Format bytes as lowercase hexadecimal.
#[cfg(feature = "attestation")]
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
