// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, Sans-IO, `wasm32-unknown-unknown`-compatible
//! cryptographic artifact inspection and encryption companion crate to `sorane-trust`.
//!
//! - `keys`: offline read-only inspection of JWK / JWKS and OpenSSH public keys & certificates.
//! - `attestation`: offline read-only inspection of Sigstore Bundles (`v0.1`–`v0.3`, `.intoto.jsonl`),
//!   DSSE envelopes, and in-toto / SLSA provenance statements (using `sorane-trust::parse_x509_der`).
//! - `openpgp_armor` / `openpgp_sym`: RFC 9580 OpenPGP v6 SKESK + v2 SEIPD (AES-256-GCM AEAD).
//! - `age_crypto`: `age-encryption.org/v1` (`age1...` X25519, `ssh-ed25519`, and hybrid PQ `age1pq1...`
//!   ML-KEM-768) encryption & decryption with caller-injected randomness.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

#[cfg(feature = "age")]
pub mod age_crypto;
#[cfg(feature = "attestation")]
pub mod attestation;
pub mod error;
#[cfg(feature = "keys")]
pub mod keys;
pub mod model;
#[cfg(feature = "openpgp-sym")]
pub mod openpgp_armor;
#[cfg(feature = "openpgp-sym")]
pub mod openpgp_sym;

pub use error::ArtifactError;
pub use model::{
    ArtifactInspection, ArtifactKind, ArtifactObject, ArtifactTable, MAX_INPUT_BYTES, MAX_ROWS,
};

/// Inspect raw bytes with all enabled offline read-only artifact inspectors
/// (`attestation`, then `keys`).
///
/// Returns `Ok(None)` when the input does not match any supported artifact format.
pub fn inspect_artifact(data: &[u8]) -> Result<Option<ArtifactInspection>, ArtifactError> {
    if data.len() > MAX_INPUT_BYTES {
        return Err(ArtifactError::LimitExceeded(
            "artifact input exceeds 32 MiB limit",
        ));
    }

    let trimmed = trim_ascii_whitespace(data);
    if trimmed.is_empty() {
        return Ok(None);
    }

    #[cfg(feature = "attestation")]
    if attestation::candidate(trimmed)
        && let Some(objects) = attestation::inspect(data)?
    {
        return Ok(Some(ArtifactInspection {
            byte_size: data.len(),
            warnings: Vec::new(),
            objects,
        }));
    }

    #[cfg(feature = "keys")]
    if keys::candidate(trimmed)
        && let Some(objects) = keys::inspect(data)?
    {
        return Ok(Some(ArtifactInspection {
            byte_size: data.len(),
            warnings: Vec::new(),
            objects,
        }));
    }

    Ok(None)
}

#[cfg_attr(not(any(feature = "attestation", feature = "keys")), allow(dead_code))]
fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}
