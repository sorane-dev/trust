// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error type returned by `sorane-trust-artifacts` operations.

use std::fmt;

/// Error produced when inspecting, encrypting, or decrypting cryptographic artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactError {
    /// Input exceeded a safety bound.
    LimitExceeded(&'static str),
    /// Input could not be parsed or failed validation.
    InvalidInput(String),
    /// Cryptographic operation or authentication check failed.
    Crypto(String),
    /// Requested operation uses an unsupported format or algorithm version.
    Unsupported(String),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LimitExceeded(msg) => f.write_str(msg),
            Self::InvalidInput(msg) | Self::Crypto(msg) | Self::Unsupported(msg) => {
                f.write_str(msg)
            }
        }
    }
}

impl std::error::Error for ArtifactError {}
