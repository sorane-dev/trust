# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

1. Use GitHub Private Vulnerability Reporting (Security Advisories) on [`sorane-dev/trust`](https://github.com/sorane-dev/trust/security/advisories/new).
2. Include minimal reproduction inputs (X.509 certificate, CMS `SignedData`, RFC 3161 token, or CRL/OCSP fixture), expected vs actual behavior, and impact assessment.

## Security Invariants

- **Memory safety**: `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Sans-IO & bounded parsing**: Zero network I/O; strict size limits on certificates, CMS payloads, CRLs, and OCSP responses.
- **Separation of integrity vs trust**: Cryptographic signature integrity (`SignatureCheck`) is strictly separated from PKI certificate-path & revocation validation (`SignerTrust`).

## Trust-Anchor Governance

Bundled Japanese government CA presets (`assets/trust_anchors/public-documents.json`) pin DER certificates with SHA-256 fingerprints and official source URLs (GPKI, Japan Government Root CA, LGPKI, MOJ Commercial Registration CA, JPKI). Trust-anchor updates require:

1. Verification against the issuing authority's published fingerprint page (`fingerprint_source`)
2. Passing SHA-256 integrity checks in automated tests
3. Explicit release-note disclosure of added, rotated, or retired CA roots and intermediates
