# Changelog

All notable changes to `sorane-trust` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-31

### Security & Fixed

- **CMS, PKI, COSE, JAdES, LOTL & Artifact Hardening (PR #11, #13)**
  - Bound preserved `raw_signed_attrs` strictly to each `SignerInfo` signature with canonical `Attributes` multiset equality to prevent cross-`SignerInfo` CMS signature forgery.
  - Verified embedded CRL signatures (and `crlSign` KeyUsage) against the leaf's issuing certificate before trusting `thisUpdate`, replaced blind `0x18` OCSP scanning with structural RFC 6960 parsing, and rejected future revocation timestamps.
  - Hardened `COSE_Sign1` (protected-only `alg`, conflicting `33`/`"x5chain"` rejection, removed raw-payload `sigTst` fallback, RFC 9052 `crit` validation) and `JAdES` `crit` enforcement.
  - Enforced `signer_cert_sha256` binding and LOTL `tsl_type` checks in `verify_lotl_pivot_chain`, prevented `Some(n) -> None` rollback in `TrustListPool`, and normalized pool keys.
  - Hardened CAdES `BaselineT` / `BaselineLt` / `BaselineLta` classification to require verified TSA trust, structurally valid LTV artifacts, and cryptographically verified `archive-time-stamp-v3`/`v2` tokens.
  - Passed signer RSA modulus bit length and signature algorithms to `CryptoPolicy` in `evaluate_eidas_signature`, tightened `decode_standard_base64`, bounded LoTE X.509 extraction with `HashSet` deduplication, and fixed minimal `0x83` 3-byte DER length encoding.
  - In `sorane-trust-artifacts` `0.1.1`: sanitized Rekor `logIndex` / proof hash counts in Mermaid graphs, fixed 32-bit `wasm32` integer overflow panics in SSH/OpenPGP parsers, bounded binary OpenPGP / `age` inputs, and sanitized OpenPGP literal-data filenames.

### Added

- Added `load_c2pa_trust_lists_into_pool_pinned` (constant-time SHA-256 trust-list pinning) and `is_safe_http_url` (with AIA/CDP/PDS/LoTE URI filtering).
- Added `deny.toml`, CI `security-gates` (`actionlint`, `cargo-deny`, `cargo-audit`), CodeQL, Dependabot, and standalone `fuzz/` targets.

## [0.2.1] - 2026-12-29

### Added

- **Sans-IO CAdES Baseline B-LT / B-LTA builder & post-signing upgrader (`cms_sign`, PR #7)**
  - Added `SignatureAlgorithm::RsaPssSha256` / `RsaPssSha384` / `RsaPssSha512` and `policy_identifier()`.
  - Added CAdES signed attributes `content_mime_type` (`0.4.0.1733.2.1`) and `signature_policy` (`CadesSignaturePolicy`, `1.2.840.113549.1.9.16.2.15`) to `CmsSignOptions`.
  - Added `CadesLtvAttachments`, `PreparedCmsSignature::finalize_cades`, `PreparedCmsSignature::build_signature_timestamp_req`, `upgrade_cms_to_cades_lt_lta` (in-place Sans-IO B-B → B-T / B-LT / B-LTA upgrade embedding `SignedData.certificates`, `SignedData.crls` with CRLs + RFC 5652 `id-ri-ocsp-response` OCSP responses, `signature-time-stamp`, and `archive-time-stamp-v3`), and `build_cades_ats_v3_hash_index`.
- **Sans-IO Compact JAdES Baseline B 2-phase builder (`jades`, PR #7)**
  - Added `JadesAlgorithm`, `JadesSignOptions`, `PreparedCompactJades`, `prepare_compact_jades`, `sign_compact_jades_with`, and zero-dependency `der_ecdsa_sig_to_p1363` / `PreparedCompactJades::finalize_der_ecdsa` for external KMS/HSM ECDSA signers returning ASN.1 DER signatures.
- **Sans-IO C2PA `COSE_Sign1` 2-phase builder (`cose`, PR #7)**
  - Added `CoseSign1Options`, `PreparedCoseSign1`, `prepare_cose_sign1`, `sign_cose_sign1_with`, `PreparedCoseSign1::countersign_tbs`, `PreparedCoseSign1::build_sig_tst2_request`, `finalize`, and `finalize_der_ecdsa` with CBOR Tag 18, protected `x5chain` (label `33`), C2PA v2 `sigTst2`, `rVals` (`ocspVals` / `crlVals`), and optional `"pad"` reservation bytes.
- **Signing Pre-flight Eligibility Checks (`preflight`, PR #7)**
  - Added `SigningTargetProfile` (`DocumentSigning`, `EidasQualifiedSignature`, `EidasQualifiedSeal`, `C2paClaimSigning`, `CawgIdentitySigning`), `SigningPreflightInput`, `SigningPreflightReport`, and `check_signing_preflight` to validate validity windows, BasicConstraints, KeyUsage, EKU policy, RSA modulus bits & `CryptoPolicy` (`ETSI TS 119 312`), `QCStatements`, C2PA certificate profiles, and optional `TrustListPool` chain/qualification readiness before invoking an external signer.

## [0.2.0] - 2026-12-29

### Added

- **Format-agnostic Trust List & LoTE domain model (`trust_list`, `lote`, PR #1, #2, #3)**
  - `TrustListSnapshot`, `TrustServiceRecord`, `TrustServiceCategory` (covering ETSI TS 119 612 v2.4.1 / TLv6, EUDI Wallet ETSI TS 119 602 LoTE, and C2PA), `TrustServiceState`, `TrustListPointer`, `ServiceDigitalIdentity`, `ServiceHistoryEntry` with `status_at`, and `ServiceInformationExtensions` (`AdditionalServiceInfo`, `QualificationRule`, `QualificationCriteria`).
  - `VerifiedTrustList` (enforcing ETSI TS 119 615 `NextUpdate` freshness policy), `TrustListPool` (with monotonic sequence-number rollback protection, O(1) certificate SHA-256 lookup, LoTE JWK `kid` / SKI / category lookup, and `VerifiedTrustList::from_jp_bundled_presets`).
  - `verify_lotl_pivot_chain` for Sans-IO LOTL key-rotation pivot verification, `PinningEntry` / `verify_pinned_der_entries` for SHA-256 trust-anchor pinning manifests, `parse_iso8601_utc_unix`, and bounded `parse_pem_certificates`.
  - Zero-dependency ETSI TS 119 602 JSON LoTE parser (`parse_lote_json`, `verify_and_parse_jades_lote`, `verify_and_parse_jades_lote_with_validator`).
- **Compact JAdES Baseline B verifier (`jades`, PR #2, #3)**
  - Bounded pure-Rust `parse_compact_jades`, `encode_base64url` / `decode_base64url`, `verify_compact_jades` (pinned signer set), and `verify_compact_jades_with_validator` (`x5c` PKI chain validation + optional eIDAS qualification evaluation) supporting `RS*`, `PS*`, and `ES*`.
- **X.509 eIDAS extensions & EUDI Wallet profile inspection (`x509`, `certificate`, `eudi`, PR #2, #3)**
  - Zero-dependency `parse_qc_statements_from_der` (ETSI EN 319 412-5 `QCStatements`), `parse_semantic_identifier` / `extract_subject_semantic_identifiers_from_der` (ETSI EN 319 412-1), and `parse_authority_access_from_der` (AIA / CDP), wired into `EmbeddedCertificate`.
  - `inspect_eudi_wallet_cert_profile` (`EudiCertRole`, `EudiCertProfileReport`) for ETSI TS 119 412-6 EUDI Wallet entity certificate profiles.
- **Large Trust-Anchor PKI & eIDAS Qualification Engine (`pki`, `validation`, `eidas`, PR #2, #3)**
  - Expanded PKI trust-anchor limits (`MAX_TRUST_ANCHORS = 4_096`, `MAX_TRUST_ANCHOR_TOTAL_BYTES = 64 MiB`) with Subject DN DER indexing for aggregated EU Member State Trusted Lists.
  - Added direct non-CA end-entity trust anchors (`allow_end_entity_trust_anchors`, `CertificatePathReport::direct_trust_anchor`, `matched_anchor_sha256`), `SigningEkuPolicy` (`StrictDocumentSigning`, `EidasQualified`, `C2paClaimSigning`), and `revocation_freshness_max_age_seconds` (e.g., 24h per CIR (EU) 2025/1945).
  - Connected `VerifyOptions` with `TrustListPool` (`VerifyOptions::from_trust_list_pool`, `with_trust_list_pool`, `with_eidas_defaults`, `with_c2pa_defaults`, `with_eku_policy`, `with_allow_end_entity_trust_anchors`, `with_revocation_freshness_max_age`).
  - Added `determine_certificate_qualification`, `determine_timestamp_qualification`, `evaluate_eidas_signature`, `EidasValidationReport` (`ETSI EN 319 102-1` / `TS 119 102-2` IR), and `CryptoPolicy` (`ETSI TS 119 312`).
- **CAdES Baseline Detached Verifier (`cades`, PR #3)**
  - `verify_cades_detached` / `verify_cades_detached_slices`, `CadesLevel` (`BasicCms`, `BaselineB`, `BaselineT`, `BaselineLt`, `BaselineLta`), `CadesSignedAttributes`, `CadesUnsignedArtifacts`, and `CadesVerificationReport` with embedded LTV extraction (`SignedData.crls`, OCSP `OtherRevocationInfoFormat` / `BasicOCSPResponse`, `certificate-values`, `revocation-values`), RFC 3161 `signature-time-stamp` PoE verification, and optional `EidasValidationReport`.
- **C2PA Content Credentials PKI & Zero-Dependency `COSE_Sign1` Verifier (`c2pa`, `cose`, PR #5)**
  - `parse_c2pa_trust_list_pem`, `parse_c2pa_trust_list_json`, `load_c2pa_trust_lists_into_pool`, and `inspect_c2pa_cert_profile` (`C2paCertRole`, `C2paAssuranceLevel`, `C2paCertProfileReport`) for C2PA Technical Specification 2.2–2.5 & C2PA Certificate Policy v0.2 (`c2pa-kp-claimSigning`, Assurance Level, CPL Record ID).
  - Zero-dependency bounded RFC 9052 `COSE_Sign1` parser and verifier (`parse_cose_sign1`, `verify_cose_sign1`, `build_cose_sign1_tbs`, `build_c2pa_countersign_tbs`) supporting `ES*`/`PS*`/`RS*`, `x5chain` (label `33` preferred over `"x5chain"`), `sigTst2`/`sigTst` RFC 3161 timestamps, and `rVals` OCSP/CRL stapling.

## [0.1.0] - 2026-12-28

### Added

- Initial standalone extraction of `sorane-trust` (ADR-001): clean-room, `#![forbid(unsafe_code)]`, Sans-IO X.509 DER metadata parser, offline `certval` PKI & revocation validation, CMS `SignedData` verification & two-phase detached CMS signing, RFC 3161 timestamp request builder & verifier, zero-upload LTV evidence bundles, and bundled Japanese public-document CA trust anchors (`GPKI`, `LGPKI`, `MOJ CRCA`, `JPKI`) with full `wasm32-unknown-unknown` support.

[0.2.2]: https://github.com/sorane-dev/trust/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/sorane-dev/trust/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/sorane-dev/trust/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sorane-dev/trust/releases/tag/v0.1.0
