# sorane-trust

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Rust foundation for:

- **X.509 & EUDI Wallet certificate inspection** (`parse_x509_der`, `parse_x509_base64`, `parse_qc_statements_from_der` for ETSI EN 319 412-5 `QCStatements`, `parse_semantic_identifier` for EN 319 412-1, `parse_authority_access_from_der` for AIA/CDP, `inspect_eudi_wallet_cert_profile` for ETSI TS 119 412-6)
- **Explicit offline PKI path & revocation validation** (`CertificateValidator`, `TimestampValidator`, `VerifyOptions::from_trust_list_pool`, large EU TL anchor pools up to `MAX_TRUST_ANCHORS`, direct end-entity trust anchors, configurable `SigningEkuPolicy`, revocation freshness checks, optional experimental PQC ML-DSA / SLH-DSA via `experimental-pqc`)
- **CMS / CAdES Baseline verification & Sans-IO 2-phase signing** (`verify_cades_detached`, `CmsSigner`, `PreparedCmsSignature::finalize_cades`, `upgrade_cms_to_cades_lt_lta`, `build_cades_ats_v3_hash_index` for CAdES Baseline B-B / B-T / B-LT / B-LTA per ETSI EN 319 122-1, ESS `signing-certificate-v2`, RFC 6211 `CMSAlgorithmProtection`, RSASSA-PSS, and embedded CRL/OCSP LTV material)
- **RFC 3161 timestamp request building & token verification** (`build_timestamp_req_der` with SHA-2 & SHA-3, `verify_timestamp_token`)
- **Zero-upload LTV evidence bundles** (`LtvEvidenceBundle`, `LtvUpgradeRequest`)
- **Format-agnostic Trust List & LoTE model + JAdES Baseline B 2-phase builder** (`TrustListSnapshot`, `VerifiedTrustList`, `TrustListPool`, `verify_lotl_pivot_chain`, `verify_pinned_der_entries`, ETSI TS 119 602 JSON LoTE, Compact JAdES Baseline B verification via `verify_compact_jades` / `verify_compact_jades_with_validator`, and Sans-IO 2-phase Compact JAdES signing via `prepare_compact_jades` / `PreparedCompactJades::finalize` / `finalize_der_ecdsa`)
- **eIDAS qualification, ETSI validation report IR & signing pre-flight checks** (`determine_certificate_qualification`, `evaluate_eidas_signature`, `determine_timestamp_qualification`, `EidasValidationReport`, `CryptoPolicy`, and `check_signing_preflight` for pre-signing certificate, algorithm, eIDAS QES/QESeal, and C2PA eligibility checks)
- **C2PA Content Credentials PKI & `COSE_Sign1` verification + 2-phase builder** (`parse_c2pa_trust_list_pem`, `parse_c2pa_trust_list_json`, `load_c2pa_trust_lists_into_pool`, `inspect_c2pa_cert_profile`, `SigningEkuPolicy::C2paClaimSigning`, and zero-dependency RFC 9052 `COSE_Sign1` verification & 2-phase building via `verify_cose_sign1` / `prepare_cose_sign1` / `PreparedCoseSign1::build_sig_tst2_request` / `finalize` with `x5chain`, `sigTst2`, `rVals` OCSP/CRL stapling, and `"pad"` — zero media/JUMBF dependencies)
- **Bundled Japanese public-document CA trust anchors** (`jp-trust-anchors`: GPKI / LGPKI / MOJ CRCA / JPKI, also bridgeable into `TrustListPool` via `VerifiedTrustList::from_jp_bundled_presets`)

Shared across [`sorane-pdf`](https://github.com/sorane-dev/pdf) (PAdES) and [`sorane-xml`](https://github.com/sorane-dev/xml) (XMLDSig / XAdES), with zero dependency on XML or PDF parsers and full `wasm32-unknown-unknown` compatibility.

## Workspace Crates

- [`sorane-trust`](Cargo.toml) (`v0.2.1`): X.509, PKI path/revocation validation, CMS/CAdES, RFC 3161 timestamps, Trust Lists/LoTE, JAdES, eIDAS, EUDI Wallet, C2PA/`COSE_Sign1`, and Japanese public CA trust anchors.
- [`sorane-trust-artifacts`](crates/sorane-trust-artifacts/Cargo.toml) (`v0.1.0`): Clean-room, Sans-IO, `wasm32-unknown-unknown`-compatible cryptographic artifact inspection & encryption (`keys`: JWK/JWKS & OpenSSH keys/certs; `attestation`: Sigstore bundles, DSSE, in-toto/SLSA; `openpgp-sym`: RFC 9580 OpenPGP v6 AES-256-GCM AEAD; `age`: `age-encryption.org/v1` X25519 / `ssh-ed25519` / ML-KEM-768 hybrid).

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `jp-trust-anchors` | Yes | Embeds pinned Japanese public-document root & intermediate CA DER certificates (GPKI, LGPKI, MOJ CRCA, JPKI) |
| `verification` | No | Enables X.509 path & revocation validation (`certval`), CMS `SignedData` verification & signing, and RFC 3161 timestamp verification |
| `signing` | No | Alias enabling detached CMS signing (`verification`) |
| `experimental-pqc` | No | Enables experimental ML-DSA / SLH-DSA verification via `certval/pqc` |

## Development

```sh
cargo fmt --all --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked --all-features
cargo test --locked --no-default-features
cargo check --locked --target wasm32-unknown-unknown --all-features --lib
```

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and trust-anchor governance.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
