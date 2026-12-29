# sorane-trust

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Rust foundation for:

- **X.509 & EUDI Wallet certificate inspection** (`parse_x509_der`, `parse_x509_base64`, `parse_qc_statements_from_der` for ETSI EN 319 412-5 `QCStatements`, `parse_semantic_identifier` for EN 319 412-1, `parse_authority_access_from_der` for AIA/CDP, `inspect_eudi_wallet_cert_profile` for ETSI TS 119 412-6)
- **Explicit offline PKI path & revocation validation** (`CertificateValidator`, `TimestampValidator`, `VerifyOptions::from_trust_list_pool`, large EU TL anchor pools up to `MAX_TRUST_ANCHORS`, direct end-entity trust anchors, configurable `SigningEkuPolicy`, revocation freshness checks, optional experimental PQC ML-DSA / SLH-DSA via `experimental-pqc`)
- **CMS / CAdES Baseline verification & Sans-IO detached CMS signing** (`verify_cades_detached` for CAdES Baseline B-B / B-T / B-LT / B-LTA per ETSI EN 319 122-1, `CmsSigner`, `PreparedCmsSignature`, `sign_detached_cms`, `prepare_detached_cms`, ESS `signing-certificate-v2`, RFC 6211 `CMSAlgorithmProtection`)
- **RFC 3161 timestamp request building & token verification** (`build_timestamp_req_der` with SHA-2 & SHA-3, `verify_timestamp_token`)
- **Zero-upload LTV evidence bundles** (`LtvEvidenceBundle`, `LtvUpgradeRequest`)
- **Format-agnostic Trust List & LoTE model** (`TrustListSnapshot`, `VerifiedTrustList`, `TrustListPool` with LoTE JWK `kid` / SKI / category lookup, `ServiceHistoryEntry`, `ServiceInformationExtensions`, `verify_lotl_pivot_chain`, `verify_pinned_der_entries` — supporting ETSI TS 119 612 v2.4.1 / TLv6 via `sorane-xml` and ETSI TS 119 602 JSON LoTE + Compact JAdES Baseline B with pinned signer or full `x5c` PKI chain validation via `verify_compact_jades_with_validator` / `verify_and_parse_jades_lote_with_validator`)
- **eIDAS qualification & ETSI validation report IR** (`determine_certificate_qualification`, `evaluate_eidas_signature`, `determine_timestamp_qualification`, `EidasValidationReport`, `CryptoPolicy` aligned with ETSI TS 119 615, TS 119 172-4, EN 319 102-1, TS 119 102-2, TS 119 312, and CIR (EU) 2025/1945)
- **C2PA Content Credentials PKI & `COSE_Sign1` verification** (`parse_c2pa_trust_list_pem`, `parse_c2pa_trust_list_json`, `load_c2pa_trust_lists_into_pool`, `inspect_c2pa_cert_profile`, `SigningEkuPolicy::C2paClaimSigning` for `c2pa-kp-claimSigning`, and zero-dependency RFC 9052 `COSE_Sign1` verification via `verify_cose_sign1` with `x5chain`, `sigTst2` / `sigTst` RFC 3161 timestamps, and `rVals` OCSP/CRL stapling — zero media/JUMBF dependencies)
- **Bundled Japanese public-document CA trust anchors** (`jp-trust-anchors`: GPKI / LGPKI / MOJ CRCA / JPKI, also bridgeable into `TrustListPool` via `VerifiedTrustList::from_jp_bundled_presets`)

Shared across [`sorane-pdf`](https://github.com/sorane-dev/pdf) (PAdES) and [`sorane-xml`](https://github.com/sorane-dev/xml) (XMLDSig / XAdES), with zero dependency on XML or PDF parsers and full `wasm32-unknown-unknown` compatibility.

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
