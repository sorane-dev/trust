# sorane-trust

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO Rust foundation for:

- **X.509 certificate inspection** (`parse_x509_der`, `parse_x509_base64`)
- **Explicit offline PKI path & revocation validation** (`CertificateValidator`, `TimestampValidator`, optional experimental PQC ML-DSA / SLH-DSA via `experimental-pqc`)
- **CMS `SignedData` verification & Sans-IO detached CMS signing** (`CmsSigner`, `PreparedCmsSignature`, `sign_detached_cms`, `prepare_detached_cms`, ESS `signing-certificate-v2`, RFC 6211 `CMSAlgorithmProtection`)
- **RFC 3161 timestamp request building & token verification** (`build_timestamp_req_der` with SHA-2 & SHA-3, `verify_timestamp_token`)
- **Zero-upload LTV evidence bundles** (`LtvEvidenceBundle`, `LtvUpgradeRequest`)
- **Format-agnostic Trust List model** (`TrustListSnapshot`, `TrustServiceRecord`, `TrustServiceCategory`, `TrustServiceState` — shared target for ETSI TS 119 612 XML via `sorane-xml` and ETSI TS 119 602 JSON LoTE without adding XML dependencies)
- **Bundled Japanese public-document CA trust anchors** (`jp-trust-anchors`: GPKI / LGPKI / MOJ CRCA / JPKI)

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
