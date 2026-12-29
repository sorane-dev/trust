# sorane-trust-artifacts

Clean-room, `#![forbid(unsafe_code)]`, Sans-IO, `wasm32-unknown-unknown`-compatible cryptographic artifact inspection and encryption companion crate to [`sorane-trust`](../../README.md).

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `keys` | Yes | Offline, read-only JWK / JWKS and OpenSSH public key & certificate inspection (private/symmetric material redacted) |
| `attestation` | Yes | Offline, read-only Sigstore Bundle (v0.1–v0.3, `.intoto.jsonl`), DSSE envelope, and in-toto / SLSA provenance inspection using `sorane-trust::parse_x509_der` |
| `openpgp-sym` | Yes | RFC 9580 OpenPGP v6 SKESK + v2 SEIPD (AES-256-GCM AEAD) encryption/decryption and ASCII armor / packet inspection |
| `age` | Yes | `age-encryption.org/v1` encryption & decryption (`age1...` X25519, `ssh-ed25519`, and hybrid post-quantum `age1pq1...` ML-KEM-768) |

## Scope Note

Legacy rPGP-based OpenPGP v4 public-key certificate / envelope operations (`openpgp_certificate` / `openpgp_envelope`) are intentionally excluded from `v0.1.0` so this crate maintains zero OS RNG dependencies and unconditional `wasm32-unknown-unknown` compatibility. Callers inject randomness via `&mut dyn FnMut(&mut [u8])`.

## License

Licensed under either the [MIT license](../../LICENSE-MIT) or the [Apache License, Version 2.0](../../LICENSE-APACHE), at your option.
