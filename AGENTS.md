# AGENTS.md — `sorane-dev/trust`

This repository provides `sorane-trust` (X.509, PKI, CMS/CAdES, RFC 3161, eIDAS TLv6/LoTE, JAdES, C2PA/`COSE_Sign1`, PQC, Japanese public CAs) and `sorane-trust-artifacts` (non-X.509 cryptographic artifact inspection and encryption).

- **Conformance Tier**: Tier 2 (Crypto / CBOM)
- **License**: `MIT OR Apache-2.0` (clean-room only; never copy code from `AGPL-3.0-only` or CLA-restricted repositories)

## Normative Hierarchy

Follow the `sorane-dev` English-canonical normative hierarchy hosted in [`sorane-dev/sorane`](https://github.com/sorane-dev/sorane):

1. **`SORANE-SEC-GL`**: https://sorane.dev/security/toc.html
2. **`SORANE-ARCH`**: https://sorane.dev/architecture/toc.html
3. **`SORANE-CODE`**: https://sorane.dev/coding-practice/toc.html

## Repository Invariants

- **Acyclic dependency rule (`ARCH-LIC-02`)**: `sorane-trust` MUST NOT depend on XML or PDF crates.
- **Memory safety & Sans-IO (`CODE-RUST-01`, `CODE-RUST-02`)**: Preserve `#![forbid(unsafe_code)]`, `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`, caller-injected clock/RNG/trust anchors, and `wasm32-unknown-unknown` compatibility.
- **Integrity vs. trust separation (`CODE-RUST-04`)**: Never collapse cryptographic signature validity and PKI path/revocation trust into a single boolean; redact secret key material from `Debug`/display output.
- **Trust anchors**: Verify official fingerprints before modifying bundled Japanese public CA or EU LOTL/TSL anchors and record provenance in the PR.

## Local Verification

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked --workspace --target wasm32-unknown-unknown --lib
cargo test --locked --workspace
```
