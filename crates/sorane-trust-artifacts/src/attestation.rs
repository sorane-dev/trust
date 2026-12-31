// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline, read-only inspection of Sigstore Bundles (`v0.1`–`v0.3`, including
//! GitHub Artifact Attestations `.intoto.jsonl`), DSSE envelopes, and
//! in-toto Attestation Statements (SLSA provenance).
//!
//! Embedded X.509 certificates are parsed via [`sorane_trust::parse_x509_der`]
//! with zero dependency on external `der` / `x509-cert` crates.

use std::fmt::Write;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

use crate::{ArtifactError, ArtifactKind, ArtifactObject, MAX_ROWS, model::hex_lower};

const SIGSTORE_MEDIA_PREFIX: &str = "application/vnd.dev.sigstore.bundle";
const INTOTO_STATEMENT_PREFIX: &str = "https://in-toto.io/Statement/";
const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const MAX_JSONL_BUNDLES: usize = 16;

/// Title of the attested subjects table in Sigstore/in-toto observations.
pub const SUBJECTS_TABLE_TITLE: &str = "Attested subjects";
/// Title of the Rekor transparency log entries table.
pub const TLOG_TABLE_TITLE: &str = "Transparency log entries (Rekor)";
/// Title of the DSSE signatures table.
pub const DSSE_SIGS_TABLE_TITLE: &str = "DSSE signatures";

/// Fast, strict candidate check so ordinary JSON / CycloneDX files continue to other readers.
pub(crate) fn candidate(trimmed: &[u8]) -> bool {
    if !trimmed.starts_with(b"{") {
        return false;
    }
    let prefix_len = trimmed.len().min(4096);
    let Ok(head) = std::str::from_utf8(&trimmed[..prefix_len]) else {
        return false;
    };
    head.contains(SIGSTORE_MEDIA_PREFIX)
        || head.contains(INTOTO_STATEMENT_PREFIX)
        || head.contains(INTOTO_PAYLOAD_TYPE)
}

pub(crate) fn inspect(data: &[u8]) -> Result<Option<Vec<ArtifactObject>>, ArtifactError> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return Ok(None);
    }

    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return Ok(decode_value(&value, "File bytes", data.len()).map(|obj| vec![obj]));
    }

    // Fallback: JSON Lines (e.g. GitHub Artifact Attestations `.intoto.jsonl`).
    let mut objects_out = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if objects_out.len() >= MAX_JSONL_BUNDLES {
            break;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            return Ok(None);
        };
        let Some(obj) = decode_value(&value, &format!("JSONL entry {}", idx + 1), line.len())
        else {
            return Ok(None);
        };
        objects_out.push(obj);
    }
    if objects_out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(objects_out))
    }
}

fn decode_value(value: &Value, source: &str, byte_size: usize) -> Option<ArtifactObject> {
    let obj = value.as_object()?;
    if obj
        .get("mediaType")
        .and_then(Value::as_str)
        .is_some_and(|mt| mt.starts_with(SIGSTORE_MEDIA_PREFIX))
    {
        return Some(decode_sigstore_bundle(value, source, byte_size));
    }
    if obj
        .get("_type")
        .and_then(Value::as_str)
        .is_some_and(|ty| ty.starts_with(INTOTO_STATEMENT_PREFIX))
    {
        let mut out = ArtifactObject::new(ArtifactKind::InTotoAttestation, source, byte_size);
        populate_intoto_statement(&mut out, value);
        return Some(out);
    }
    if obj
        .get("payloadType")
        .and_then(Value::as_str)
        .is_some_and(|pt| pt == INTOTO_PAYLOAD_TYPE)
        && obj.get("payload").and_then(Value::as_str).is_some()
        && obj.get("signatures").and_then(Value::as_array).is_some()
    {
        let mut out = ArtifactObject::new(ArtifactKind::InTotoAttestation, source, byte_size);
        populate_dsse_envelope(&mut out, value);
        return Some(out);
    }
    None
}

fn decode_sigstore_bundle(value: &Value, source: &str, byte_size: usize) -> ArtifactObject {
    let mut object = ArtifactObject::new(ArtifactKind::SigstoreBundle, source, byte_size);
    if let Some(mt) = value.get("mediaType").and_then(Value::as_str) {
        object.field("Media type", mt);
    }
    object.field(
        "Verification notice",
        "Offline observation only; Fulcio certificate chain, Rekor inclusion proof, and signature trust are not verified",
    );

    if let Some(vm) = value.get("verificationMaterial") {
        // 1. Single Fulcio certificate (v0.3) or certificate chain (v0.1/v0.2)
        if let Some(raw) = vm
            .get("certificate")
            .and_then(|c| c.get("rawBytes"))
            .and_then(Value::as_str)
        {
            attach_certificate(&mut object, raw, "Fulcio signing certificate");
        }
        if let Some(chain) = vm
            .get("x509CertificateChain")
            .and_then(|c| c.get("certificates"))
            .and_then(Value::as_array)
        {
            for (idx, item) in chain.iter().take(8).enumerate() {
                if let Some(raw) = item.get("rawBytes").and_then(Value::as_str) {
                    attach_certificate(
                        &mut object,
                        raw,
                        &format!("Signing certificate chain #{}", idx + 1),
                    );
                }
            }
        }
        if let Some(key_hint) = vm
            .get("publicKey")
            .and_then(|k| k.get("hint"))
            .and_then(Value::as_str)
        {
            object.field("Public key hint", key_hint);
        }

        // 2. Rekor transparency log entries
        if let Some(entries) = vm.get("tlogEntries").and_then(Value::as_array)
            && !entries.is_empty()
        {
            let table = object.table(
                TLOG_TABLE_TITLE,
                &[
                    "Log index",
                    "Kind / version",
                    "Integrated time (Unix)",
                    "Tree size",
                    "Proof hashes",
                    "Log ID (hex)",
                ],
                entries.len(),
            );
            for entry in entries.iter().take(MAX_ROWS) {
                let log_index = scalar_str(entry.get("logIndex"));
                let kind_ver = entry
                    .get("kindVersion")
                    .map(|kv| {
                        format!(
                            "{} v{}",
                            kv.get("kind").and_then(Value::as_str).unwrap_or("?"),
                            kv.get("version").and_then(Value::as_str).unwrap_or("?")
                        )
                    })
                    .unwrap_or_default();
                let integrated = scalar_str(entry.get("integratedTime"));
                let tree_size = entry
                    .get("inclusionProof")
                    .map(|p| scalar_str(p.get("treeSize")))
                    .unwrap_or_default();
                let proof_hashes = entry
                    .get("inclusionProof")
                    .and_then(|p| p.get("hashes"))
                    .and_then(Value::as_array)
                    .map(|h| h.len().to_string())
                    .unwrap_or_else(|| "0".into());
                let log_id = entry
                    .get("logId")
                    .and_then(|id| id.get("keyId"))
                    .and_then(Value::as_str)
                    .and_then(|b64| STANDARD.decode(b64).ok())
                    .map(|bytes| hex_lower(&bytes))
                    .unwrap_or_default();
                table.rows.push(vec![
                    log_index,
                    kind_ver,
                    integrated,
                    tree_size,
                    proof_hashes,
                    log_id,
                ]);
            }
        }

        // 3. RFC 3161 timestamps (lightweight observation: DER size + SHA-256 via sorane-trust)
        if let Some(timestamps) = vm
            .get("timestampVerificationData")
            .and_then(|t| t.get("rfc3161Timestamps"))
            .and_then(Value::as_array)
        {
            object.field("RFC 3161 timestamps", timestamps.len());
            for (idx, ts) in timestamps.iter().take(4).enumerate() {
                if let Some(raw) = ts.get("signedTimestamp").and_then(Value::as_str) {
                    match STANDARD.decode(raw) {
                        Ok(der) => {
                            let mut obs = ArtifactObject::new(
                                ArtifactKind::TimestampToken,
                                format!("RFC 3161 timestamp #{}", idx + 1),
                                der.len(),
                            );
                            obs.field("DER bytes", der.len());
                            obs.field("SHA-256", sorane_trust::sha256_hex(&der));
                            object.embedded.push(obs);
                        }
                        Err(_) => object
                            .warnings
                            .push(format!("Invalid base64 in RFC 3161 timestamp #{}", idx + 1)),
                    }
                }
            }
        }
    }

    // 4. Payload: DSSE envelope or raw messageSignature
    if let Some(dsse) = value.get("dsseEnvelope") {
        populate_dsse_envelope(&mut object, dsse);
    } else if let Some(msg_sig) = value.get("messageSignature") {
        if let Some(digest) = msg_sig.get("messageDigest") {
            let alg = digest
                .get("algorithm")
                .and_then(Value::as_str)
                .unwrap_or("unspecified");
            let val = digest
                .get("digest")
                .and_then(Value::as_str)
                .and_then(|b64| STANDARD.decode(b64).ok())
                .map(|b| hex_lower(&b))
                .unwrap_or_default();
            object.field("Message digest", format!("{alg} · {val}"));
        }
        if let Some(sig) = msg_sig
            .get("signature")
            .and_then(Value::as_str)
            .and_then(|b64| STANDARD.decode(b64).ok())
        {
            object.field("Message signature bytes", sig.len());
        }
    }

    object
}

fn attach_certificate(object: &mut ArtifactObject, b64: &str, source: &str) {
    let Ok(der) = STANDARD.decode(b64) else {
        object.warnings.push(format!("Invalid base64 in {source}"));
        return;
    };
    let Some(summary) = sorane_trust::parse_x509_der(&der) else {
        object
            .warnings
            .push(format!("Could not decode DER X.509 in {source}"));
        return;
    };
    let mut cert_obj = ArtifactObject::new(ArtifactKind::X509Certificate, source, der.len());
    if let Some(subject) = &summary.subject {
        cert_obj.field("Subject", subject);
    }
    if let Some(issuer) = &summary.issuer {
        cert_obj.field("Issuer", issuer);
    }
    if let Some(serial) = &summary.serial_number {
        cert_obj.field("Serial number", serial);
    }
    if let Some(not_before) = &summary.not_before {
        cert_obj.field("Not before", not_before);
    }
    if let Some(not_after) = &summary.not_after {
        cert_obj.field("Not after", not_after);
    }
    if let Some(alg) = &summary.signature_algorithm {
        cert_obj.field("Signature algorithm", alg);
    }
    if let Some(hint) = &summary.authority_hint {
        cert_obj.field("Authority hint", hint);
    }
    cert_obj.field("SHA-256 fingerprint", sorane_trust::sha256_hex(&der));
    object.embedded.push(cert_obj);
}

fn populate_dsse_envelope(object: &mut ArtifactObject, dsse: &Value) {
    if let Some(pt) = dsse.get("payloadType").and_then(Value::as_str) {
        object.field("DSSE payload type", pt);
    }
    if let Some(sigs) = dsse.get("signatures").and_then(Value::as_array)
        && !sigs.is_empty()
    {
        let table = object.table(
            DSSE_SIGS_TABLE_TITLE,
            &["Signature #", "Key ID", "Signature bytes"],
            sigs.len(),
        );
        for (idx, sig) in sigs.iter().take(MAX_ROWS).enumerate() {
            let keyid = sig
                .get("keyid")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let sig_len = sig
                .get("sig")
                .and_then(Value::as_str)
                .and_then(|b64| STANDARD.decode(b64).ok())
                .map(|b| b.len().to_string())
                .unwrap_or_else(|| "invalid base64".into());
            table
                .rows
                .push(vec![format!("{}", idx + 1), keyid, sig_len]);
        }
    }
    if let Some(payload_b64) = dsse.get("payload").and_then(Value::as_str) {
        match STANDARD.decode(payload_b64) {
            Ok(bytes) => {
                object.field("DSSE payload bytes", bytes.len());
                if let Ok(stmt) = serde_json::from_slice::<Value>(&bytes) {
                    populate_intoto_statement(object, &stmt);
                } else {
                    object
                        .warnings
                        .push("DSSE payload is not valid JSON".into());
                }
            }
            Err(_) => {
                object
                    .warnings
                    .push("Invalid base64 in DSSE payload".into());
            }
        }
    }
}

fn populate_intoto_statement(object: &mut ArtifactObject, stmt: &Value) {
    if let Some(ty) = stmt.get("_type").and_then(Value::as_str) {
        object.field("Statement type", ty);
    }
    if let Some(pt) = stmt.get("predicateType").and_then(Value::as_str) {
        object.field("Predicate type", pt);
    }
    if let Some(subjects) = stmt.get("subject").and_then(Value::as_array)
        && !subjects.is_empty()
    {
        let table = object.table(
            SUBJECTS_TABLE_TITLE,
            &["Subject name", "Digest algorithm", "Digest value"],
            subjects.len(),
        );
        for subj in subjects.iter().take(MAX_ROWS) {
            let name = subj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Some(digests) = subj.get("digest").and_then(Value::as_object) {
                for (alg, val) in digests.iter().take(4) {
                    table.rows.push(vec![
                        name.clone(),
                        alg.clone(),
                        val.as_str().unwrap_or_default().to_owned(),
                    ]);
                }
            } else {
                table.rows.push(vec![name, String::new(), String::new()]);
            }
        }
    }

    if let Some(pred) = stmt.get("predicate") {
        if let Some(bt) = pred
            .get("buildDefinition")
            .and_then(|b| b.get("buildType"))
            .and_then(Value::as_str)
            .or_else(|| pred.get("buildType").and_then(Value::as_str))
        {
            object.field("SLSA build type", bt);
        }
        if let Some(builder) = pred
            .get("runDetails")
            .and_then(|r| r.get("builder"))
            .and_then(|b| b.get("id"))
            .and_then(Value::as_str)
            .or_else(|| {
                pred.get("builder")
                    .and_then(|b| b.get("id"))
                    .and_then(Value::as_str)
            })
        {
            object.field("SLSA builder ID", builder);
        }
        if let Some(inv_id) = pred
            .get("runDetails")
            .and_then(|r| r.get("metadata"))
            .and_then(|m| m.get("invocationId"))
            .and_then(Value::as_str)
        {
            object.field("SLSA invocation ID", inv_id);
        }
        if let Some(started) = pred
            .get("runDetails")
            .and_then(|r| r.get("metadata"))
            .and_then(|m| m.get("startedOn"))
            .and_then(Value::as_str)
        {
            object.field("Build started (UTC)", started);
        }
    }
}

fn scalar_str(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// Render a compact Mermaid `flowchart LR` provenance diagram connecting
/// attested subjects, predicate/builder, Fulcio identity, and Rekor transparency log.
pub fn mermaid_graph(object: &ArtifactObject) -> Option<String> {
    if !matches!(
        object.kind,
        ArtifactKind::SigstoreBundle | ArtifactKind::InTotoAttestation
    ) {
        return None;
    }
    let mut out = String::from("flowchart LR\n");
    let mut has_edges = false;

    let stmt_label = object
        .fields
        .iter()
        .find(|(k, _)| k == "Predicate type")
        .map(|(_, v)| sanitize_label(v))
        .unwrap_or_else(|| "in-toto Attestation".into());
    let _ = writeln!(out, "  stmt[\"{stmt_label}\"]");

    if let Some(subjects) = object
        .tables
        .iter()
        .find(|t| t.title == SUBJECTS_TABLE_TITLE)
    {
        for (idx, row) in subjects.rows.iter().take(4).enumerate() {
            let name = sanitize_label(row.first().map(String::as_str).unwrap_or("Subject"));
            let _ = writeln!(out, "  subj{idx}[\"Subject: {name}\"]");
            let _ = writeln!(out, "  subj{idx} --> stmt");
            has_edges = true;
        }
    }

    if let Some((_, builder)) = object.fields.iter().find(|(k, _)| k == "SLSA builder ID") {
        let _ = writeln!(out, "  builder[\"Builder: {}\"]", sanitize_label(builder));
        let _ = writeln!(out, "  stmt --> builder");
        has_edges = true;
    }

    if let Some((_, issuer)) = object
        .fields
        .iter()
        .find(|(k, _)| k == "Fulcio OIDC Issuer")
    {
        let _ = writeln!(out, "  fulcio[\"Fulcio: {}\"]", sanitize_label(issuer));
        let _ = writeln!(out, "  stmt --> fulcio");
        has_edges = true;
    }

    if let Some(tlog) = object.tables.iter().find(|t| t.title == TLOG_TABLE_TITLE)
        && let Some(first) = tlog.rows.first()
    {
        let idx_str = sanitize_label(first.first().map(String::as_str).unwrap_or("?"));
        let hashes = sanitize_label(first.get(4).map(String::as_str).unwrap_or("0"));
        let _ = writeln!(
            out,
            "  rekor[\"Rekor log #{idx_str} ({hashes} proof hashes)\"]"
        );
        let _ = writeln!(out, "  stmt --> rekor");
        has_edges = true;
    }

    has_edges.then_some(out)
}

fn sanitize_label(text: &str) -> String {
    text.chars()
        .take(44)
        .map(|ch| match ch {
            '"' => '”',
            '[' => '［',
            ']' => '］',
            '<' => '‹',
            '>' => '›',
            '&' => '＆',
            '\\' | '`' | '#' | ';' => ' ',
            ch if ch.is_control() => ' ',
            ch => ch,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn inspects_sigstore_bundle_dsse_and_mermaid() {
        let stmt = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": "sorane-trust.wasm",
                "digest": { "sha256": "deadbeef" }
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": { "buildType": "https://actions.github.io/buildtypes/workflow/v1" },
                "runDetails": {
                    "builder": { "id": "https://github.com/actions/runner" },
                    "metadata": { "invocationId": "inv-1" }
                }
            }
        });
        let payload = STANDARD.encode(serde_json::to_vec(&stmt).unwrap());
        let bundle = serde_json::json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "tlogEntries": [{
                    "logIndex": "42",
                    "kindVersion": { "kind": "dsse", "version": "0.0.1" },
                    "integratedTime": "1700000000",
                    "inclusionProof": { "treeSize": "100", "hashes": ["aa", "bb"] },
                    "logId": { "keyId": STANDARD.encode([1u8, 2, 3, 4]) }
                }],
                "timestampVerificationData": {
                    "rfc3161Timestamps": [{ "signedTimestamp": STANDARD.encode([0x30u8, 0x03, 0x02, 0x01, 0x05]) }]
                }
            },
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": payload,
                "signatures": [{ "keyid": "k1", "sig": STANDARD.encode([0xAAu8; 64]) }]
            }
        });
        let raw = serde_json::to_vec(&bundle).unwrap();
        let inspection = crate::inspect_artifact(&raw).unwrap().unwrap();
        assert_eq!(inspection.objects.len(), 1);
        let obj = &inspection.objects[0];
        assert_eq!(obj.kind, ArtifactKind::SigstoreBundle);
        assert_eq!(obj.embedded.len(), 1);
        assert_eq!(obj.embedded[0].kind, ArtifactKind::TimestampToken);
        let graph = mermaid_graph(obj).unwrap();
        assert!(graph.contains("sorane-trust.wasm"));
        assert!(graph.contains("Rekor log #42"));
    }

    #[test]
    fn inspects_jwk_and_ssh_via_unified_entrypoint() {
        let jwk = br#"{"kty":"OKP","crv":"Ed25519","kid":"test-1","use":"sig"}"#;
        let res = crate::inspect_artifact(jwk).unwrap().unwrap();
        assert_eq!(res.objects[0].kind, ArtifactKind::JwkSet);

        let ssh = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@sorane\n";
        let res = crate::inspect_artifact(ssh).unwrap().unwrap();
        assert_eq!(res.objects[0].kind, ArtifactKind::SshKey);
    }

    #[test]
    fn mermaid_graph_sanitizes_rekor_log_index_and_hash_count() {
        let mut obj = ArtifactObject::new(ArtifactKind::SigstoreBundle, "test", 10);
        obj.field("Predicate type", "https://slsa.dev/provenance/v1");
        let tlog = obj.table(
            TLOG_TABLE_TITLE,
            &["Log index", "Kind", "Time", "Tree", "Hashes"],
            1,
        );
        tlog.rows.push(vec![
            "42\"]\nclick evil \"javascript:alert(1)\"".into(),
            "dsse".into(),
            "1700000000".into(),
            "100".into(),
            "2\"]\nmalicious --> node".into(),
        ]);
        let graph = mermaid_graph(&obj).expect("mermaid graph");
        assert!(!graph.contains("click evil \"javascript"));
        assert!(!graph.contains("malicious --> node"));
        // Only the expected 3 lines: flowchart header, stmt node, rekor node, and stmt --> rekor edge.
        assert_eq!(graph.lines().count(), 4);
    }
}
