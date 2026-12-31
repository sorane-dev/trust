// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-IO ETSI TS 119 602 (Lists of Trusted Entities / LoTE) JSON parser.
//!
//! Decodes EU Digital Identity Wallet (EUDI Wallet) JSON LoTE profiles (PID Providers,
//! Wallet Providers, WRPAC, WRPRC, PuB-EAA Providers, Registrars) into the shared
//! [`TrustListSnapshot`] model without any XML dependency.

use serde_json::Value;

use crate::{
    error::TrustError,
    hash::decode_standard_base64,
    trust_list::{
        AdditionalServiceInfo, ServiceDigitalIdentity, ServiceHistoryEntry,
        ServiceInformationExtensions, TrustListPointer, TrustListSnapshot, TrustServiceRecord,
    },
    x509::MAX_CERT_DER_BYTES,
};

#[cfg(feature = "verification")]
use crate::{
    jades::{verify_compact_jades, verify_compact_jades_with_validator},
    pki::{CertificatePathReport, CertificateValidator},
    trust_list::{TrustListVerificationMeta, VerifiedTrustList},
};

/// Maximum accepted JSON LoTE input size (32 MiB).
pub const MAX_LOTE_JSON_BYTES: usize = 32 * 1024 * 1024;

/// Parse an ETSI TS 119 602 JSON List of Trusted Entities (LoTE) payload into a
/// format-agnostic [`TrustListSnapshot`].
///
/// This performs structural extraction only; callers MUST verify the container's Compact
/// JAdES signature first (for example via `verify_and_parse_jades_lote` when the
/// `verification` feature is enabled) before trusting any derived trust anchors.
pub fn parse_lote_json(json_bytes: &[u8]) -> Result<TrustListSnapshot, TrustError> {
    if json_bytes.len() > MAX_LOTE_JSON_BYTES {
        return Err(TrustError::SizeLimit(format!(
            "LoTE JSON exceeds {MAX_LOTE_JSON_BYTES} bytes"
        )));
    }
    let root: Value = serde_json::from_slice(json_bytes).map_err(|err| {
        TrustError::CertificateValidation(format!("invalid LoTE JSON encoding: {err}"))
    })?;

    // Accept either direct root object or {"LoTE": {...}} wrapper.
    let doc = root.get("LoTE").unwrap_or(&root);
    let scheme = get_any(
        doc,
        &["ListAndSchemeInformation", "listAndSchemeInformation"],
    )
    .ok_or_else(|| {
        TrustError::CertificateValidation("LoTE JSON is missing ListAndSchemeInformation".into())
    })?;

    let tsl_version = get_any(scheme, &["LoTEVersionIdentifier", "loTEVersionIdentifier"])
        .and_then(value_to_string);
    let sequence_number =
        get_any(scheme, &["LoTESequenceNumber", "loTESequenceNumber"]).and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        });
    let tsl_type = get_any(scheme, &["LoTEType", "loTEType"]).and_then(value_to_string);
    let scheme_operator = get_any(scheme, &["SchemeOperatorName", "schemeOperatorName"])
        .and_then(extract_multilang_name);
    let territory =
        get_any(scheme, &["SchemeTerritory", "schemeTerritory"]).and_then(value_to_string);
    let issue_date =
        get_any(scheme, &["ListIssueDateTime", "listIssueDateTime"]).and_then(value_to_string);
    let next_update = get_any(scheme, &["NextUpdate", "nextUpdate"]).and_then(|v| {
        value_to_string(v)
            .or_else(|| get_any(v, &["dateTime", "DateTime"]).and_then(value_to_string))
    });

    let mut pointers = Vec::new();
    if let Some(arr) =
        get_any(scheme, &["PointersToOtherLoTE", "pointersToOtherLoTE"]).and_then(Value::as_array)
    {
        for ptr_val in arr {
            if let Some(ptr) = parse_lote_pointer(ptr_val) {
                pointers.push(ptr);
            }
        }
    }

    let mut services = Vec::new();
    if let Some(entities) =
        get_any(doc, &["TrustedEntitiesList", "trustedEntitiesList"]).and_then(Value::as_array)
    {
        for entity in entities {
            let entity_info = get_any(
                entity,
                &["TrustedEntityInformation", "trustedEntityInformation"],
            )
            .unwrap_or(entity);
            let entity_name = get_any(
                entity_info,
                &["TEName", "teName", "TSPName", "name", "Name"],
            )
            .and_then(extract_multilang_name)
            .unwrap_or_else(|| "Unknown Trusted Entity".to_owned());

            let Some(svc_list) =
                get_any(entity, &["TrustedEntityServices", "trustedEntityServices"])
                    .and_then(Value::as_array)
            else {
                continue;
            };
            for svc_entry in svc_list {
                if let Some(rec) = parse_lote_service(&entity_name, svc_entry) {
                    services.push(rec);
                }
            }
        }
    }

    Ok(TrustListSnapshot {
        tsl_version,
        sequence_number,
        tsl_type,
        scheme_operator,
        territory,
        issue_date,
        next_update,
        pointers,
        services,
    })
}

/// Verify a Compact JAdES-signed ETSI TS 119 602 JSON LoTE against `authorized_signer_ders`,
/// parse its payload, enforce `NextUpdate` freshness policy, and return a [`VerifiedTrustList`].
#[cfg(feature = "verification")]
pub fn verify_and_parse_jades_lote(
    compact_jades: &str,
    authorized_signer_ders: &[Vec<u8>],
    verified_at_unix: u64,
    source_url: Option<String>,
) -> Result<VerifiedTrustList, TrustError> {
    let verified = verify_compact_jades(compact_jades, authorized_signer_ders)?;
    let snapshot = parse_lote_json(&verified.payload)?;
    let meta = TrustListVerificationMeta {
        signature_format: format!("jades-compact-{}", verified.header.alg),
        signer_cert_sha256: Some(verified.signer_cert_sha256),
        verified_at_unix,
        source_url,
    };
    VerifiedTrustList::from_verified_signature(snapshot, meta)
}

/// Verify a Compact JAdES-signed ETSI TS 119 602 JSON LoTE using full `x5c` X.509 PKI
/// path validation via [`CertificateValidator`], parse its payload, enforce `NextUpdate`
/// freshness against `validator.verification_time()`, and return both the
/// [`VerifiedTrustList`] and [`CertificatePathReport`].
#[cfg(feature = "verification")]
pub fn verify_and_parse_jades_lote_with_validator(
    compact_jades: &str,
    validator: &CertificateValidator,
    source_url: Option<String>,
) -> Result<(VerifiedTrustList, CertificatePathReport), TrustError> {
    let res = verify_compact_jades_with_validator(compact_jades, validator, None, None)?;
    let snapshot = parse_lote_json(&res.verified.payload)?;
    let meta = TrustListVerificationMeta {
        signature_format: format!("jades-compact-{}", res.verified.header.alg),
        signer_cert_sha256: Some(res.verified.signer_cert_sha256),
        verified_at_unix: validator.verification_time(),
        source_url,
    };
    let verified_list = VerifiedTrustList::from_verified_signature(snapshot, meta)?;
    Ok((verified_list, res.certificate_path))
}

fn parse_lote_pointer(val: &Value) -> Option<TrustListPointer> {
    let loc = get_any(
        val,
        &["LoTELocation", "loTELocation", "TSLLocation", "location"],
    )
    .and_then(Value::as_str)?;
    if !crate::x509::is_safe_http_url(loc) {
        return None;
    }
    let mut ptr = TrustListPointer::new(loc);
    ptr.territory = get_any(val, &["SchemeTerritory", "schemeTerritory"]).and_then(value_to_string);
    ptr.scheme_operator = get_any(val, &["SchemeOperatorName", "schemeOperatorName"])
        .and_then(extract_multilang_name);
    ptr.mime_type = get_any(val, &["MimeType", "mimeType"]).and_then(value_to_string);
    ptr.tsl_type = get_any(val, &["LoTEType", "loTEType", "TSLType"]).and_then(value_to_string);
    if let Some(sdi) = get_any(
        val,
        &[
            "ServiceDigitalIdentities",
            "serviceDigitalIdentities",
            "ServiceDigitalIdentity",
        ],
    ) {
        let (ders, _) = extract_digital_identities(sdi);
        ptr.signer_cert_ders = ders;
    }
    Some(ptr)
}

fn parse_lote_service(entity_name: &str, svc_entry: &Value) -> Option<TrustServiceRecord> {
    let info =
        get_any(svc_entry, &["ServiceInformation", "serviceInformation"]).unwrap_or(svc_entry);
    let service_type_uri = get_any(info, &["ServiceTypeIdentifier", "serviceTypeIdentifier"])
        .and_then(value_to_string)?;
    let service_name = get_any(info, &["ServiceName", "serviceName"])
        .and_then(extract_multilang_name)
        .unwrap_or_else(|| service_type_uri.clone());
    let status_uri = get_any(info, &["ServiceStatus", "serviceStatus"]).and_then(value_to_string);
    let status_starting_time =
        get_any(info, &["StatusStartingTime", "statusStartingTime"]).and_then(value_to_string);

    let (cert_ders, extra_identities) = get_any(
        info,
        &[
            "ServiceDigitalIdentity",
            "serviceDigitalIdentity",
            "ServiceDigitalIdentities",
        ],
    )
    .map(extract_digital_identities)
    .unwrap_or_default();

    let mut rec = TrustServiceRecord::new_lote(
        entity_name,
        service_name,
        service_type_uri,
        status_uri,
        status_starting_time,
        cert_ders,
        extra_identities,
    );

    if let Some(ext_val) = get_any(
        info,
        &[
            "ServiceInformationExtensions",
            "serviceInformationExtensions",
        ],
    ) {
        rec.extensions = parse_lote_extensions(ext_val);
    }

    if let Some(hist_arr) =
        get_any(svc_entry, &["ServiceHistory", "serviceHistory"]).and_then(|v| {
            v.as_array().or_else(|| {
                get_any(v, &["ServiceHistoryInstance", "serviceHistoryInstance"])
                    .and_then(Value::as_array)
            })
        })
    {
        for h in hist_arr {
            if let (Some(h_type), Some(h_status), Some(h_start)) = (
                get_any(h, &["ServiceTypeIdentifier", "serviceTypeIdentifier"])
                    .and_then(value_to_string),
                get_any(h, &["ServiceStatus", "serviceStatus"]).and_then(value_to_string),
                get_any(h, &["StatusStartingTime", "statusStartingTime"]).and_then(value_to_string),
            ) {
                let mut entry = ServiceHistoryEntry::new(h_type, h_status, h_start);
                if let Some(ext_val) = get_any(
                    h,
                    &[
                        "ServiceInformationExtensions",
                        "serviceInformationExtensions",
                    ],
                ) {
                    entry.extensions = parse_lote_extensions(ext_val);
                }
                rec.history.push(entry);
            }
        }
    }

    Some(rec)
}

fn parse_lote_extensions(val: &Value) -> ServiceInformationExtensions {
    let mut ext = ServiceInformationExtensions::default();
    let items: Vec<&Value> = match val.as_array() {
        Some(arr) => arr.iter().collect(),
        None => vec![val],
    };
    for item in items {
        if let Some(asi) = get_any(
            item,
            &[
                "AdditionalServiceInformation",
                "additionalServiceInformation",
            ],
        ) {
            if let Some(uri) = value_to_string(asi)
                .or_else(|| get_any(asi, &["URI", "uri", "value"]).and_then(value_to_string))
            {
                ext.additional_service_information
                    .push(AdditionalServiceInfo::from_etsi_uri(&uri));
            } else if let Some(arr) = asi.as_array() {
                for sub in arr {
                    if let Some(uri) = value_to_string(sub).or_else(|| {
                        get_any(sub, &["URI", "uri", "value"]).and_then(value_to_string)
                    }) {
                        ext.additional_service_information
                            .push(AdditionalServiceInfo::from_etsi_uri(&uri));
                    }
                }
            }
        }
        if let Some(ecri) = get_any(
            item,
            &["ExpiredCertsRevocationInfo", "expiredCertsRevocationInfo"],
        )
        .and_then(value_to_string)
        {
            ext.expired_certs_revocation_info = Some(ecri);
        }
        if let Some(tob) = get_any(item, &["TakenOverBy", "takenOverBy"]).and_then(|v| {
            value_to_string(v).or_else(|| {
                get_any(v, &["TSPName", "TEName", "URI"]).and_then(extract_multilang_name)
            })
        }) {
            ext.taken_over_by = Some(tob);
        }
    }
    ext
}

const MAX_X509_CERTS_PER_IDENTITY: usize = 256;

fn extract_digital_identities(val: &Value) -> (Vec<Vec<u8>>, Vec<ServiceDigitalIdentity>) {
    let mut ders = Vec::new();
    let mut seen_hashes = std::collections::HashSet::new();
    let mut extras = Vec::new();
    collect_identities_recursive(val, &mut ders, &mut seen_hashes, &mut extras, 0);
    (ders, extras)
}

fn collect_identities_recursive(
    val: &Value,
    ders: &mut Vec<Vec<u8>>,
    seen_hashes: &mut std::collections::HashSet<[u8; 32]>,
    extras: &mut Vec<ServiceDigitalIdentity>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_identities_recursive(item, ders, seen_hashes, extras, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if kl == "x509certificate"
                    || kl == "x509certificates"
                    || kl == "val" && map.contains_key("encoding")
                {
                    collect_x509_values(v, ders, seen_hashes, 0);
                } else if kl == "x509ski" {
                    if let Some(s) = value_to_string(v) {
                        extras.push(ServiceDigitalIdentity::X509Ski { ski_hex: s });
                    }
                } else if kl == "x509subjectname" {
                    if let Some(s) = value_to_string(v) {
                        extras.push(ServiceDigitalIdentity::X509SubjectName { subject_name: s });
                    }
                } else if kl == "publickeyvalues" || kl == "jwk" || kl == "publickey" {
                    if let Some(arr) = v.as_array() {
                        for jwk in arr {
                            extras.push(ServiceDigitalIdentity::Jwk { jwk: jwk.clone() });
                        }
                    } else if v.is_object() {
                        extras.push(ServiceDigitalIdentity::Jwk { jwk: v.clone() });
                    }
                } else if kl == "other" || kl == "otherid" {
                    if let Some(s) = value_to_string(v) {
                        extras.push(ServiceDigitalIdentity::Other { value: s });
                    }
                } else {
                    collect_identities_recursive(v, ders, seen_hashes, extras, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn collect_x509_values(
    val: &Value,
    ders: &mut Vec<Vec<u8>>,
    seen_hashes: &mut std::collections::HashSet<[u8; 32]>,
    depth: usize,
) {
    if depth > 8 || ders.len() >= MAX_X509_CERTS_PER_IDENTITY {
        return;
    }
    match val {
        Value::String(s) => {
            let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if let Some(der) = decode_standard_base64(&clean)
                && !der.is_empty()
                && der.len() <= MAX_CERT_DER_BYTES
                && seen_hashes.insert(crate::hash::sha256_bytes(&der))
            {
                ders.push(der);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if ders.len() >= MAX_X509_CERTS_PER_IDENTITY {
                    break;
                }
                collect_x509_values(item, ders, seen_hashes, depth + 1);
            }
        }
        Value::Object(map) => {
            if let Some(v) = map.get("val").or_else(|| map.get("value")) {
                collect_x509_values(v, ders, seen_hashes, depth + 1);
            }
        }
        _ => {}
    }
}

fn get_any<'a>(val: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let obj = val.as_object()?;
    for &k in keys {
        if let Some(v) = obj.get(k) {
            return Some(v);
        }
    }
    None
}

fn value_to_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn extract_multilang_name(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let t = s.trim();
        return (!t.is_empty()).then(|| t.to_owned());
    }
    if let Some(arr) = val.as_array() {
        let mut fallback: Option<String> = None;
        for item in arr {
            let lang = get_any(item, &["lang", "language"]).and_then(Value::as_str);
            let text = get_any(item, &["value", "Value", "name", "Name"])
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(t) = text {
                if matches!(lang, Some("ja" | "ja-JP")) {
                    return Some(t.to_owned());
                }
                if fallback.is_none() || matches!(lang, Some("en")) {
                    fallback = Some(t.to_owned());
                }
            }
        }
        return fallback;
    }
    if let Some(obj) = val.as_object() {
        if let Some(ja) = obj.get("ja").and_then(Value::as_str) {
            return Some(ja.trim().to_owned());
        }
        if let Some(en) = obj.get("en").and_then(Value::as_str) {
            return Some(en.trim().to_owned());
        }
        for v in obj.values() {
            if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_list::{TrustServiceCategory, TrustServiceState};

    #[test]
    fn parses_etsi_ts_119_602_pid_providers_json_lote_with_omitted_status() {
        let lote_json = serde_json::json!({
            "ListAndSchemeInformation": {
                "LoTEVersionIdentifier": 1,
                "LoTESequenceNumber": 7,
                "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
                "SchemeOperatorName": [{"lang": "en", "value": "European Commission"}],
                "SchemeTerritory": "EU",
                "ListIssueDateTime": "2026-06-01T00:00:00Z",
                "NextUpdate": "2026-12-01T00:00:00Z"
            },
            "TrustedEntitiesList": [
                {
                    "TrustedEntityInformation": {
                        "TEName": [{"lang": "en", "value": "Federal PID Authority"}]
                    },
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceName": [{"lang": "en", "value": "PID Issuance"}],
                                "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": "MAMB"}],
                                    "PublicKeyValues": [{"kty": "EC", "crv": "P-256"}]
                                }
                            }
                        }
                    ]
                }
            ]
        });

        let snap = parse_lote_json(&serde_json::to_vec(&lote_json).expect("json")).expect("parse");
        assert_eq!(snap.tsl_version.as_deref(), Some("1"));
        assert_eq!(snap.sequence_number, Some(7));
        assert_eq!(snap.territory.as_deref(), Some("EU"));
        assert_eq!(snap.services.len(), 1);
        let svc = &snap.services[0];
        assert_eq!(svc.category, TrustServiceCategory::PidIssuance);
        // Annex D PID Provider omits ServiceStatus -> Listed (active)
        assert_eq!(svc.state, TrustServiceState::Listed);
        assert!(svc.state.is_active());
        assert_eq!(svc.cert_ders, vec![vec![0x30, 0x03, 0x01]]);
        assert!(
            svc.digital_identities
                .iter()
                .any(|id| matches!(id, ServiceDigitalIdentity::Jwk { .. }))
        );
    }

    #[test]
    fn caps_and_deduplicates_x509_certificates_per_identity() {
        let mut cert_entries = Vec::new();
        for i in 0u16..400 {
            let b64 = crate::hash::base64_encode(&[0x30, 0x03, (i >> 8) as u8, (i & 0xFF) as u8]);
            cert_entries.push(serde_json::json!({"val": b64}));
            if i < 10 {
                cert_entries.push(serde_json::json!({"val": b64}));
            }
        }
        let lote_json = serde_json::json!({
            "ListAndSchemeInformation": {
                "LoTEVersionIdentifier": 1,
                "LoTESequenceNumber": 1,
                "SchemeTerritory": "EU"
            },
            "TrustedEntitiesList": [{
                "TrustedEntityInformation": { "TEName": "Cap Test" },
                "TrustedEntityServices": [{
                    "ServiceInformation": {
                        "ServiceName": "Svc",
                        "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                        "ServiceDigitalIdentity": { "X509Certificates": cert_entries }
                    }
                }]
            }]
        });
        let snap = parse_lote_json(&serde_json::to_vec(&lote_json).expect("json")).expect("lote");
        assert_eq!(
            snap.services[0].cert_ders.len(),
            MAX_X509_CERTS_PER_IDENTITY
        );
    }

    #[test]
    fn filters_unsafe_lote_pointer_locations() {
        let lote_json = serde_json::json!({
            "ListAndSchemeInformation": {
                "LoTEVersionIdentifier": 1,
                "LoTESequenceNumber": 2,
                "SchemeTerritory": "EU",
                "PointersToOtherLoTE": [
                    {"LoTELocation": "https://lote.example.eu/de.json", "SchemeTerritory": "DE"},
                    {"LoTELocation": "file:///etc/passwd", "SchemeTerritory": "XX"},
                    {"LoTELocation": "ldap://ldap.example.eu/tl", "SchemeTerritory": "YY"},
                    {"LoTELocation": "gopher://127.0.0.1:70/_", "SchemeTerritory": "ZZ"},
                    {"LoTELocation": "https://user:pass@evil.example/tl.json", "SchemeTerritory": "AA"},
                    {"LoTELocation": "https://lote.example.eu/fr.json\r\nX-Test: 1", "SchemeTerritory": "FR"}
                ]
            }
        });
        let snap = parse_lote_json(&serde_json::to_vec(&lote_json).expect("json")).expect("lote");
        assert_eq!(snap.pointers.len(), 1);
        assert_eq!(
            snap.pointers[0].tsl_location,
            "https://lote.example.eu/de.json"
        );
        assert_eq!(snap.pointers[0].territory.as_deref(), Some("DE"));
    }
}
