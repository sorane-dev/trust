// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room, `#![forbid(unsafe_code)]`, Sans-IO X.509, PKI path validation, CMS SignedData,
//! RFC 3161 timestamp, zero-upload LTV bundle, and Japanese public-document CA trust-anchor
//! foundation shared across `sorane-pdf` and `sorane-xml`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod c2pa;
#[cfg(feature = "verification")]
pub mod cades;
#[cfg(feature = "verification")]
pub mod certificate;
#[cfg(feature = "verification")]
pub mod cms;
#[cfg(feature = "verification")]
pub mod cms_sign;
pub mod cose;
pub mod eidas;
pub mod error;
pub mod eudi;
pub mod hash;
pub mod jades;
pub mod lote;
pub mod ltv_bundle;
#[cfg(feature = "verification")]
pub mod pki;
pub mod preflight;
#[cfg(feature = "verification")]
pub mod timestamp;
pub mod trust_anchors;
pub mod trust_list;
#[cfg(feature = "verification")]
pub mod validation;
pub mod x509;

pub use c2pa::{
    C2PA_OID_ASSURANCE_LEVEL_1, C2PA_OID_ASSURANCE_LEVEL_2, C2PA_OID_ASSURANCE_LEVEL_EXT,
    C2PA_OID_CERT_POLICY, C2PA_OID_CPL_RECORD_ID_EXT, C2PA_OID_EKU_CLAIM_SIGNING,
    C2PA_TRUST_LIST_JSON_URL, C2PA_TRUST_LIST_PEM_URL, C2PA_TSA_TRUST_LIST_JSON_URL,
    C2PA_TSA_TRUST_LIST_PEM_URL, C2paAssuranceLevel, C2paCertProfileReport, C2paCertRole,
    inspect_c2pa_cert_profile, load_c2pa_trust_lists_into_pool,
    load_c2pa_trust_lists_into_pool_pinned, parse_c2pa_trust_list_json, parse_c2pa_trust_list_pem,
};
#[cfg(feature = "verification")]
pub use cades::{
    CadesLevel, CadesSignedAttributes, CadesUnsignedArtifacts, CadesVerificationReport,
    verify_cades_detached, verify_cades_detached_slices,
};
#[cfg(feature = "verification")]
pub use cms_sign::{
    CadesLtvAttachments, CadesSignaturePolicy, CmsSignOptions, CmsSigner, DigestAlgorithm,
    PreparedCmsSignature, SignatureAlgorithm, build_cades_ats_v3_hash_index,
    build_timestamp_req_der, prepare_detached_cms, prepare_detached_cms_slices, sign_detached_cms,
    sign_detached_cms_slices, upgrade_cms_to_cades_lt_lta,
};
pub use cose::{
    CoseAlgorithm, CoseSign1Options, MAX_COSE_BYTES, ParsedCoseSign1, PreparedCoseSign1,
    build_c2pa_countersign_tbs, build_cose_sign1_tbs, parse_cose_sign1, prepare_cose_sign1,
    sign_cose_sign1_with,
};
#[cfg(feature = "verification")]
pub use cose::{CoseSign1VerificationReport, verify_cose_sign1};
pub use eidas::{
    CertificateQualification, CertificateQualificationInput, CertificateQualificationReport,
    CryptoPolicy, CryptoProfile, CryptoSuitability, EidasValidationReport, EtsiMainIndication,
    EtsiSubIndication, KEM_SUNSET_UNIX, PROFILE_PQC_HYBRID_2026_12, QscdStatus,
    SIGNATURE_SUNSET_UNIX, SignatureQualification, TimestampQualification,
    determine_certificate_qualification,
};
#[cfg(feature = "verification")]
pub use eidas::{determine_timestamp_qualification, evaluate_eidas_signature};
pub use error::TrustError;
pub use eudi::{EudiCertProfileReport, EudiCertRole, inspect_eudi_wallet_cert_profile};
pub use hash::{base64_encode, decode_standard_base64, sha256_bytes, sha256_hex};
pub use jades::{
    JadesAlgorithm, JadesProtectedHeader, JadesSignOptions, MAX_JADES_BYTES, ParsedCompactJades,
    PreparedCompactJades, decode_base64url, der_ecdsa_sig_to_p1363, encode_base64url,
    parse_compact_jades, prepare_compact_jades, sign_compact_jades_with,
};
#[cfg(feature = "verification")]
pub use jades::{
    JadesPathVerificationResult, JadesVerificationResult, verify_compact_jades,
    verify_compact_jades_with_validator,
};
pub use lote::{MAX_LOTE_JSON_BYTES, parse_lote_json};
#[cfg(feature = "verification")]
pub use lote::{verify_and_parse_jades_lote, verify_and_parse_jades_lote_with_validator};
pub use ltv_bundle::{
    LtvEvidenceBundle, LtvUpgradeRequest, build_ltv_upgrade_request_bytes,
    build_sha256_timestamp_req_der,
};
#[cfg(feature = "verification")]
pub use pki::SigningEkuPolicy;
pub use preflight::{
    SigningPreflightInput, SigningPreflightReport, SigningTargetProfile, check_signing_preflight,
};
pub use trust_anchors::{
    PublicTrustAnchor, PublicTrustPreset, all_trust_presets, jp_public_document_anchor_ders,
    jp_public_document_anchors, jp_public_document_intermediate_ders,
    jp_public_document_intermediates, jpki_signing_anchors, moj_commercial_registration_anchors,
};
pub use trust_list::{
    AdditionalServiceInfo, CriteriaCombinator, EIDAS_ENFORCEMENT_UNIX_SECONDS,
    ETSI_TSL_TYPE_EU_GENERIC, ETSI_TSL_TYPE_EU_LOTL, EU_LOTL_URL, EU_THIRD_COUNTRIES_LOTL_URL,
    EffectiveServiceStatus, LotlPivotReport, LotlPivotStep, MAX_PEM_CERTIFICATES, PinningEntry,
    QualificationCriteria, QualificationQualifier, QualificationRule, ServiceDigitalIdentity,
    ServiceHistoryEntry, ServiceInformationExtensions, TrustListFreshness, TrustListPointer,
    TrustListPool, TrustListSnapshot, TrustListVerificationMeta, TrustServiceCategory,
    TrustServiceRecord, TrustServiceState, VerifiedTrustList, parse_iso8601_utc_unix,
    parse_pem_certificates, verify_lotl_pivot_chain, verify_pinned_der_entries,
};
#[cfg(feature = "verification")]
pub use validation::{SignatureCheck, SignatureValidation, SignerTrust, VerifyOptions};
pub use x509::{
    AuthorityAccessInfo, MAX_CERT_DER_BYTES, QcLimitValue, QcPdsLocation, QcStatements, QcType,
    SemanticIdentifier, X509CertSummary, extract_subject_semantic_identifiers_from_der,
    is_safe_http_url, parse_authority_access_from_der, parse_qc_statements_from_der,
    parse_semantic_identifier, parse_x509_base64, parse_x509_der,
};
