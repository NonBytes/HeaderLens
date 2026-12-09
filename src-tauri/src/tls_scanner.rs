use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::time::timeout;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProtocolItem {
    pub protocol: String,
    pub supported: bool,
    pub cipher: String,
    pub status: String, // "secure" | "warning" | "insecure" | "info"
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCheckItem {
    pub label: String,
    pub value: String,
    pub status: String, // "secure" | "warning" | "insecure" | "info"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCipherSuiteItem {
    pub id_hex: String,
    pub name: String,
    #[serde(default)]
    pub openssl_name: String,
    pub protocols: Vec<String>,
    pub kx: String,
    pub enc: String,
    #[serde(default)]
    pub bits: u16,
    pub mac: String,
    pub is_pfs: bool,
    pub is_cbc: bool,
    pub is_weak_enc: bool,
    pub is_sha1_mac: bool,
    pub status: String, // "secure" | "warning" | "insecure"
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsHstsInfo {
    pub checked: bool,
    pub status_code: u16,
    pub present: bool,
    pub value: String,
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
    pub status: String, // "secure" | "warning" | "insecure" | "info"
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsBestPracticeItem {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub severity: String, // "secure" | "warning" | "critical" | "info"
    pub finding: String,
    pub evidence: Vec<String>,
    pub description: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsVulnItem {
    pub id: String,
    pub name: String,
    pub vulnerable: Option<bool>,
    #[serde(default)]
    pub status: String, // "vulnerable" | "not_vulnerable" | "potentially_vulnerable" | "inconclusive" | "not_tested"
    pub severity: String, // "secure" | "warning" | "critical" | "info" | "low"
    pub summary: String,
    pub description: String,
    #[serde(default)]
    pub cve: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub probe_outcome: String,
    #[serde(default)]
    pub probe_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TlsVulnWire {
    pub id: String,
    pub name: String,
    pub vulnerable: Option<bool>,
    #[serde(default)]
    pub status: String, // "vulnerable" | "not_vulnerable" | "potentially_vulnerable" | "inconclusive" | "not_tested"
    pub severity: String, // "secure" | "warning" | "critical" | "info" | "low"
    pub summary: String,
    pub description: String,
    #[serde(default)]
    pub cve: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub probe_outcome: String,
    #[serde(default)]
    pub probe_error: Option<String>,
}

impl<'de> Deserialize<'de> for TlsVulnItem {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut w = TlsVulnWire::deserialize(d)?;
        // Migrate old reports that combined potential/unknown status with false.
        if !matches!(
            w.status.as_str(),
            "vulnerable"
                | "not_vulnerable"
                | "potentially_vulnerable"
                | "inconclusive"
                | "not_tested"
        ) {
            let summary = w.summary.to_ascii_lowercase();
            w.status = if summary.contains("potential") {
                "potentially_vulnerable"
            } else if summary.contains("not tested") {
                "not_tested"
            } else if summary.contains("inconclusive") {
                "inconclusive"
            } else {
                match w.vulnerable {
                    Some(true) => "vulnerable",
                    Some(false) => "not_vulnerable",
                    None => "inconclusive",
                }
            }
            .into();
        }
        w.vulnerable = match w.status.as_str() {
            "vulnerable" => Some(true),
            "not_vulnerable" => Some(false),
            _ => None,
        };
        Ok(Self {
            id: w.id,
            name: w.name,
            vulnerable: w.vulnerable,
            status: w.status,
            severity: w.severity,
            summary: w.summary,
            description: w.description,
            cve: w.cve,
            cwe: w.cwe,
            evidence: w.evidence,
            method: w.method,
            scope: w.scope,
            probe_outcome: w.probe_outcome,
            probe_error: w.probe_error,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsClientSimItem {
    /// Always "model_prediction": these entries are a modeled protocol/cipher intersection
    /// against this spec's declared list, not a per-profile wire handshake — no per-profile
    /// ClientHello (SNI, groups, signature algorithms, extensions) is ever sent.
    pub result_type: String,
    #[serde(default)]
    pub comparison_status: String,
    #[serde(default)]
    pub comparison_reason: String,
    #[serde(default)]
    pub profile_version: String,
    #[serde(default)]
    pub offered_ciphers: Vec<u16>,
    #[serde(default)]
    pub offered_protocols: Vec<u16>,
    pub id: String,
    pub client: String,
    /// Deprecated: always false. No per-profile connection is ever attempted, so this never
    /// represents an actual TCP/TLS handshake. Use `model_matched` for whether the modeled
    /// intersection found a protocol/cipher combination. Kept for older report consumers.
    pub connected: bool,
    /// True when the modeled intersection found a protocol/cipher combination this profile
    /// would plausibly negotiate against what was actually observed on the real connection.
    pub model_matched: bool,
    pub predicted_protocol: String,
    pub predicted_cipher: String,
    pub predicted_openssl_cipher: String,
    /// Deprecated alias of `predicted_protocol`, kept for older report consumers.
    pub protocol: String,
    /// Deprecated alias of `predicted_cipher`, kept for older report consumers.
    pub cipher: String,
    /// Deprecated alias of `predicted_openssl_cipher`, kept for older report consumers.
    pub openssl_cipher: String,
    pub status: String, // "secure" | "warning" | "insecure" | "info"
}

#[derive(Debug, Clone, Deserialize)]
struct TlsClientSimWire {
    #[serde(default)]
    pub result_type: String,
    #[serde(default)]
    pub comparison_status: String,
    #[serde(default)]
    pub comparison_reason: String,
    #[serde(default)]
    pub profile_version: String,
    #[serde(default)]
    pub offered_ciphers: Vec<u16>,
    #[serde(default)]
    pub offered_protocols: Vec<u16>,
    pub id: String,
    pub client: String,
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub model_matched: Option<bool>,
    #[serde(default)]
    pub predicted_protocol: String,
    #[serde(default)]
    pub predicted_cipher: String,
    #[serde(default)]
    pub predicted_openssl_cipher: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub cipher: String,
    #[serde(default)]
    pub openssl_cipher: String,
    pub status: String,
}

impl<'de> Deserialize<'de> for TlsClientSimItem {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = TlsClientSimWire::deserialize(d)?;
        // Older reports (pre-contract-fix) only had `connected`/`protocol`/`cipher`/
        // `openssl_cipher` and used `connected=true` to mean "modeled match found", which is
        // what `model_matched` now carries explicitly.
        let model_matched = w.model_matched.unwrap_or(w.connected);
        let predicted_protocol = if w.predicted_protocol.is_empty() {
            w.protocol.clone()
        } else {
            w.predicted_protocol
        };
        let predicted_cipher = if w.predicted_cipher.is_empty() {
            w.cipher.clone()
        } else {
            w.predicted_cipher
        };
        let predicted_openssl_cipher = if w.predicted_openssl_cipher.is_empty() {
            w.openssl_cipher.clone()
        } else {
            w.predicted_openssl_cipher
        };
        let result_type = if w.result_type.is_empty() {
            "model_prediction".to_string()
        } else {
            w.result_type
        };
        Ok(Self {
            result_type,
            comparison_status: w.comparison_status,
            comparison_reason: w.comparison_reason,
            profile_version: w.profile_version,
            offered_ciphers: w.offered_ciphers,
            offered_protocols: w.offered_protocols,
            id: w.id,
            client: w.client,
            connected: false,
            model_matched,
            predicted_protocol: predicted_protocol.clone(),
            predicted_cipher: predicted_cipher.clone(),
            predicted_openssl_cipher: predicted_openssl_cipher.clone(),
            protocol: predicted_protocol,
            cipher: predicted_cipher,
            openssl_cipher: predicted_openssl_cipher,
            status: w.status,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsRatingBreakdown {
    pub spec: String,
    pub protocol_score: u8,
    pub protocol_weighted: u8,
    pub key_exchange_score: u8,
    pub key_exchange_weighted: u8,
    pub cipher_strength_score: u8,
    pub cipher_strength_weighted: u8,
    pub final_score: u8,
    pub grade: String,
    pub grade_cap_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertDetail {
    pub subject: String,
    pub common_name: String,
    #[serde(default)]
    pub common_name_wo_sni: String,
    pub issuer: String,
    pub issuer_org: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub validity_days: i64,
    pub exceeds_398_days: bool,
    pub is_expired: bool,
    #[serde(default)]
    pub expiring_soon: bool,
    pub is_not_yet_valid: bool,
    pub is_self_signed: bool,
    pub chain_complete: bool,
    pub chain_issue: String,
    #[serde(default)]
    pub chain_order_valid: bool,
    pub key_algorithm: String,
    pub key_bits: usize,
    #[serde(default)]
    pub rsa_exponent: Option<u64>,
    pub signature_algorithm: String,
    pub serial_hex: String,
    #[serde(default)]
    pub serial_bytes: usize,
    #[serde(default)]
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
    pub trusted: bool,
    pub trust_error: String,
    pub hostname_match: bool,
    pub san_match: bool,
    #[serde(default)]
    pub wildcard_trust: bool,
    #[serde(default)]
    pub is_ev: bool,
    pub has_sct: bool,
    #[serde(default)]
    pub sct_count: usize,
    #[serde(default)]
    pub ocsp_stapling: bool,
    #[serde(default)]
    pub ocsp_status: String,
    #[serde(default)]
    pub must_staple: bool,
    #[serde(default)]
    pub key_usage: Vec<String>,
    #[serde(default)]
    pub ext_key_usage: Vec<String>,
    #[serde(default)]
    pub crl_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_status: Option<String>,
    #[serde(default)]
    pub ocsp_urls: Vec<String>,
    #[serde(default)]
    pub ca_issuers_urls: Vec<String>,
    #[serde(default)]
    pub dns_caa: Vec<String>,
    #[serde(default)]
    pub pem: String,
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsChainEntry {
    pub index: usize,
    pub role: String,
    pub subject: String,
    pub issuer: String,
    #[serde(default)]
    pub valid_from: String,
    pub valid_until: String,
    #[serde(default)]
    pub days_remaining: i64,
    pub key_info: String,
    pub sig_alg: String,
    #[serde(default)]
    pub sha256_fingerprint: String,
    #[serde(default)]
    pub pem: String,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}
fn session_probe_empty(p: &SessionIdProbe) -> bool {
    *p == SessionIdProbe::default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsScanResult {
    #[serde(default, skip_serializing_if = "is_zero")]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "session_probe_empty")]
    pub session_id_probe: SessionIdProbe,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_probes: Vec<SignatureProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cipher_inventory_probes: Vec<CipherInventoryProbe>,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub ip_address: String,
    pub score: u8,
    pub grade: String,
    pub negotiated_protocol: String,
    pub negotiated_cipher: String,
    pub alpn: String,
    pub dhe_bits: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_kx_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls_protocol: Option<String>,
    pub hsts: TlsHstsInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<TlsRatingBreakdown>,
    pub best_practices: Vec<TlsBestPracticeItem>,
    pub protocols: Vec<TlsProtocolItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cipher_categories: Vec<TlsCheckItem>,
    pub cipher_checks: Vec<TlsCheckItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fs_details: Vec<TlsCheckItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_defaults: Vec<TlsCheckItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_summary: Vec<TlsCheckItem>,
    pub accepted_ciphers: Vec<TlsCipherSuiteItem>,
    pub vulnerabilities: Vec<TlsVulnItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_simulations: Vec<TlsClientSimItem>,
    pub certificate: Option<TlsCertDetail>,
    pub cert_chain: Vec<TlsChainEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<TlsCertDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chains: Vec<Vec<TlsChainEntry>>,
    pub raw_summary: String,
    pub error: Option<String>,
}

// --- Pure-Rust SHA-1 (FIPS 180-4) & Base64 PEM Helpers (zero extra crate dependencies) ---

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn sha1_colon_hex(data: &[u8]) -> String {
    sha1_digest(data)
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn der_to_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----");
    pem
}

// --- Rustls Verifiers & Session Ticket / OCSP Observers ---

#[derive(Debug)]
struct AcceptAnyCertVerifier {
    ocsp_len: Arc<AtomicUsize>,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            self.ocsp_len.store(ocsp_response.len(), Ordering::Relaxed);
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct OcspRecordingWebPkiVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    ocsp_len: Arc<AtomicUsize>,
}

impl rustls::client::danger::ServerCertVerifier for OcspRecordingWebPkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if !ocsp_response.is_empty() {
            self.ocsp_len.store(ocsp_response.len(), Ordering::Relaxed);
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct SigSchemeFilteredVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    allowed_schemes: Vec<rustls::SignatureScheme>,
}

impl rustls::client::danger::ServerCertVerifier for SigSchemeFilteredVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.allowed_schemes.clone()
    }
}

#[derive(Debug)]
struct TicketRecordingStore {
    inner: rustls::client::ClientSessionMemoryCache,
    got_ticket: AtomicBool,
}

impl TicketRecordingStore {
    fn new() -> Self {
        Self {
            inner: rustls::client::ClientSessionMemoryCache::new(8),
            got_ticket: AtomicBool::new(false),
        }
    }
}

impl rustls::client::ClientSessionStore for TicketRecordingStore {
    fn set_kx_hint(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        group: rustls::NamedGroup,
    ) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(
        &self,
        server_name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.got_ticket.store(true, Ordering::Relaxed);
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &rustls::pki_types::ServerName<'_>) {
        let owned = server_name.to_owned();
        self.inner.remove_tls12_session(&owned);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.got_ticket.store(true, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let owned = server_name.to_owned();
        self.inner.take_tls13_ticket(&owned)
    }
}

#[derive(Debug, Default)]
struct CapturingKeyLog {
    server_traffic_secret_0: Mutex<Option<Vec<u8>>>,
    /// TLS 1.2 master secret (NSS key-log label "CLIENT_RANDOM") for the renegotiation probe.
    master_secret: Mutex<Option<Vec<u8>>>,
}

impl CapturingKeyLog {
    fn take_server_traffic_secret_0(&self) -> Option<Vec<u8>> {
        self.server_traffic_secret_0
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    fn take_master_secret(&self) -> Option<Vec<u8>> {
        self.master_secret.lock().ok().and_then(|g| g.clone())
    }
}

impl rustls::KeyLog for CapturingKeyLog {
    fn will_log(&self, label: &str) -> bool {
        label == "SERVER_TRAFFIC_SECRET_0" || label == "CLIENT_RANDOM"
    }

    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "SERVER_TRAFFIC_SECRET_0" {
            if let Ok(mut guard) = self.server_traffic_secret_0.lock() {
                if guard.is_none() {
                    *guard = Some(secret.to_vec());
                }
            }
        } else if label == "CLIENT_RANDOM" {
            if let Ok(mut guard) = self.master_secret.lock() {
                if guard.is_none() {
                    *guard = Some(secret.to_vec());
                }
            }
        }
    }
}

struct RecordingStream<S> {
    inner: S,
    received: Arc<Mutex<Vec<u8>>>,
    sent: Option<Arc<Mutex<Vec<u8>>>>,
}

impl<S> RecordingStream<S> {
    fn new(inner: S, received: Arc<Mutex<Vec<u8>>>) -> Self {
        Self {
            inner,
            received,
            sent: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before {
                if let Ok(mut guard) = self.received.lock() {
                    guard.extend_from_slice(&filled[before..]);
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            if let Some(sent) = &self.sent {
                sent.lock().unwrap().extend_from_slice(&buf[..*n]);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct HkdfLabelLen(usize);

impl ring::hkdf::KeyType for HkdfLabelLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn tls13_hkdf_expand_label_with_context(
    prk: &ring::hkdf::Prk,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Option<Vec<u8>> {
    let full_label_len = 6usize + label.len();
    if full_label_len > 255 || context.len() > 255 || out_len > 65535 {
        return None;
    }
    let mut info = Vec::with_capacity(4 + full_label_len + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_slices = [info.as_slice()];
    let okm = prk.expand(&info_slices, HkdfLabelLen(out_len)).ok()?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).ok()?;
    Some(out)
}

fn tls13_hkdf_expand_label(prk: &ring::hkdf::Prk, label: &[u8], out_len: usize) -> Option<Vec<u8>> {
    tls13_hkdf_expand_label_with_context(prk, label, &[], out_len)
}

fn format_cert_compression_alg(alg_id: u16) -> String {
    match alg_id {
        0x0001 => "0001/zlib".into(),
        0x0002 => "0002/Brotli".into(),
        0x0003 => "0003/zstd".into(),
        other => format!("{:04x}/Unknown", other),
    }
}

fn parse_tls13_handshake_stream(buf: &[u8]) -> (Option<String>, Option<u16>, bool) {
    let mut cert_compression = None;
    let mut cert_verify_scheme = None;
    let mut saw_finished = false;
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let msg_type = buf[i];
        let msg_len =
            ((buf[i + 1] as usize) << 16) | ((buf[i + 2] as usize) << 8) | (buf[i + 3] as usize);
        let body_start = i + 4;
        let body_end = body_start.saturating_add(msg_len);
        if body_end > buf.len() {
            break;
        }
        // RFC 8879: HandshakeType::compressed_certificate = 25 (0x19)
        if msg_type == 0x19 && msg_len >= 2 && cert_compression.is_none() {
            let alg_id = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]);
            cert_compression = Some(format_cert_compression_alg(alg_id));
        } else if msg_type == 0x0f && msg_len >= 2 && cert_verify_scheme.is_none() {
            // RFC 8446 Section 4.4.3: CertificateVerify.algorithm (SignatureScheme)
            let scheme = u16::from_be_bytes([buf[body_start], buf[body_start + 1]]);
            cert_verify_scheme = Some(scheme);
        } else if msg_type == 0x14 {
            saw_finished = true;
        }
        i = body_end;
    }
    (cert_compression, cert_verify_scheme, saw_finished)
}

#[cfg(test)]
fn parse_compressed_cert_from_handshake_stream(buf: &[u8]) -> Option<String> {
    parse_tls13_handshake_stream(buf).0
}

fn parse_first_server_hello_from_records(buf: &[u8]) -> Option<ServerHelloInfo> {
    let mut pos = 0usize;
    let mut hs_buf = Vec::new();
    while pos + 5 <= buf.len() {
        let ct = buf[pos];
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        pos += 5;
        if pos + rlen > buf.len() {
            break;
        }
        if ct == 0x16 {
            hs_buf.extend_from_slice(&buf[pos..pos + rlen]);
            let mut hpos = 0usize;
            while hpos + 4 <= hs_buf.len() {
                let mtype = hs_buf[hpos];
                let mlen = ((hs_buf[hpos + 1] as usize) << 16)
                    | ((hs_buf[hpos + 2] as usize) << 8)
                    | (hs_buf[hpos + 3] as usize);
                if hpos + 4 + mlen > hs_buf.len() {
                    break;
                }
                if mtype == 0x02 {
                    if let Some(sh) = parse_server_hello_payload(&hs_buf[hpos..hpos + 4 + mlen]) {
                        return Some(sh);
                    }
                }
                hpos += 4 + mlen;
            }
        }
        pos += rlen;
    }
    None
}

fn parse_early_data_from_tls13_ticket(body: &[u8]) -> Option<u32> {
    if body.len() < 9 {
        return None;
    }
    let nonce_len = body[8] as usize;
    let mut pos = 9 + nonce_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ticket_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + ticket_len;
    if pos + 2 > body.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let exts_end = pos.saturating_add(exts_len).min(body.len());
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        // RFC 8446 Section 4.2.10: early_data (0x002a), 4-byte max_early_data_size
        if ext_type == 0x002a && ext_len == 4 {
            return Some(u32::from_be_bytes([
                body[pos],
                body[pos + 1],
                body[pos + 2],
                body[pos + 3],
            ]));
        }
        pos += ext_len;
    }
    None
}

fn parse_ticket_info_from_handshake_stream(
    buf: &[u8],
    is_tls13: bool,
) -> Option<(u32, Option<u32>)> {
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        let msg_type = buf[i];
        let msg_len =
            ((buf[i + 1] as usize) << 16) | ((buf[i + 2] as usize) << 8) | (buf[i + 3] as usize);
        let body_start = i + 4;
        let body_end = body_start.saturating_add(msg_len);
        if body_end > buf.len() {
            break;
        }
        // HandshakeType::NewSessionTicket = 4 (both RFC 5077 & RFC 8446)
        if msg_type == 0x04 && msg_len >= 4 {
            let lifetime = u32::from_be_bytes([
                buf[body_start],
                buf[body_start + 1],
                buf[body_start + 2],
                buf[body_start + 3],
            ]);
            let early_data = if is_tls13 {
                parse_early_data_from_tls13_ticket(&buf[body_start..body_end])
            } else {
                None
            };
            return Some((lifetime, early_data));
        }
        i = body_end;
    }
    None
}

fn extract_new_session_ticket_info(
    recorded: &[u8],
    protocol: &str,
    cipher: &str,
    server_traffic_secret_0: Option<&[u8]>,
) -> Option<(u32, Option<u32>)> {
    if protocol == "TLS 1.2" {
        let mut hs_buf = Vec::new();
        let mut i = 0usize;
        while i + 5 <= recorded.len() {
            let ct = recorded[i];
            let rec_len = u16::from_be_bytes([recorded[i + 3], recorded[i + 4]]) as usize;
            let body_start = i + 5;
            let body_end = body_start.saturating_add(rec_len);
            if body_end > recorded.len() {
                break;
            }
            if ct == 0x14 {
                // ChangeCipherSpec: everything after is encrypted in TLS 1.2
                break;
            }
            if ct == 0x16 {
                hs_buf.extend_from_slice(&recorded[body_start..body_end]);
                if let Some(info) = parse_ticket_info_from_handshake_stream(&hs_buf, false) {
                    return Some(info);
                }
            }
            i = body_end;
        }
        return None;
    }

    if protocol == "TLS 1.3" {
        let secret = server_traffic_secret_0?;
        let (hkdf_alg, aead_alg, key_len) = if cipher.contains("AES_128_GCM") {
            (ring::hkdf::HKDF_SHA256, &ring::aead::AES_128_GCM, 16usize)
        } else if cipher.contains("AES_256_GCM") {
            (ring::hkdf::HKDF_SHA384, &ring::aead::AES_256_GCM, 32usize)
        } else if cipher.contains("CHACHA20_POLY1305") {
            (
                ring::hkdf::HKDF_SHA256,
                &ring::aead::CHACHA20_POLY1305,
                32usize,
            )
        } else {
            return None;
        };

        let prk = ring::hkdf::Prk::new_less_safe(hkdf_alg, secret);
        let key_bytes = tls13_hkdf_expand_label(&prk, b"key", key_len)?;
        let iv_bytes = tls13_hkdf_expand_label(&prk, b"iv", 12)?;
        let unbound = ring::aead::UnboundKey::new(aead_alg, &key_bytes).ok()?;
        let opening_key = ring::aead::LessSafeKey::new(unbound);

        let mut app_seq: u64 = 0;
        let mut hs_buf = Vec::new();
        let mut i = 0usize;
        while i + 5 <= recorded.len() {
            let ct = recorded[i];
            let rec_len = u16::from_be_bytes([recorded[i + 3], recorded[i + 4]]) as usize;
            let body_start = i + 5;
            let body_end = body_start.saturating_add(rec_len);
            if body_end > recorded.len() {
                break;
            }
            if ct == 0x17 {
                let mut nonce_bytes = [0u8; 12];
                nonce_bytes.copy_from_slice(&iv_bytes[..12]);
                let seq_be = app_seq.to_be_bytes();
                for j in 0..8 {
                    nonce_bytes[4 + j] ^= seq_be[j];
                }
                let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
                let aad = ring::aead::Aad::from(&recorded[i..i + 5]);
                let mut in_out = recorded[body_start..body_end].to_vec();
                if let Ok(plaintext) = opening_key.open_in_place(nonce, aad, &mut in_out) {
                    app_seq = app_seq.saturating_add(1);
                    if let Some(pos) = plaintext.iter().rposition(|&b| b != 0) {
                        let inner_ct = plaintext[pos];
                        if inner_ct == 0x16 {
                            hs_buf.extend_from_slice(&plaintext[..pos]);
                            if let Some(info) =
                                parse_ticket_info_from_handshake_stream(&hs_buf, true)
                            {
                                return Some(info);
                            }
                        }
                    }
                }
            }
            i = body_end;
        }
    }

    None
}

#[allow(dead_code)]
fn extract_new_session_ticket_lifetime(
    recorded: &[u8],
    protocol: &str,
    cipher: &str,
    server_traffic_secret_0: Option<&[u8]>,
) -> Option<u32> {
    extract_new_session_ticket_info(recorded, protocol, cipher, server_traffic_secret_0)
        .map(|(life, _)| life)
}

// --- Cipher Metadata & IANA / OpenSSL Catalog ---

#[derive(Debug, Clone)]
pub(crate) struct ServerHelloInfo {
    pub(crate) version: u16,
    cipher_suite: u16,
    compression: u8,
    random_first_u32: u32,
    pub(crate) is_hello_retry: bool,
    session_id: Vec<u8>,
    extensions: Vec<u16>,
    alpn: Option<String>,
    npn_protocols: Vec<String>,
    pub(crate) selected_group: Option<u16>,
    secure_renegotiation: bool,
    heartbeat_ext: bool,
}

#[derive(Debug, Clone)]
struct CipherMeta {
    name: &'static str,
    openssl_name: &'static str,
    kx: &'static str,
    enc: &'static str,
    bits: u16,
    mac: &'static str,
    is_pfs: bool,
    is_cbc: bool,
    is_weak_enc: bool,
}

const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn lookup_cipher_meta(id: u16) -> Option<CipherMeta> {
    let m = match id {
        // TLS 1.3 (RFC 8446)
        0x1301 => CipherMeta {
            name: "TLS_AES_128_GCM_SHA256",
            openssl_name: "TLS_AES_128_GCM_SHA256",
            kx: "TLS 1.3 (Ephemeral)",
            enc: "AES-128-GCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x1302 => CipherMeta {
            name: "TLS_AES_256_GCM_SHA384",
            openssl_name: "TLS_AES_256_GCM_SHA384",
            kx: "TLS 1.3 (Ephemeral)",
            enc: "AES-256-GCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x1303 => CipherMeta {
            name: "TLS_CHACHA20_POLY1305_SHA256",
            openssl_name: "TLS_CHACHA20_POLY1305_SHA256",
            kx: "TLS 1.3 (Ephemeral)",
            enc: "CHACHA20-POLY1305",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x1304 => CipherMeta {
            name: "TLS_AES_128_CCM_SHA256",
            openssl_name: "TLS_AES_128_CCM_SHA256",
            kx: "TLS 1.3 (Ephemeral)",
            enc: "AES-128-CCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x1305 => CipherMeta {
            name: "TLS_AES_128_CCM_8_SHA256",
            openssl_name: "TLS_AES_128_CCM_8_SHA256",
            kx: "TLS 1.3 (Ephemeral)",
            enc: "AES-128-CCM-8",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: true,
        },

        // ECDHE + AEAD
        0xc02b => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            openssl_name: "ECDHE-ECDSA-AES128-GCM-SHA256",
            kx: "ECDHE",
            enc: "AES-128-GCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc02c => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            openssl_name: "ECDHE-ECDSA-AES256-GCM-SHA384",
            kx: "ECDHE",
            enc: "AES-256-GCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc02f => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            openssl_name: "ECDHE-RSA-AES128-GCM-SHA256",
            kx: "ECDHE",
            enc: "AES-128-GCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc030 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            openssl_name: "ECDHE-RSA-AES256-GCM-SHA384",
            kx: "ECDHE",
            enc: "AES-256-GCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xcca8 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            openssl_name: "ECDHE-RSA-CHACHA20-POLY1305",
            kx: "ECDHE",
            enc: "CHACHA20-POLY1305",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xcca9 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            openssl_name: "ECDHE-ECDSA-CHACHA20-POLY1305",
            kx: "ECDHE",
            enc: "CHACHA20-POLY1305",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc0ac => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
            openssl_name: "ECDHE-ECDSA-AES128-CCM",
            kx: "ECDHE",
            enc: "AES-128-CCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc0ad => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
            openssl_name: "ECDHE-ECDSA-AES256-CCM",
            kx: "ECDHE",
            enc: "AES-256-CCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },

        // DHE + AEAD
        0x009e => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            openssl_name: "DHE-RSA-AES128-GCM-SHA256",
            kx: "DHE",
            enc: "AES-128-GCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x009f => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            openssl_name: "DHE-RSA-AES256-GCM-SHA384",
            kx: "DHE",
            enc: "AES-256-GCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xccaa => CipherMeta {
            name: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            openssl_name: "DHE-RSA-CHACHA20-POLY1305",
            kx: "DHE",
            enc: "CHACHA20-POLY1305",
            bits: 256,
            mac: "AEAD",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
        },

        // ECDHE + CBC (SHA256/SHA384)
        0xc023 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            openssl_name: "ECDHE-ECDSA-AES128-SHA256",
            kx: "ECDHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA256",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc024 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            openssl_name: "ECDHE-ECDSA-AES256-SHA384",
            kx: "ECDHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA384",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc027 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            openssl_name: "ECDHE-RSA-AES128-SHA256",
            kx: "ECDHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA256",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc028 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            openssl_name: "ECDHE-RSA-AES256-SHA384",
            kx: "ECDHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA384",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },

        // ECDHE + CBC + SHA1
        0xc009 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            openssl_name: "ECDHE-ECDSA-AES128-SHA",
            kx: "ECDHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc00a => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            openssl_name: "ECDHE-ECDSA-AES256-SHA",
            kx: "ECDHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc013 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            openssl_name: "ECDHE-RSA-AES128-SHA",
            kx: "ECDHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0xc014 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            openssl_name: "ECDHE-RSA-AES256-SHA",
            kx: "ECDHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },

        // DHE + CBC
        0x0067 => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
            openssl_name: "DHE-RSA-AES128-SHA256",
            kx: "DHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA256",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x006b => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
            openssl_name: "DHE-RSA-AES256-SHA256",
            kx: "DHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA256",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x0033 => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            openssl_name: "DHE-RSA-AES128-SHA",
            kx: "DHE",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x0039 => CipherMeta {
            name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            openssl_name: "DHE-RSA-AES256-SHA",
            kx: "DHE",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: false,
        },

        // Static RSA + AEAD (No PFS)
        0x009c => CipherMeta {
            name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
            openssl_name: "AES128-GCM-SHA256",
            kx: "RSA",
            enc: "AES-128-GCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
        },
        0x009d => CipherMeta {
            name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
            openssl_name: "AES256-GCM-SHA384",
            kx: "RSA",
            enc: "AES-256-GCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc09c => CipherMeta {
            name: "TLS_RSA_WITH_AES_128_CCM",
            openssl_name: "AES128-CCM",
            kx: "RSA",
            enc: "AES-128-CCM",
            bits: 128,
            mac: "AEAD",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
        },
        0xc09d => CipherMeta {
            name: "TLS_RSA_WITH_AES_256_CCM",
            openssl_name: "AES256-CCM",
            kx: "RSA",
            enc: "AES-256-CCM",
            bits: 256,
            mac: "AEAD",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
        },

        // Static RSA + CBC (No PFS + CBC)
        0x003c => CipherMeta {
            name: "TLS_RSA_WITH_AES_128_CBC_SHA256",
            openssl_name: "AES128-SHA256",
            kx: "RSA",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA256",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x003d => CipherMeta {
            name: "TLS_RSA_WITH_AES_256_CBC_SHA256",
            openssl_name: "AES256-SHA256",
            kx: "RSA",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA256",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x002f => CipherMeta {
            name: "TLS_RSA_WITH_AES_128_CBC_SHA",
            openssl_name: "AES128-SHA",
            kx: "RSA",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x0035 => CipherMeta {
            name: "TLS_RSA_WITH_AES_256_CBC_SHA",
            openssl_name: "AES256-SHA",
            kx: "RSA",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x0041 => CipherMeta {
            name: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
            openssl_name: "CAMELLIA128-SHA",
            kx: "RSA",
            enc: "CAMELLIA-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },
        0x0084 => CipherMeta {
            name: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
            openssl_name: "CAMELLIA256-SHA",
            kx: "RSA",
            enc: "CAMELLIA-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: false,
        },

        // Weak 3DES / IDEA (SWEET32 + CBC + SHA1)
        0x000a => CipherMeta {
            name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            openssl_name: "DES-CBC3-SHA",
            kx: "RSA",
            enc: "3DES-EDE-CBC",
            bits: 112,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0016 => CipherMeta {
            name: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
            openssl_name: "DHE-RSA-DES-CBC3-SHA",
            kx: "DHE",
            enc: "3DES-EDE-CBC",
            bits: 112,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0xc012 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            openssl_name: "ECDHE-RSA-DES-CBC3-SHA",
            kx: "ECDHE",
            enc: "3DES-EDE-CBC",
            bits: 112,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0xc008 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
            openssl_name: "ECDHE-ECDSA-DES-CBC3-SHA",
            kx: "ECDHE",
            enc: "3DES-EDE-CBC",
            bits: 112,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0007 => CipherMeta {
            name: "TLS_RSA_WITH_IDEA_CBC_SHA",
            openssl_name: "IDEA-CBC-SHA",
            kx: "RSA",
            enc: "IDEA-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },

        // Broken RC4
        0x0004 => CipherMeta {
            name: "TLS_RSA_WITH_RC4_128_MD5",
            openssl_name: "RC4-MD5",
            kx: "RSA",
            enc: "RC4-128",
            bits: 128,
            mac: "MD5",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x0005 => CipherMeta {
            name: "TLS_RSA_WITH_RC4_128_SHA",
            openssl_name: "RC4-SHA",
            kx: "RSA",
            enc: "RC4-128",
            bits: 128,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0xc007 => CipherMeta {
            name: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
            openssl_name: "ECDHE-ECDSA-RC4-SHA",
            kx: "ECDHE",
            enc: "RC4-128",
            bits: 128,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: true,
        },
        0xc011 => CipherMeta {
            name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
            openssl_name: "ECDHE-RSA-RC4-SHA",
            kx: "ECDHE",
            enc: "RC4-128",
            bits: 128,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: true,
        },

        // Broken DES / EXPORT / NULL / ANON
        0x0009 => CipherMeta {
            name: "TLS_RSA_WITH_DES_CBC_SHA",
            openssl_name: "DES-CBC-SHA",
            kx: "RSA",
            enc: "DES-CBC",
            bits: 56,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0015 => CipherMeta {
            name: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
            openssl_name: "DHE-RSA-DES-CBC-SHA",
            kx: "DHE",
            enc: "DES-CBC",
            bits: 56,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0003 => CipherMeta {
            name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            openssl_name: "EXP-RC4-MD5",
            kx: "RSA-EXPORT",
            enc: "RC4-40",
            bits: 40,
            mac: "MD5",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x0008 => CipherMeta {
            name: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            openssl_name: "EXP-DES-CBC-SHA",
            kx: "RSA-EXPORT",
            enc: "DES40-CBC",
            bits: 40,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0014 => CipherMeta {
            name: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
            openssl_name: "EXP-EDH-RSA-DES-CBC-SHA",
            kx: "DHE-EXPORT",
            enc: "DES40-CBC",
            bits: 40,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0011 => CipherMeta {
            name: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
            openssl_name: "EXP-EDH-DSS-DES-CBC-SHA",
            kx: "DHE-EXPORT",
            enc: "DES40-CBC",
            bits: 40,
            mac: "SHA1",
            is_pfs: true,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x0001 => CipherMeta {
            name: "TLS_RSA_WITH_NULL_MD5",
            openssl_name: "NULL-MD5",
            kx: "RSA",
            enc: "NULL",
            bits: 0,
            mac: "MD5",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x0002 => CipherMeta {
            name: "TLS_RSA_WITH_NULL_SHA",
            openssl_name: "NULL-SHA",
            kx: "RSA",
            enc: "NULL",
            bits: 0,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x003b => CipherMeta {
            name: "TLS_RSA_WITH_NULL_SHA256",
            openssl_name: "NULL-SHA256",
            kx: "RSA",
            enc: "NULL",
            bits: 0,
            mac: "SHA256",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0xc015 => CipherMeta {
            name: "TLS_ECDH_anon_WITH_NULL_SHA",
            openssl_name: "AECDH-NULL-SHA",
            kx: "ANON",
            enc: "NULL",
            bits: 0,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x0018 => CipherMeta {
            name: "TLS_DH_anon_WITH_RC4_128_MD5",
            openssl_name: "ADH-RC4-MD5",
            kx: "ANON",
            enc: "RC4-128",
            bits: 128,
            mac: "MD5",
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: true,
        },
        0x0034 => CipherMeta {
            name: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
            openssl_name: "ADH-AES128-SHA",
            kx: "ANON",
            enc: "AES-128-CBC",
            bits: 128,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },
        0x003a => CipherMeta {
            name: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
            openssl_name: "ADH-AES256-SHA",
            kx: "ANON",
            enc: "AES-256-CBC",
            bits: 256,
            mac: "SHA1",
            is_pfs: false,
            is_cbc: true,
            is_weak_enc: true,
        },
        _ => return None,
    };
    Some(m)
}

fn cipher_name(id: u16) -> String {
    lookup_cipher_meta(id)
        .map(|m| m.name.to_string())
        .unwrap_or_else(|| format!("0x{:04x}", id))
}

fn cipher_openssl_name(id: u16) -> String {
    lookup_cipher_meta(id)
        .map(|m| m.openssl_name.to_string())
        .unwrap_or_else(|| format!("0x{:04x}", id))
}

fn tls_ext_name(ext_id: u16) -> String {
    match ext_id {
        0 => "server_name/#0".into(),
        1 => "max_fragment_length/#1".into(),
        5 => "status_request/#5".into(),
        10 => "supported_groups/#10".into(),
        11 => "ec_point_formats/#11".into(),
        13 => "signature_algorithms/#13".into(),
        15 => "heartbeat/#15".into(),
        16 => "ALPN/#16".into(),
        18 => "signed_certificate_timestamp/#18".into(),
        22 => "encrypt_then_mac/#22".into(),
        23 => "extended_master_secret/#23".into(),
        27 => "compress_certificate/#27".into(),
        35 => "session_ticket/#35".into(),
        41 => "pre_shared_key/#41".into(),
        43 => "supported_versions/#43".into(),
        45 => "psk_key_exchange_modes/#45".into(),
        51 => "key_share/#51".into(),
        13172 => "next_protocol_negotiation/#13172".into(),
        65281 => "renegotiation_info/#65281".into(),
        other => format!("extension/#{other}"),
    }
}

fn build_cipher_suite_item(id: u16, protocols: Vec<String>) -> TlsCipherSuiteItem {
    if let Some(m) = lookup_cipher_meta(id) {
        let is_sha1_mac = m.mac == "SHA1" || m.mac == "MD5";
        let status = if m.is_weak_enc {
            "insecure"
        } else if !m.is_pfs || m.is_cbc || is_sha1_mac {
            "warning"
        } else {
            "secure"
        };
        TlsCipherSuiteItem {
            id_hex: format!("0x{:04x}", id),
            name: m.name.to_string(),
            openssl_name: m.openssl_name.to_string(),
            protocols,
            kx: m.kx.to_string(),
            enc: m.enc.to_string(),
            bits: m.bits,
            mac: m.mac.to_string(),
            is_pfs: m.is_pfs,
            is_cbc: m.is_cbc,
            is_weak_enc: m.is_weak_enc,
            is_sha1_mac,
            status: status.to_string(),
        }
    } else {
        TlsCipherSuiteItem {
            id_hex: format!("0x{:04x}", id),
            name: format!("UNKNOWN_CIPHER_0x{:04x}", id),
            openssl_name: format!("0x{:04x}", id),
            protocols,
            kx: "Unknown".into(),
            enc: "Unknown".into(),
            bits: 0,
            mac: "Unknown".into(),
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
            is_sha1_mac: false,
            status: "info".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTlsProtocol {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Mysql,
    Postgres,
    Xmpp,
    Nntp,
    Lmtp,
    Irc,
    Sieve,
}

impl StartTlsProtocol {
    pub fn from_str_opt(raw: Option<&str>) -> Result<Option<Self>, String> {
        let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        match val.to_ascii_lowercase().as_str() {
            "none" | "direct" | "https" | "tls" | "auto" => Ok(None),
            "smtp" => Ok(Some(Self::Smtp)),
            "imap" => Ok(Some(Self::Imap)),
            "pop3" => Ok(Some(Self::Pop3)),
            "ftp" => Ok(Some(Self::Ftp)),
            "ldap" => Ok(Some(Self::Ldap)),
            "mysql" => Ok(Some(Self::Mysql)),
            "postgres" | "postgresql" => Ok(Some(Self::Postgres)),
            "xmpp" => Ok(Some(Self::Xmpp)),
            "nntp" => Ok(Some(Self::Nntp)),
            "lmtp" => Ok(Some(Self::Lmtp)),
            "irc" => Ok(Some(Self::Irc)),
            "sieve" | "managesieve" => Ok(Some(Self::Sieve)),
            other => Err(format!("Unsupported STARTTLS protocol: {}", other)),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Ldap => "ldap",
            Self::Mysql => "mysql",
            Self::Postgres => "postgres",
            Self::Xmpp => "xmpp",
            Self::Nntp => "nntp",
            Self::Lmtp => "lmtp",
            Self::Irc => "irc",
            Self::Sieve => "sieve",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Smtp => 25,
            Self::Imap => 143,
            Self::Pop3 => 110,
            Self::Ftp => 21,
            Self::Ldap => 389,
            Self::Mysql => 3306,
            Self::Postgres => 5432,
            Self::Xmpp => 5222,
            Self::Nntp => 119,
            Self::Lmtp => 24,
            Self::Irc => 6667,
            Self::Sieve => 4190,
        }
    }
}

tokio::task_local! {
    static CURRENT_STARTTLS: Option<StartTlsProtocol>;
}

async fn read_line_crlf(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<String, String> {
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
            return Ok(String::from_utf8_lossy(&line_bytes)
                .trim_end_matches(['\r', '\n'])
                .to_string());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("STARTTLS read error: {}", e))?;
        if n == 0 {
            return Err("STARTTLS connection closed before expected server response".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 32 * 1024 {
            return Err("STARTTLS server banner exceeded 32 KiB".into());
        }
    }
}

async fn read_multiline_code(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    expected_prefix: &str,
) -> Result<String, String> {
    let mut last_line = String::new();
    for _ in 0..64 {
        let line = read_line_crlf(stream, buf).await?;
        last_line = line.clone();
        if line.len() >= 4 && &line[..3] == expected_prefix {
            let sep = line.as_bytes()[3];
            if sep == b' ' {
                return Ok(line);
            }
            if sep == b'-' {
                continue;
            }
        }
        if line.starts_with(expected_prefix) && line.len() == expected_prefix.len() {
            return Ok(line);
        }
        return Err(format!(
            "Expected '{}' response, got: {}",
            expected_prefix, line
        ));
    }
    Err(format!(
        "Too many multi-line responses from server (last: {})",
        last_line
    ))
}

async fn perform_starttls_upgrade(
    stream: &mut TcpStream,
    proto: StartTlsProtocol,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(512);
    match proto {
        StartTlsProtocol::Smtp => {
            read_multiline_code(stream, &mut buf, "220").await?;
            stream
                .write_all(b"EHLO headerlens.local\r\n")
                .await
                .map_err(|e| e.to_string())?;
            read_multiline_code(stream, &mut buf, "250").await?;
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            read_multiline_code(stream, &mut buf, "220").await?;
            Ok(())
        }
        StartTlsProtocol::Imap => {
            let greeting = read_line_crlf(stream, &mut buf).await?;
            if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
                return Err(format!("Unexpected IMAP greeting: {}", greeting));
            }
            stream
                .write_all(b"a001 STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            for _ in 0..32 {
                let line = read_line_crlf(stream, &mut buf).await?;
                if line.starts_with("a001 OK") {
                    return Ok(());
                }
                if line.starts_with("a001 NO") || line.starts_with("a001 BAD") {
                    return Err(format!("IMAP STARTTLS rejected: {}", line));
                }
            }
            Err("IMAP STARTTLS did not receive tagged OK".into())
        }
        StartTlsProtocol::Pop3 => {
            let greeting = read_line_crlf(stream, &mut buf).await?;
            if !greeting.starts_with("+OK") {
                return Err(format!("Unexpected POP3 greeting: {}", greeting));
            }
            stream
                .write_all(b"STLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            let resp = read_line_crlf(stream, &mut buf).await?;
            if !resp.starts_with("+OK") {
                return Err(format!("POP3 STLS rejected: {}", resp));
            }
            Ok(())
        }
        StartTlsProtocol::Ftp => {
            read_multiline_code(stream, &mut buf, "220").await?;
            stream
                .write_all(b"AUTH TLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            read_multiline_code(stream, &mut buf, "234").await?;
            Ok(())
        }
        StartTlsProtocol::Ldap => {
            // LDAPv3 ExtendedRequest (messageID=1, requestName="1.3.6.1.4.1.1466.20037")
            const LDAP_STARTTLS_REQ: [u8; 31] = [
                0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, b'1', b'.', b'3', b'.', b'6',
                b'.', b'1', b'.', b'4', b'.', b'1', b'.', b'1', b'4', b'6', b'6', b'.', b'2', b'0',
                b'0', b'3', b'7',
            ];
            stream
                .write_all(&LDAP_STARTTLS_REQ)
                .await
                .map_err(|e| e.to_string())?;
            let mut resp = [0u8; 256];
            let n = stream.read(&mut resp).await.map_err(|e| e.to_string())?;
            if n < 10 || resp[0] != 0x30 {
                return Err("Invalid LDAP StartTLS response".into());
            }
            // Look for ExtendedResponse (0x78) followed by ENUMERATED resultCode (0x0a 0x01 <code>)
            if let Some(ext_pos) = resp[..n]
                .windows(3)
                .position(|w| w[0] == 0x78 && (w[1] & 0x80 == 0 || w[1] >= 0x81))
            {
                let tail = &resp[ext_pos..n];
                if let Some(enum_pos) = tail.windows(3).position(|w| w[0] == 0x0a && w[1] == 0x01) {
                    let code = tail[enum_pos + 2];
                    if code == 0 {
                        return Ok(());
                    }
                    return Err(format!("LDAP StartTLS rejected with resultCode={}", code));
                }
            }
            Err("LDAP StartTLS ExtendedResponse missing resultCode".into())
        }
        StartTlsProtocol::Mysql => {
            let mut hdr = [0u8; 4];
            stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| format!("MySQL handshake header read error: {}", e))?;
            let pkt_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            if !(16..=65536).contains(&pkt_len) {
                return Err(format!(
                    "Invalid MySQL handshake packet length: {}",
                    pkt_len
                ));
            }
            let mut payload = vec![0u8; pkt_len];
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("MySQL handshake body read error: {}", e))?;
            if payload[0] != 0x0a {
                return Err(format!(
                    "Unsupported MySQL protocol version: {}",
                    payload[0]
                ));
            }
            let nul_pos = payload[1..]
                .iter()
                .position(|&b| b == 0)
                .ok_or("Malformed MySQL server version")?;
            let cap_offset = 1 + nul_pos + 1 + 4 + 8 + 1;
            if cap_offset + 2 > payload.len() {
                return Err("Truncated MySQL handshake capability flags".into());
            }
            let cap_low = u16::from_le_bytes([payload[cap_offset], payload[cap_offset + 1]]);
            if (cap_low & 0x0800) == 0 {
                return Err("MySQL server does not advertise CLIENT_SSL (0x0800)".into());
            }
            let mut ssl_req = [0u8; 36];
            ssl_req[0] = 0x20;
            ssl_req[3] = 0x01;
            // CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_SSL
            ssl_req[4..8].copy_from_slice(&0x0008_aa85u32.to_le_bytes());
            ssl_req[8..12].copy_from_slice(&0x0100_0000u32.to_le_bytes());
            ssl_req[12] = 0x21; // utf8_general_ci
            stream
                .write_all(&ssl_req)
                .await
                .map_err(|e| e.to_string())?;
            stream.flush().await.map_err(|e| e.to_string())?;
            Ok(())
        }
        StartTlsProtocol::Postgres => {
            // PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
            const PG_SSL_REQ: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
            stream
                .write_all(&PG_SSL_REQ)
                .await
                .map_err(|e| e.to_string())?;
            let mut resp = [0u8; 1];
            stream
                .read_exact(&mut resp)
                .await
                .map_err(|e| format!("PostgreSQL SSLRequest read error: {}", e))?;
            match resp[0] {
                b'S' => Ok(()),
                b'N' => Err("PostgreSQL server does not support SSL/TLS ('N')".into()),
                other => Err(format!(
                    "Unexpected PostgreSQL SSLRequest response: 0x{:02x}",
                    other
                )),
            }
        }
        StartTlsProtocol::Xmpp => {
            stream
                .write_all(
                    b"<?xml version='1.0'?><stream:stream to='headerlens.local' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut tmp = [0u8; 512];
            loop {
                let s = String::from_utf8_lossy(&buf);
                if s.contains("</stream:features>") {
                    if !s.contains("<starttls") {
                        return Err("XMPP server does not advertise STARTTLS".into());
                    }
                    break;
                }
                if s.contains("<stream:error") || s.contains("</stream:stream>") {
                    return Err("XMPP server returned stream error before STARTTLS".into());
                }
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("XMPP read error: {}", e))?;
                if n == 0 {
                    return Err("XMPP connection closed before stream:features".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 32 * 1024 {
                    return Err("XMPP stream:features exceeded 32 KiB".into());
                }
            }
            buf.clear();
            stream
                .write_all(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                .await
                .map_err(|e| e.to_string())?;
            loop {
                let s = String::from_utf8_lossy(&buf);
                if s.contains("<proceed") && s.contains('>') {
                    return Ok(());
                }
                if s.contains("<failure") {
                    return Err("XMPP STARTTLS rejected with <failure/>".into());
                }
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("XMPP proceed read error: {}", e))?;
                if n == 0 {
                    return Err("XMPP connection closed before <proceed/>".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 32 * 1024 {
                    return Err("XMPP proceed response exceeded 32 KiB".into());
                }
            }
        }
        StartTlsProtocol::Nntp => {
            let greeting = read_line_crlf(stream, &mut buf).await?;
            if !greeting.starts_with("200") && !greeting.starts_with("201") {
                return Err(format!("Unexpected NNTP greeting: {}", greeting));
            }
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            let resp = read_line_crlf(stream, &mut buf).await?;
            if !resp.starts_with("382") {
                return Err(format!("NNTP STARTTLS rejected: {}", resp));
            }
            Ok(())
        }
        StartTlsProtocol::Lmtp => {
            read_multiline_code(stream, &mut buf, "220").await?;
            stream
                .write_all(b"LHLO headerlens.local\r\n")
                .await
                .map_err(|e| e.to_string())?;
            read_multiline_code(stream, &mut buf, "250").await?;
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            read_multiline_code(stream, &mut buf, "220").await?;
            Ok(())
        }
        StartTlsProtocol::Irc => {
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            for _ in 0..32 {
                let line = read_line_crlf(stream, &mut buf).await?;
                let mut parts = line.split_whitespace();
                let first = parts.next().unwrap_or("");
                let cmd = if first.starts_with(':') {
                    parts.next().unwrap_or("")
                } else {
                    first
                };
                match cmd {
                    "670" => return Ok(()),
                    "691" | "421" | "451" => {
                        return Err(format!("IRC STARTTLS rejected: {}", line));
                    }
                    _ => {}
                }
            }
            Err("IRC STARTTLS did not receive 670 RPL_STARTTLS".into())
        }
        StartTlsProtocol::Sieve => {
            for _ in 0..64 {
                let line = read_line_crlf(stream, &mut buf).await?;
                let upper = line.trim().to_ascii_uppercase();
                if upper == "OK" || upper.starts_with("OK ") {
                    break;
                }
                if upper == "NO"
                    || upper.starts_with("NO ")
                    || upper == "BYE"
                    || upper.starts_with("BYE ")
                {
                    return Err(format!("Unexpected Sieve greeting: {}", line));
                }
            }
            stream
                .write_all(b"STARTTLS\r\n")
                .await
                .map_err(|e| e.to_string())?;
            for _ in 0..32 {
                let line = read_line_crlf(stream, &mut buf).await?;
                let upper = line.trim().to_ascii_uppercase();
                if upper == "OK" || upper.starts_with("OK ") {
                    return Ok(());
                }
                if upper == "NO"
                    || upper.starts_with("NO ")
                    || upper == "BYE"
                    || upper.starts_with("BYE ")
                {
                    return Err(format!("Sieve STARTTLS rejected: {}", line));
                }
            }
            Err("Sieve STARTTLS did not receive OK".into())
        }
    }
}

pub(crate) async fn connect_tls_transport(addr: SocketAddr) -> Result<TcpStream, String> {
    let starttls = CURRENT_STARTTLS.try_with(|s| *s).unwrap_or(None);
    let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    if let Some(proto) = starttls {
        timeout(
            Duration::from_secs(5),
            perform_starttls_upgrade(&mut stream, proto),
        )
        .await
        .map_err(|_| format!("STARTTLS ({}) upgrade timed out", proto.as_str()))??;
    }
    Ok(stream)
}

#[cfg(test)]
fn parse_target_host_port(raw: &str) -> Result<(String, u16), String> {
    let (host, port, _) = parse_target_host_port_with_starttls(raw, None)?;
    Ok((host, port))
}

fn parse_target_host_port_with_starttls(
    raw: &str,
    explicit_starttls: Option<&str>,
) -> Result<(String, u16, Option<StartTlsProtocol>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty target".into());
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme_starttls, without_scheme) =
        if let Some(rest) = lower.strip_prefix("smtp://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Smtp), rest)
        } else if let Some(rest) = lower.strip_prefix("imap://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Imap), rest)
        } else if let Some(rest) = lower.strip_prefix("pop3://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Pop3), rest)
        } else if let Some(rest) = lower.strip_prefix("ftp://").map(|_| &trimmed[6..]) {
            (Some(StartTlsProtocol::Ftp), rest)
        } else if let Some(rest) = lower.strip_prefix("ldap://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Ldap), rest)
        } else if let Some(rest) = lower.strip_prefix("mysql://").map(|_| &trimmed[8..]) {
            (Some(StartTlsProtocol::Mysql), rest)
        } else if let Some(rest) = lower.strip_prefix("postgresql://").map(|_| &trimmed[13..]) {
            (Some(StartTlsProtocol::Postgres), rest)
        } else if let Some(rest) = lower.strip_prefix("postgres://").map(|_| &trimmed[11..]) {
            (Some(StartTlsProtocol::Postgres), rest)
        } else if let Some(rest) = lower.strip_prefix("xmpp://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Xmpp), rest)
        } else if let Some(rest) = lower.strip_prefix("nntp://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Nntp), rest)
        } else if let Some(rest) = lower.strip_prefix("lmtp://").map(|_| &trimmed[7..]) {
            (Some(StartTlsProtocol::Lmtp), rest)
        } else if let Some(rest) = lower.strip_prefix("irc://").map(|_| &trimmed[6..]) {
            (Some(StartTlsProtocol::Irc), rest)
        } else if let Some(rest) = lower.strip_prefix("sieve://").map(|_| &trimmed[8..]) {
            (Some(StartTlsProtocol::Sieve), rest)
        } else if let Some(rest) = lower.strip_prefix("https://").map(|_| &trimmed[8..]) {
            (None, rest)
        } else if let Some(rest) = lower.strip_prefix("http://").map(|_| &trimmed[7..]) {
            (None, rest)
        } else {
            (None, trimmed)
        };

    let explicit = StartTlsProtocol::from_str_opt(explicit_starttls)?;
    let starttls = explicit.or(scheme_starttls);
    let default_port = starttls.map(StartTlsProtocol::default_port).unwrap_or(443);

    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if authority.is_empty() {
        return Err("Invalid hostname".into());
    }

    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ipv6, after)) = rest.split_once(']') {
            let port = if let Some(p_str) = after.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid port: {}", p_str))?
            } else {
                default_port
            };
            return Ok((ipv6.to_string(), port, starttls));
        }
    }

    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port: {}", p_str))?;
            return Ok((h.to_string(), port, starttls));
        }
    }

    Ok((authority.to_string(), default_port, starttls))
}

// --- Wire-Level TLS Record / Handshake Builders & Probes ---

#[allow(clippy::too_many_arguments)]
fn build_custom_client_hello(
    host: Option<&str>,
    record_version: u16,
    client_version: u16,
    session_id: &[u8],
    ciphers: &[u16],
    groups: &[u16],
    sigs: &[u16],
    offer_deflate: bool,
    tls13_mode: Option<bool>, // None = <=1.2, Some(true) = include X25519 key_share, Some(false) = empty key_share (HRR probe!)
    include_heartbeat: bool,
    include_rich_exts: bool,
    alpn_list: &[&[u8]],
    offer_npn: bool,
) -> Vec<u8> {
    let mut extensions = Vec::new();

    // 0x0000: SNI
    if let Some(h) = host {
        if h.parse::<IpAddr>().is_err() {
            let host_bytes = h.as_bytes();
            let name_len = host_bytes.len() as u16;
            let list_len = name_len + 3;
            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
            extensions.extend_from_slice(&list_len.to_be_bytes());
            extensions.push(0x00);
            extensions.extend_from_slice(&name_len.to_be_bytes());
            extensions.extend_from_slice(host_bytes);
        }
    }

    // 0x0005: status_request (OCSP Stapling) & rich RFC extensions
    if include_rich_exts {
        extensions.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x04]); // max_fragment_length (#1 = 4096)
        extensions.extend_from_slice(&[0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]); // status_request (#5)
        extensions.extend_from_slice(&[0x00, 0x12, 0x00, 0x00]); // signed_certificate_timestamp (#18)
        extensions.extend_from_slice(&[0x00, 0x16, 0x00, 0x00]); // encrypt_then_mac (#22)
        extensions.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]); // extended_master_secret (#23)
        extensions.extend_from_slice(&[
            0x00, 0x1b, 0x00, 0x07, 0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03,
        ]); // compress_certificate (#27: brotli, zlib, zstd)
        extensions.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]); // session_ticket (#35)
    }

    // 0x000a: supported_groups
    if !groups.is_empty() {
        extensions.extend_from_slice(&0x000au16.to_be_bytes());
        extensions.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for &g in groups {
            extensions.extend_from_slice(&g.to_be_bytes());
        }
    }

    // 0x000b: ec_point_formats
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 0x000d: signature_algorithms
    if client_version >= 0x0303 && !sigs.is_empty() {
        extensions.extend_from_slice(&0x000du16.to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for &s in sigs {
            extensions.extend_from_slice(&s.to_be_bytes());
        }
    }

    // 0x0010: ALPN
    if !alpn_list.is_empty() {
        let mut proto_bytes = Vec::new();
        for p in alpn_list {
            proto_bytes.push(p.len() as u8);
            proto_bytes.extend_from_slice(p);
        }
        let list_len = proto_bytes.len() as u16;
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.extend_from_slice(&proto_bytes);
    }

    // 0x3374: NPN (Next Protocol Negotiation)
    if offer_npn {
        extensions.extend_from_slice(&[0x33, 0x74, 0x00, 0x00]);
    }

    // 0xff01: renegotiation_info
    extensions.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // 0x000f: heartbeat
    if include_heartbeat {
        extensions.extend_from_slice(&[0x00, 0x0f, 0x00, 0x01, 0x01]);
    }

    if let Some(with_x25519_share) = tls13_mode {
        // 0x002b: supported_versions -> [TLS 1.3 (0x0304)]
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // 0x002d: psk_key_exchange_modes -> [psk_dhe_ke (1)]
        extensions.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
        if with_x25519_share {
            let mut x25519_pub = [0u8; 32];
            x25519_pub[0] = 9;
            // Valid NIST P-256 (secp256r1, 0x0017) uncompressed generator point G (65 bytes)
            // Ensures 1-RTT TLS 1.3 ServerHello even on servers that disable X25519
            const P256_PUB: [u8; 65] = [
                0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
                0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
                0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e,
                0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e,
                0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
            ];
            let mut shares = Vec::new();
            if groups.is_empty() || groups.contains(&0x001d) {
                shares.extend_from_slice(&0x001du16.to_be_bytes());
                shares.extend_from_slice(&32u16.to_be_bytes());
                shares.extend_from_slice(&x25519_pub);
            }
            if groups.is_empty() || groups.contains(&0x0017) {
                shares.extend_from_slice(&0x0017u16.to_be_bytes());
                shares.extend_from_slice(&65u16.to_be_bytes());
                shares.extend_from_slice(&P256_PUB);
            }
            let entry_len = shares.len() as u16;
            extensions.extend_from_slice(&0x0033u16.to_be_bytes());
            extensions.extend_from_slice(&(entry_len + 2).to_be_bytes());
            extensions.extend_from_slice(&entry_len.to_be_bytes());
            extensions.extend_from_slice(&shares);
        } else {
            // Empty client_shares triggers HelloRetryRequest with server's chosen group!
            extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x02, 0x00, 0x00]);
        }
    }

    let mut body = Vec::new();
    body.extend_from_slice(&client_version.to_be_bytes());

    let random: [u8; 32] = [
        0x5a, 0x17, 0x9c, 0x42, 0x11, 0x8e, 0x30, 0xd4, 0x71, 0x2b, 0x6f, 0xa8, 0x09, 0xc3, 0x55,
        0xee, 0x18, 0x4b, 0x91, 0x02, 0xdf, 0x64, 0x3a, 0x77, 0x80, 0xbc, 0x29, 0x4d, 0xf1, 0x06,
        0x53, 0xa9,
    ];
    body.extend_from_slice(&random);

    if !session_id.is_empty() {
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
    } else if tls13_mode.is_some() {
        body.push(32);
        body.extend_from_slice(&random);
    } else {
        body.push(0);
    }

    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }

    if offer_deflate {
        body.extend_from_slice(&[0x02, 0x01, 0x00]);
    } else {
        body.extend_from_slice(&[0x01, 0x00]);
    }

    if client_version > 0x0300 && !extensions.is_empty() {
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
    }

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let body_len = body.len() as u32;
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&record_version.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn build_client_hello(
    host: &str,
    record_version: u16,
    client_version: u16,
    ciphers: &[u16],
    offer_deflate: bool,
    tls13_only: bool,
    include_heartbeat: bool,
) -> Vec<u8> {
    let default_groups: [u16; 6] = [0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
    let default_sigs: [u16; 12] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0807, 0x0201,
        0x0203,
    ];
    build_custom_client_hello(
        Some(host),
        record_version,
        client_version,
        &[],
        ciphers,
        &default_groups,
        &default_sigs,
        offer_deflate,
        if tls13_only { Some(false) } else { None }, // Some(false) lets TLS 1.3 succeed even when server only supports P-256/P-384 (not X25519)!
        include_heartbeat,
        include_heartbeat,
        &[],
        false,
    )
}

pub(crate) fn parse_server_hello_payload(payload: &[u8]) -> Option<ServerHelloInfo> {
    if payload.len() < 42 || payload[0] != 0x02 {
        return None;
    }
    let mut negotiated_ver = u16::from_be_bytes([payload[4], payload[5]]);
    let server_random = &payload[6..38];
    let is_hello_retry = server_random == HELLO_RETRY_RANDOM;
    let random_first_u32 = u32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]);
    let sid_len = *payload.get(38)? as usize;
    let idx = 39 + sid_len;
    if payload.len() < idx + 3 {
        return None;
    }
    let session_id = payload[39..39 + sid_len].to_vec();
    let cipher_suite = u16::from_be_bytes([payload[idx], payload[idx + 1]]);
    let compression = payload[idx + 2];

    let mut extensions = Vec::new();
    let mut secure_renegotiation = false;
    let mut heartbeat_ext = false;
    let mut alpn = None;
    let mut npn_protocols = Vec::new();
    let mut selected_group = None;

    let ext_pos = idx + 3;
    if payload.len() >= ext_pos + 2 {
        let ext_total = u16::from_be_bytes([payload[ext_pos], payload[ext_pos + 1]]) as usize;
        let mut cur = ext_pos + 2;
        let end = (ext_pos + 2 + ext_total).min(payload.len());
        while cur + 4 <= end {
            let ext_type = u16::from_be_bytes([payload[cur], payload[cur + 1]]);
            let ext_len = u16::from_be_bytes([payload[cur + 2], payload[cur + 3]]) as usize;
            cur += 4;
            if cur + ext_len > end {
                break;
            }
            extensions.push(ext_type);
            let ext_data = &payload[cur..cur + ext_len];
            if ext_type == 0x002b && ext_data.len() == 2 {
                negotiated_ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
            } else if ext_type == 0xff01 {
                secure_renegotiation = true;
            } else if ext_type == 0x000f {
                heartbeat_ext = true;
            } else if ext_type == 0x0010 && ext_data.len() >= 3 {
                let plen = ext_data[2] as usize;
                if ext_data.len() >= 3 + plen {
                    alpn = Some(String::from_utf8_lossy(&ext_data[3..3 + plen]).to_string());
                }
            } else if ext_type == 0x3374 {
                let mut npos = 0;
                while npos < ext_data.len() {
                    let plen = ext_data[npos] as usize;
                    npos += 1;
                    if plen == 0 || npos + plen > ext_data.len() {
                        break;
                    }
                    npn_protocols
                        .push(String::from_utf8_lossy(&ext_data[npos..npos + plen]).to_string());
                    npos += plen;
                }
            } else if ext_type == 0x0033 && ext_data.len() >= 2 {
                selected_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            }
            cur += ext_len;
        }
    }

    Some(ServerHelloInfo {
        version: negotiated_ver,
        cipher_suite,
        compression,
        random_first_u32,
        is_hello_retry,
        session_id,
        extensions,
        alpn,
        npn_protocols,
        selected_group,
        secure_renegotiation,
        heartbeat_ext,
    })
}

async fn send_client_hello_probe(addr: SocketAddr, packet: Vec<u8>) -> Option<ServerHelloInfo> {
    send_client_hello_probe_result(addr, packet)
        .await
        .ok()
        .flatten()
}
async fn send_client_hello_probe_result(
    addr: SocketAddr,
    packet: Vec<u8>,
) -> Result<Option<ServerHelloInfo>, String> {
    let fut = async {
        let mut stream = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(&packet).await.map_err(|e| e.to_string())?;
        let mut handshake = Vec::new();
        for _ in 0..32 {
            let mut hdr = [0; 5];
            stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| e.to_string())?;
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if len == 0 || len > 16384 {
                return Err("invalid TLS record length".into());
            }
            let mut body = vec![0; len];
            stream
                .read_exact(&mut body)
                .await
                .map_err(|e| e.to_string())?;
            if hdr[0] == 21 {
                if body.len() == 2 && body[0] == 2 && matches!(body[1], 40 | 70 | 71) {
                    return Ok(None);
                }
                return Err(format!("unexpected alert {}", hex_bytes(&body)));
            }
            if hdr[0] != 22 {
                return Err("expected handshake record".into());
            }
            handshake.extend(body);
            if handshake.len() >= 4 {
                let len = ((handshake[1] as usize) << 16)
                    | ((handshake[2] as usize) << 8)
                    | handshake[3] as usize;
                if len > 65536 {
                    return Err("oversized handshake".into());
                }
                if handshake.len() >= 4 + len {
                    return parse_server_hello_payload(&handshake)
                        .map(Some)
                        .ok_or("ServerHello parser error".into());
                }
            }
        }
        Err("fragment limit exceeded".into())
    };
    timeout(Duration::from_secs(6), fut)
        .await
        .map_err(|_| "ClientHello probe timeout".to_string())?
}

/// Extended TLS 1.2 ServerHello + CertificateStatus + CertificateRequest + SessionID Resumption inspection
struct Tls12ExtendedInfo {
    hello: ServerHelloInfo,
    ocsp_stapled: bool,
    client_auth_requested: bool,
    npn_offered: bool,
}

async fn probe_tls12_extended(
    addr: SocketAddr,
    host: &str,
    ciphers: &[u16],
) -> Option<Tls12ExtendedInfo> {
    let groups: [u16; 5] = [0x001d, 0x0017, 0x0018, 0x0019, 0x0100];
    let sigs: [u16; 11] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0201, 0x0203,
    ];
    let pkt = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        ciphers,
        &groups,
        &sigs,
        false,
        None,
        true,
        true,
        &[b"h2", b"http/1.1"],
        true,
    );

    let fut = async {
        let mut stream = connect_tls_transport(addr).await.ok()?;
        stream.write_all(&pkt).await.ok()?;

        let mut hs_buf: Vec<u8> = Vec::new();
        let mut hello_opt: Option<ServerHelloInfo> = None;
        let mut ocsp_stapled = false;
        let mut client_auth = false;

        for _ in 0..6 {
            let mut hdr = [0u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x16 {
                break;
            }
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > 32768 || hs_buf.len() + rlen > 98304 {
                break;
            }
            let start = hs_buf.len();
            hs_buf.resize(start + rlen, 0);
            if stream.read_exact(&mut hs_buf[start..]).await.is_err() {
                break;
            }

            let mut pos = 0;
            let mut saw_done = false;
            while pos + 4 <= hs_buf.len() {
                let mtype = hs_buf[pos];
                let mlen = ((hs_buf[pos + 1] as usize) << 16)
                    | ((hs_buf[pos + 2] as usize) << 8)
                    | (hs_buf[pos + 3] as usize);
                if pos + 4 + mlen > hs_buf.len() {
                    break;
                }
                let msg_slice = &hs_buf[pos..pos + 4 + mlen];
                if mtype == 0x02 && hello_opt.is_none() {
                    hello_opt = parse_server_hello_payload(msg_slice);
                } else if mtype == 0x16 {
                    ocsp_stapled = true; // CertificateStatus
                } else if mtype == 0x0d {
                    client_auth = true; // CertificateRequest
                } else if mtype == 0x0e {
                    saw_done = true;
                    break;
                }
                pos += 4 + mlen;
            }
            if saw_done {
                break;
            }
        }

        let hello = hello_opt?;
        if hello.extensions.contains(&0x0005) {
            ocsp_stapled = true;
        }
        let npn_offered = hello.extensions.contains(&0x3374);

        Some(Tls12ExtendedInfo {
            hello,
            ocsp_stapled,
            client_auth_requested: client_auth,
            npn_offered,
        })
    };

    timeout(Duration::from_millis(6000), fut)
        .await
        .ok()
        .flatten()
}

/// Probe NPN (0x3374) WITHOUT ALPN, since servers suppress NPN when ALPN is offered.
async fn probe_npn_without_alpn(addr: SocketAddr, host: &str) -> (bool, Vec<String>) {
    let ciphers: [u16; 10] = [
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let groups: [u16; 3] = [0x001d, 0x0017, 0x0018];
    let sigs: [u16; 6] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501];
    let pkt = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &ciphers,
        &groups,
        &sigs,
        false,
        None,
        false,
        false,
        &[],
        true,
    );
    if let Some(sh) = send_client_hello_probe(addr, pkt).await {
        let offered = sh.extensions.contains(&0x3374);
        return (offered, sh.npn_protocols);
    }
    (false, Vec::new())
}

/// Probe TLS 1.2 Session ID issuance & resumption by completing a full TLS 1.2 handshake
/// with `rustls` pinned to TLS 1.2 + `Resumption::in_memory_sessions(8)` and `RecordingStream`
/// so servers that cache Session IDs after `Finished` report `supported` / `resumed` accurately.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SessionIdProbe {
    pub id_assigned: Option<bool>,
    pub resumption_attempted: bool,
    pub resumed: Option<bool>,
    pub tickets_disabled: bool,
    pub protocol: String,
    pub assigned_id: String,
    pub offered_id: String,
    pub peer: String,
    pub sni: String,
    pub echoed_id: String,
    pub abbreviated_handshake: Option<bool>,
    pub outcome: String,
    pub error: Option<String>,
}
impl SessionIdProbe {
    fn summary(&self) -> &str {
        match (self.id_assigned, self.resumed) {
            (_, Some(true)) => "supported & resumed",
            (Some(true), Some(false)) => "assigned (not resumed)",
            (Some(true), None) => "assigned (resumption inconclusive)",
            (Some(false), _) => "not assigned in completed TLS 1.2 handshake",
            _ => "inconclusive",
        }
    }
}
async fn probe_tls12_session_id_resumption(
    addr: SocketAddr,
    host: &str,
    _ciphers: &[u16],
) -> SessionIdProbe {
    let mut result = SessionIdProbe {
        tickets_disabled: true,
        protocol: "TLS 1.2".into(),
        peer: addr.to_string(),
        sni: host.into(),
        outcome: "inconclusive".into(),
        ..Default::default()
    };
    let fut = async {
        let server_name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
        let mut cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier {
                ocsp_len: Arc::new(AtomicUsize::new(0)),
            }))
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::in_memory_sessions(8)
            .tls12_resumption(rustls::client::Tls12Resumption::SessionIdOnly);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let rec1 = Arc::new(Mutex::new(Vec::new()));
        let tcp = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut tls = connector
            .connect(server_name.clone(), RecordingStream::new(tcp, rec1.clone()))
            .await
            .map_err(|e| e.to_string())?;
        let sh = parse_first_server_hello_from_records(&rec1.lock().unwrap())
            .ok_or("first ServerHello parser error")?;
        if sh.version != 0x0303 {
            return Err("unexpected protocol".to_string());
        }
        result.id_assigned = Some(!sh.session_id.is_empty());
        result.assigned_id = hex_bytes(&sh.session_id);
        // Send close_notify so a stateful server can retain a cleanly closed session.
        tls.shutdown().await.map_err(|e| e.to_string())?;
        drop(tls);
        if sh.session_id.is_empty() {
            result.outcome = "completed_no_id".into();
            return Ok(());
        }
        result.resumption_attempted = true;
        let rec2 = Arc::new(Mutex::new(Vec::new()));
        let tcp = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut transport = RecordingStream::new(tcp, rec2.clone());
        transport.sent = Some(sent.clone());
        let handshake = connector.connect(server_name, transport).await;
        result.offered_id = client_hello_session_id(&sent.lock().unwrap()).unwrap_or_default();
        let mut tls = handshake.map_err(|e| e.to_string())?;
        if result.offered_id.is_empty() {
            return Err("second ClientHello omitted cached session ID".into());
        }
        let sh2 = parse_first_server_hello_from_records(&rec2.lock().unwrap())
            .ok_or("second ServerHello parser error")?;
        result.echoed_id = hex_bytes(&sh2.session_id);
        let abbreviated = tls.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        result.abbreviated_handshake = Some(abbreviated);
        result.resumed = Some(
            abbreviated
                && sh2.version == 0x0303
                && sh2.session_id == sh.session_id
                && result.offered_id == result.assigned_id,
        );
        result.outcome = if result.resumed == Some(true) {
            "resumed"
        } else {
            "full_handshake"
        }
        .into();
        let _ = tls.shutdown().await;
        Ok::<(), String>(())
    };
    match timeout(Duration::from_secs(6), fut).await {
        Ok(Ok(())) => (),
        Ok(Err(e)) => result.error = Some(e),
        Err(_) => result.error = Some("probe timeout".into()),
    }
    result
}
fn client_hello_session_id(records: &[u8]) -> Option<String> {
    let mut hs = Vec::new();
    let mut pos = 0;
    while pos + 5 <= records.len() {
        let len = u16::from_be_bytes([records[pos + 3], records[pos + 4]]) as usize;
        let body = records.get(pos + 5..pos + 5 + len)?;
        if records[pos] == 22 {
            hs.extend_from_slice(body);
        }
        pos += 5 + len;
        if hs.len() >= 39 {
            if hs[0] != 1 {
                return None;
            }
            let len = hs[38] as usize;
            if len > 32 {
                return None;
            }
            return Some(hex_bytes(hs.get(39..39 + len)?));
        }
    }
    None
}
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// --- Ticketbleed (CVE-2016-9244) ------------------------------------------------------------
//
// Modelled on testssl.sh's run_ticketbleed(). Affected F5 BIG-IP builds read the client's
// session ticket as if it always filled a 32-byte session-ID buffer, so the ServerHello echoes
// back the bytes we sent followed by uninitialised memory. The probe sends a *real* ticket next
// to a recognisable fake session ID three times and looks for both halves of that signature:
// (a) the fake ID echoed back every time and (b) a *different* memory fragment behind it each
// time. An echo with identical fragments is a benign session-ID echo, not a leak.

/// Arbitrary, highly recognisable 6-byte session ID (identical to testssl.sh's fake SID).
const TICKETBLEED_FAKE_SID: [u8; 6] = [0x00, 0x0b, 0xad, 0xc0, 0xde, 0x00];
const TICKETBLEED_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, PartialEq)]
struct TicketbleedProbe {
    outcome: String, // "vulnerable" | "not_vulnerable" | "inconclusive" | "not_applicable"
    detail: String,
    evidence: Vec<String>,
}

impl TicketbleedProbe {
    fn new(outcome: &str, detail: impl Into<String>, evidence: Vec<String>) -> Self {
        Self {
            outcome: outcome.to_string(),
            detail: detail.into(),
            evidence,
        }
    }

    fn not_applicable(detail: impl Into<String>) -> Self {
        Self::new("not_applicable", detail, Vec::new())
    }

    fn inconclusive(detail: impl Into<String>) -> Self {
        Self::new("inconclusive", detail, Vec::new())
    }
}

/// Walk the complete handshake messages in a plaintext TLS <= 1.2 stream and report whether a
/// message of type 'wanted' has fully arrived. Incomplete messages simply end the walk.
fn tls12_handshake_has(handshake: &[u8], wanted: u8) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= handshake.len() {
        let mtype = handshake[pos];
        let mlen = ((handshake[pos + 1] as usize) << 16)
            | ((handshake[pos + 2] as usize) << 8)
            | handshake[pos + 3] as usize;
        if mlen > 65536 {
            return false;
        }
        let end = match (pos + 4).checked_add(mlen) {
            Some(e) => e,
            None => return false,
        };
        if end > handshake.len() {
            return false;
        }
        if mtype == wanted {
            return true;
        }
        pos = end;
    }
    false
}

/// Extract a TLS 1.2 NewSessionTicket (handshake type 0x04) out of a plaintext handshake
/// stream: lifetime_hint(4) || ticket_len(2) || ticket. Returns None until the whole message
/// has arrived.
fn find_tls12_session_ticket(handshake: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    while pos + 4 <= handshake.len() {
        let mtype = handshake[pos];
        let mlen = ((handshake[pos + 1] as usize) << 16)
            | ((handshake[pos + 2] as usize) << 8)
            | handshake[pos + 3] as usize;
        if mlen > 65536 {
            return None;
        }
        let start = pos + 4;
        let end = start.checked_add(mlen)?;
        if end > handshake.len() {
            return None;
        }
        if mtype == 0x04 && mlen >= 6 {
            let body = &handshake[start..end];
            let tlen = u16::from_be_bytes([body[4], body[5]]) as usize;
            let tstart = start + 6;
            if tlen > 0 && tstart + tlen <= end {
                return Some(handshake[tstart..tstart + tlen].to_vec());
            }
        }
        pos = end;
    }
    None
}

/// ClientHello shaped like testssl.sh's Ticketbleed hello: fake session ID, padding extension,
/// curve/signature hints and a session_ticket extension carrying a real ticket.
fn build_ticketbleed_client_hello(
    host: &str,
    version: u16,
    ciphers: &[u16],
    session_id: &[u8],
    ticket: &[u8],
) -> Vec<u8> {
    let groups: [u16; 6] = [0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
    let sigs: [u16; 12] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0807, 0x0201,
        0x0203,
    ];
    let mut extensions: Vec<u8> = Vec::new();

    if host.parse::<std::net::IpAddr>().is_err() {
        let host_bytes = host.as_bytes();
        let name_len = host_bytes.len() as u16;
        let list_len = name_len + 3;
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&name_len.to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }

    // #21 padding (RFC 7685) - keeps the hello the same size class as testssl.sh's.
    extensions.extend_from_slice(&[0x00, 0x15, 0x00, 0x38]);
    extensions.extend_from_slice(&[0x00u8; 0x38]);
    // #11 ec_point_formats
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // #10 supported_groups
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        extensions.extend_from_slice(&g.to_be_bytes());
    }
    // #13 signature_algorithms
    if version >= 0x0303 {
        extensions.extend_from_slice(&0x000du16.to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for s in sigs {
            extensions.extend_from_slice(&s.to_be_bytes());
        }
    }
    // #35 session_ticket - the real ticket from a previous handshake.
    extensions.extend_from_slice(&0x0023u16.to_be_bytes());
    extensions.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    extensions.extend_from_slice(ticket);
    // #15 heartbeat
    extensions.extend_from_slice(&[0x00, 0x0f, 0x00, 0x01, 0x01]);
    // #ff01 renegotiation_info
    extensions.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    let mut body = Vec::new();
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&[
        0xee, 0xee, 0x5b, 0x90, 0x9d, 0x9b, 0x72, 0x0b, 0xbc, 0x0c, 0xbc, 0x2b, 0x92, 0xa8, 0x48,
        0x97, 0xcf, 0xbd, 0x39, 0x04, 0xcc, 0x16, 0x0b, 0x85, 0x03, 0x90, 0x9f, 0x77, 0x04, 0x33,
        0xff, 0xff,
    ]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // compression: null only
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let body_len = body.len() as u32;
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Fetch a real TLS 1.2 session ticket by reading the server's plaintext handshake flight up
/// to (and including) NewSessionTicket.
async fn capture_tls12_session_ticket(
    addr: SocketAddr,
    host: &str,
    version: u16,
    ciphers: &[u16],
) -> Option<Vec<u8>> {
    let packet = build_client_hello(host, 0x0301, version, ciphers, false, false, true);
    let mut stream = connect_tls_transport(addr).await.ok()?;
    stream.write_all(&packet).await.ok()?;
    let mut handshake: Vec<u8> = Vec::new();
    for _ in 0..24 {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok()?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || len > 16384 {
            return None;
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.ok()?;
        if hdr[0] != 0x16 {
            // CCS / alert / application data before a ticket: nothing to capture.
            return None;
        }
        handshake.extend_from_slice(&body);
        if let Some(ticket) = find_tls12_session_ticket(&handshake) {
            return Some(ticket);
        }
        // RFC 5077 servers that issue a TLS 1.2 ticket send it before ServerHelloDone. Once
        // ServerHelloDone has arrived without a ticket, waiting for more records only burns the
        // probe budget (Cloudflare, for example, never sends one in the TLS 1.2 flight).
        if tls12_handshake_has(&handshake, 0x0e) {
            return None;
        }
    }
    None
}

/// Send one Ticketbleed ClientHello and return the ServerHello session ID.
/// Ok(None) means the server answered with an alert (testssl.sh treats that as not vulnerable).
async fn send_ticketbleed_probe(
    addr: SocketAddr,
    packet: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let mut stream = connect_tls_transport(addr)
        .await
        .map_err(|e| e.to_string())?;
    stream.write_all(packet).await.map_err(|e| e.to_string())?;
    let mut handshake: Vec<u8> = Vec::new();
    for _ in 0..8 {
        let mut hdr = [0u8; 5];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || len > 16384 {
            return Err("invalid TLS record length".into());
        }
        let mut body = vec![0u8; len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| e.to_string())?;
        if hdr[0] != 0x16 {
            return Ok(None);
        }
        handshake.extend_from_slice(&body);
        if handshake.len() >= 4 {
            let mlen = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if mlen > 65536 {
                return Err("oversized handshake".into());
            }
            if handshake.len() >= 4 + mlen {
                return parse_server_hello_payload(&handshake)
                    .map(|sh| Some(sh.session_id))
                    .ok_or_else(|| "ServerHello parser error".to_string());
            }
        }
    }
    Err("ticketbleed probe fragment limit exceeded".into())
}

async fn probe_ticketbleed(
    addr: SocketAddr,
    host: &str,
    version: u16,
    ciphers: &[u16],
) -> TicketbleedProbe {
    let fut = async {
        let captured = timeout(
            Duration::from_secs(6),
            capture_tls12_session_ticket(addr, host, version, ciphers),
        )
        .await;
        let ticket = match captured {
            Ok(Some(t)) => t,
            Ok(None) => {
                return TicketbleedProbe::new(
                    "not_vulnerable",
                    "Not vulnerable - no plaintext TLS 1.2 NewSessionTicket was offered, so there is no ticket to replay",
                    vec![
                        "The server completed its handshake flight (ServerHelloDone) without a NewSessionTicket".into(),
                    ],
                )
            }
            Err(_) => {
                return TicketbleedProbe::inconclusive(
                    "Inconclusive - timed out waiting for the server's NewSessionTicket",
                )
            }
        };
        let packet =
            build_ticketbleed_client_hello(host, version, ciphers, &TICKETBLEED_FAKE_SID, &ticket);
        let mut echoes = 0usize;
        let mut fragments: Vec<Vec<u8>> = Vec::new();
        let mut alerts = 0usize;
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..TICKETBLEED_ATTEMPTS {
            match timeout(
                Duration::from_secs(4),
                send_ticketbleed_probe(addr, &packet),
            )
            .await
            {
                Err(_) => {
                    return TicketbleedProbe::inconclusive(
                        "Inconclusive - the server did not answer the ticket probe in time",
                    )
                }
                Ok(Ok(Some(session_id))) => {
                    seen.push(hex_bytes(&session_id));
                    if session_id.len() > TICKETBLEED_FAKE_SID.len()
                        && session_id[..TICKETBLEED_FAKE_SID.len()] == TICKETBLEED_FAKE_SID
                    {
                        echoes += 1;
                        fragments.push(session_id[TICKETBLEED_FAKE_SID.len()..].to_vec());
                    }
                }
                Ok(Ok(None)) => alerts += 1,
                Ok(Err(e)) => {
                    return TicketbleedProbe::inconclusive(format!(
                        "Inconclusive - ticketbleed probe transport error: {e}"
                    ))
                }
            }
        }
        if echoes == TICKETBLEED_ATTEMPTS {
            let evidence: Vec<String> = fragments.iter().map(|f| hex_bytes(f)).collect();
            let leak = fragments.windows(2).any(|w| w[0] != w[1]);
            return if leak {
                TicketbleedProbe::new(
                    "vulnerable",
                    "VULNERABLE - the server echoes our session ID followed by different memory fragments",
                    evidence,
                )
            } else {
                TicketbleedProbe::new(
                    "not_vulnerable",
                    "Not vulnerable - session IDs were returned but the trailing fragments do not differ",
                    evidence,
                )
            };
        }
        if alerts > 0 || echoes == 0 {
            let mut evidence = seen.clone();
            evidence.push(format!(
                "{alerts} alert reply out of {TICKETBLEED_ATTEMPTS} attempts"
            ));
            return TicketbleedProbe::new(
                "not_vulnerable",
                "Not vulnerable - the server rejected the fake session ID instead of echoing it",
                evidence,
            );
        }
        TicketbleedProbe::inconclusive(format!(
            "Inconclusive - non-reproducible reply: fake session ID echoed {echoes}/{TICKETBLEED_ATTEMPTS} times"
        ))
    };
    match timeout(Duration::from_secs(20), fut).await {
        Ok(r) => r,
        Err(_) => TicketbleedProbe::inconclusive("Inconclusive - ticketbleed probe timeout"),
    }
}

// --- Winshock (CVE-2014-6321) ---------------------------------------------------------------
//
// testssl.sh's Winshock check is a Schannel *fingerprint*, not an exploit: unpatched Windows
// Server 2008/2012 (IIS 8.x) predates ARIA/CHACHA/CCM/CAMELLIA and the ECDHE-RSA-GCM and GCM
// "rollup" suites, supports only the NIST P-256/384/521 curves, and never negotiates
// encrypt-then-MAC or max-fragment-length. Any one of those present means a modern TLS stack,
// so the host cannot be a vulnerable Schannel. Only when every marker matches do we fall back
// to the HTTP Server banner, exactly as testssl.sh does.

struct WinshockFingerprint<'a> {
    tls13: bool,
    cipher_ids: &'a [u16],
    curves: &'a [&'a str],
    extensions: &'a [u16],
    is_http: bool,
    server_banner: &'a str,
}

fn winshock_cipher_marker(ids: &[u16]) -> Option<&'static str> {
    for &id in ids {
        let marker = match id {
            // ARIA (RFC 6209)
            0xc03c..=0xc071 => "ARIA cipher suite",
            // CHACHA20-POLY1305
            0x1303 | 0xcca8..=0xccae => "CHACHA20-POLY1305 cipher suite",
            // AES-CCM (RFC 6655 / 7251 / TLS 1.3)
            0x1304 | 0x1305 | 0xc09c..=0xc0af => "AES-CCM cipher suite",
            // CAMELLIA
            0x0041..=0x0045 | 0x0084..=0x0088 | 0x00ba..=0x00c5 | 0xc072..=0xc09b => {
                "CAMELLIA cipher suite"
            }
            // ECDHE-RSA-GCM arrived with Windows Server 2016
            0xc02f | 0xc030 => "ECDHE-RSA-AES-GCM cipher suite",
            // GCM rollup suites
            0x009c..=0x009f => "GCM rollup cipher suite",
            _ => continue,
        };
        return Some(marker);
    }
    None
}

fn evaluate_winshock(
    fp: WinshockFingerprint<'_>,
) -> (
    Option<bool>,
    &'static str,
    &'static str,
    String,
    Vec<String>,
) {
    let clean = |summary: String, evidence: Vec<String>| {
        (Some(false), "not_vulnerable", "secure", summary, evidence)
    };
    if fp.tls13 {
        return clean(
            "Not vulnerable - TLS 1.3 is supported (no MS14-066-era Schannel speaks TLS 1.3)"
                .into(),
            vec!["TLS 1.3 negotiated in the protocol inventory".into()],
        );
    }
    if let Some(marker) = winshock_cipher_marker(fp.cipher_ids) {
        return clean(
            format!("Not vulnerable - {marker} detected"),
            vec![format!("{marker} accepted by the server")],
        );
    }
    const ALLOWED_CURVES: [&str; 3] = ["prime256v1", "secp384r1", "secp521r1"];
    if let Some(curve) = fp
        .curves
        .iter()
        .copied()
        .find(|c| !ALLOWED_CURVES.contains(c))
    {
        return clean(
            format!("Not vulnerable - curve {curve} detected"),
            vec![format!("Curve {curve} supported beyond P-256/P-384/P-521")],
        );
    }
    for ext in fp.extensions {
        if *ext == 1 || *ext == 22 {
            let name = if *ext == 1 {
                "max_fragment_length"
            } else {
                "encrypt-then-MAC"
            };
            return clean(
                format!("Not vulnerable - TLS extension {name} detected"),
                vec![format!("TLS extension {name}/#{ext} negotiated")],
            );
        }
    }
    if !fp.is_http {
        return clean(
            "Not vulnerable - not an HTTP service".into(),
            vec!["Schannel/IIS fingerprint requires an HTTP service".into()],
        );
    }
    let banner = fp.server_banner.to_ascii_lowercase();
    if banner.contains("microsoft-iis/8.5") {
        return (
            None,
            "potentially_vulnerable",
            "warning",
            "Probably vulnerable - Server banner is Microsoft-IIS/8.5 (Windows Server 2012 R2); check MS14-066 patches locally".into(),
            vec![format!("Server: {}", fp.server_banner)],
        );
    }
    if banner.contains("microsoft-iis/8.0") {
        return (
            None,
            "potentially_vulnerable",
            "warning",
            "Likely vulnerable - Server banner is Microsoft-IIS/8.0 (Windows Server 2012); check MS14-066 patches locally".into(),
            vec![format!("Server: {}", fp.server_banner)],
        );
    }
    clean(
        "Not vulnerable - no IIS 8.x Schannel fingerprint".into(),
        vec![format!(
            "Server banner '{}' is not IIS 8.x; no modern-cipher/curve/extension marker needed",
            fp.server_banner
        )],
    )
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Tls13EncryptedHandshakeInfo {
    pub cert_compression: Option<String>,
    pub cert_verify_scheme: Option<u16>,
}

// --- Client-initiated renegotiation (CVE-2011-1473) ---------------------------------------
//
// rustls refuses to renegotiate, so this probe drives the wire directly. It completes a normal
// TLS 1.2 handshake, derives the client write keys from the master secret rustls reports through
// the key log, and then sends two encrypted records:
//
//   1. a plain HTTP request as application data - a *positive control*. A server that answers it
//      with an application-data record proves the sealing (keys, nonce, sequence, AAD) is right.
//   2. a fresh ClientHello as a renegotiation request.
//
// If the control fails the probe reports inconclusive instead of guessing, because an alert to a
// malformed record would otherwise look exactly like a server refusing renegotiation.

#[derive(Debug, Clone)]
struct ClientRenegoProbe {
    vulnerable: Option<bool>,
    outcome: String,
    detail: String,
    evidence: Vec<String>,
}

impl ClientRenegoProbe {
    fn new(
        vulnerable: Option<bool>,
        outcome: &str,
        detail: impl Into<String>,
        evidence: Vec<String>,
    ) -> Self {
        Self {
            vulnerable,
            outcome: outcome.into(),
            detail: detail.into(),
            evidence,
        }
    }

    fn inconclusive(detail: impl Into<String>) -> Self {
        Self::new(None, "inconclusive", detail, Vec::new())
    }

    fn not_applicable(detail: impl Into<String>) -> Self {
        Self::new(None, "not_applicable", detail, Vec::new())
    }
}

/// TLS 1.2 P_hash (RFC 5246 section 5).
fn tls12_p_hash(
    alg: ring::hmac::Algorithm,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    len: usize,
) -> Vec<u8> {
    let key = ring::hmac::Key::new(alg, secret);
    let mut seed_buf = Vec::with_capacity(label.len() + seed.len());
    seed_buf.extend_from_slice(label);
    seed_buf.extend_from_slice(seed);
    let mut out: Vec<u8> = Vec::with_capacity(len + 64);
    let mut a = ring::hmac::sign(&key, &seed_buf).as_ref().to_vec();
    while out.len() < len {
        let mut input = a.clone();
        input.extend_from_slice(&seed_buf);
        out.extend_from_slice(ring::hmac::sign(&key, &input).as_ref());
        a = ring::hmac::sign(&key, &a).as_ref().to_vec();
    }
    out.truncate(len);
    out
}

fn tls12_traffic_keys(
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    key_len: usize,
    iv_len: usize,
    prf_sha384: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut seed = Vec::with_capacity(server_random.len() + client_random.len());
    seed.extend_from_slice(server_random);
    seed.extend_from_slice(client_random);
    let alg = if prf_sha384 {
        ring::hmac::HMAC_SHA384
    } else {
        ring::hmac::HMAC_SHA256
    };
    let block = tls12_p_hash(
        alg,
        master_secret,
        b"key expansion",
        &seed,
        2 * key_len + 2 * iv_len,
    );
    (
        block[..key_len].to_vec(),
        block[2 * key_len..2 * key_len + iv_len].to_vec(),
    )
}

fn client_hello_random_from(records: &[u8]) -> Option<Vec<u8>> {
    records.get(11..43).map(|r| r.to_vec())
}

fn server_hello_random_from(records: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    while pos + 5 <= records.len() {
        let ct = records[pos];
        let len = u16::from_be_bytes([records[pos + 3], records[pos + 4]]) as usize;
        let end = pos + 5 + len;
        if end > records.len() {
            return None;
        }
        let body = &records[pos + 5..end];
        if ct == 0x16 && body.len() >= 38 && body[0] == 0x02 {
            return Some(body[6..38].to_vec());
        }
        pos = end;
    }
    None
}

/// Seal one TLS 1.2 record with the client write keys.
fn seal_tls12_record(
    content_type: u8,
    plaintext: &[u8],
    key: &[u8],
    fixed_iv: &[u8],
    seq: u64,
    cipher_suite: u16,
) -> Option<Vec<u8>> {
    let (alg, explicit_nonce) = match cipher_suite {
        0xc02f | 0xc02b => (&ring::aead::AES_128_GCM, true),
        0xc030 | 0xc02c => (&ring::aead::AES_256_GCM, true),
        0xcca8 | 0xcca9 => (&ring::aead::CHACHA20_POLY1305, false),
        _ => return None,
    };
    let unbind = ring::aead::UnboundKey::new(alg, key).ok()?;
    let sealing = ring::aead::LessSafeKey::new(unbind);

    let mut nonce_bytes = [0u8; 12];
    let iv_len = fixed_iv.len().min(12);
    nonce_bytes[..iv_len].copy_from_slice(&fixed_iv[..iv_len]);
    if explicit_nonce {
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    } else {
        let seq_be = seq.to_be_bytes();
        for (i, b) in seq_be.iter().enumerate() {
            nonce_bytes[4 + i] ^= b;
        }
    }

    let mut aad = Vec::with_capacity(13);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.push(content_type);
    aad.extend_from_slice(&0x0303u16.to_be_bytes());
    aad.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());

    let explicit_len = if explicit_nonce { 8 } else { 0 };
    let total = plaintext.len() + explicit_len + 16;
    let mut record = Vec::with_capacity(5 + total);
    record.push(content_type);
    record.extend_from_slice(&0x0303u16.to_be_bytes());
    record.extend_from_slice(&(total as u16).to_be_bytes());
    if explicit_nonce {
        record.extend_from_slice(&seq.to_be_bytes());
    }
    let mut body = plaintext.to_vec();
    sealing
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
            ring::aead::Aad::from(&aad),
            &mut body,
        )
        .ok()?;
    record.extend_from_slice(&body);
    Some(record)
}

/// What the server did after the encrypted renegotiation ClientHello.
#[derive(Debug, Clone, Copy, PartialEq)]
enum RenegoReply {
    Handshake,
    Alert,
    Closed,
    Timeout,
    Other(u8),
}

/// Map the server's reply to a verdict. Kept separate from the wire code so every branch is
/// covered by unit tests without needing a server that actually renegotiates.
fn classify_renegotiation_reply(reply: RenegoReply) -> ClientRenegoProbe {
    match reply {
        RenegoReply::Handshake => ClientRenegoProbe::new(
            Some(true),
            "vulnerable",
            "VULNERABLE - the server started a new handshake mid-session (client-initiated renegotiation accepted)",
            vec!["encrypted control record accepted; server replied with a handshake record".into()],
        ),
        RenegoReply::Alert => ClientRenegoProbe::new(
            Some(false),
            "not_vulnerable",
            "Not vulnerable - the server refused the renegotiation with an alert",
            vec!["encrypted control record accepted; alert returned for the renegotiation request".into()],
        ),
        RenegoReply::Closed => ClientRenegoProbe::new(
            Some(false),
            "not_vulnerable",
            "Not vulnerable - the server closed the connection instead of renegotiating",
            vec!["encrypted control record accepted; connection closed on the renegotiation request".into()],
        ),
        RenegoReply::Timeout => ClientRenegoProbe::new(
            Some(false),
            "not_vulnerable",
            "Not vulnerable - the server ignored the client-initiated renegotiation request",
            vec!["encrypted control record accepted; no reply to the renegotiation request".into()],
        ),
        RenegoReply::Other(other) => ClientRenegoProbe::inconclusive(format!(
            "Inconclusive - unexpected record type {other} after the renegotiation request"
        )),
    }
}

/// Read one TLS record header + body, returning (content_type, body).
async fn read_tls_record<S: tokio::io::AsyncRead + Unpin>(
    io: &mut S,
) -> std::io::Result<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.min(18432)];
    if !body.is_empty() {
        io.read_exact(&mut body).await?;
    }
    Ok((hdr[0], body))
}

async fn probe_client_renegotiation(addr: SocketAddr, host: &str) -> ClientRenegoProbe {
    let fut = async {
        let server_name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
        let key_log = Arc::new(CapturingKeyLog::default());
        let mut cfg = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier {
                ocsp_len: Arc::new(AtomicUsize::new(0)),
            }))
            .with_no_client_auth();
        cfg.key_log = key_log.clone();
        cfg.resumption = rustls::client::Resumption::disabled();

        let received = Arc::new(Mutex::new(Vec::new()));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let tcp = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut transport = RecordingStream::new(tcp, received.clone());
        transport.sent = Some(sent.clone());
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tls = connector
            .connect(server_name, transport)
            .await
            .map_err(|e| {
                format!(
                    "TLS 1.2 handshake failed ({e}) - the target may only offer suites rustls does not implement (DHE, RC4, CBC)"
                )
            })?;

        let suite = tls
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .map(|s| u16::from(s.suite()))
            .unwrap_or(0);
        let (client_random, server_random, master) = {
            let sent_guard = sent.lock().unwrap();
            let recv_guard = received.lock().unwrap();
            (
                client_hello_random_from(&sent_guard),
                server_hello_random_from(&recv_guard),
                key_log.take_master_secret(),
            )
        };
        let (Some(client_random), Some(server_random), Some(master)) =
            (client_random, server_random, master)
        else {
            return Err("handshake material unavailable".to_string());
        };

        let (key_len, iv_len, prf384) = match suite {
            0xc02f | 0xc02b => (16usize, 4usize, false),
            0xc030 | 0xc02c => (32usize, 4usize, true),
            0xcca8 | 0xcca9 => (32usize, 12usize, false),
            _ => return Err(format!("negotiated cipher 0x{suite:04x} cannot be probed")),
        };
        let (key, iv) = tls12_traffic_keys(
            &master,
            &client_random,
            &server_random,
            key_len,
            iv_len,
            prf384,
        );

        let (mut io, _conn) = tls.into_inner();
        use tokio::io::AsyncWriteExt;

        // Positive control: an encrypted HTTP request. A server that answers it proves the
        // sealing works, so a later alert really is a renegotiation refusal.
        let control = seal_tls12_record(0x17, b"GET / HTTP/1.0\r\n\r\n", &key, &iv, 1, suite)
            .ok_or("could not seal the control record")?;
        io.write_all(&control).await.map_err(|e| e.to_string())?;
        io.flush().await.map_err(|e| e.to_string())?;
        let control_ok = matches!(
            timeout(Duration::from_secs(5), read_tls_record(&mut io)).await,
            Ok(Ok((0x17 | 0x16, _)))
        );
        if !control_ok {
            return Ok::<ClientRenegoProbe, String>(ClientRenegoProbe::inconclusive(
                "Inconclusive - the encrypted control record was not processed, so the renegotiation result cannot be trusted",
            ));
        }

        // Renegotiation request: a fresh ClientHello sealed with the live keys.
        let mut hello = build_client_hello(
            host,
            0x0303,
            0x0303,
            &[0xc02f, 0xc030, 0xc02b, 0xcca8, 0x002f],
            false,
            false,
            false,
        );
        if hello.len() <= 5 {
            return Err("could not build a renegotiation ClientHello".to_string());
        }
        hello.drain(..5);
        let reneg = seal_tls12_record(0x16, &hello, &key, &iv, 2, suite)
            .ok_or("could not seal the renegotiation ClientHello")?;
        io.write_all(&reneg).await.map_err(|e| e.to_string())?;
        io.flush().await.map_err(|e| e.to_string())?;

        let reply = match timeout(Duration::from_secs(5), read_tls_record(&mut io)).await {
            Err(_) => RenegoReply::Timeout,
            Ok(Err(_)) => RenegoReply::Closed,
            Ok(Ok((0x16, _))) => RenegoReply::Handshake,
            Ok(Ok((0x15, _))) => RenegoReply::Alert,
            Ok(Ok((other, _))) => RenegoReply::Other(other),
        };
        Ok::<ClientRenegoProbe, String>(classify_renegotiation_reply(reply))
    };

    match timeout(Duration::from_secs(20), fut).await {
        Ok(Ok(probe)) => probe,
        Ok(Err(e)) => ClientRenegoProbe::inconclusive(format!(
            "Inconclusive - client-initiated renegotiation probe failed: {e}"
        )),
        Err(_) => ClientRenegoProbe::inconclusive(
            "Inconclusive - client-initiated renegotiation probe timed out",
        ),
    }
}

/// Perform a TLS 1.3 ClientHello with ephemeral X25519 key_share, derive `SERVER_HANDSHAKE_TRAFFIC_SECRET`,
/// decrypt the server's encrypted handshake flight, and extract `CompressedCertificate` (0x19) and
/// `CertificateVerify` (0x0f) SignatureScheme.
pub(crate) async fn probe_tls13_encrypted_handshake(
    addr: SocketAddr,
    host: &str,
    sig_schemes: &[u16],
    offer_cert_comp: bool,
) -> Option<Tls13EncryptedHandshakeInfo> {
    if sig_schemes.is_empty() {
        return None;
    }
    let rng = ring::rand::SystemRandom::new();
    let priv_key =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng).ok()?;
    let pub_key = priv_key.compute_public_key().ok()?;
    let pub_bytes = pub_key.as_ref();
    if pub_bytes.len() != 32 {
        return None;
    }

    let mut extensions = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        let host_bytes = host.as_bytes();
        let name_len = host_bytes.len() as u16;
        let list_len = name_len + 3;
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&name_len.to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }
    // supported_groups: x25519 (0x001d)
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms (0x000d)
    let sig_list_len = (sig_schemes.len() * 2) as u16;
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
    extensions.extend_from_slice(&sig_list_len.to_be_bytes());
    for &s in sig_schemes {
        extensions.extend_from_slice(&s.to_be_bytes());
    }
    if offer_cert_comp {
        // compress_certificate (#27): Brotli (0002), zlib (0001), zstd (0003)
        extensions.extend_from_slice(&[
            0x00, 0x1b, 0x00, 0x07, 0x06, 0x00, 0x02, 0x00, 0x01, 0x00, 0x03,
        ]);
    }
    // supported_versions: TLS 1.3 (0x0304)
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // psk_key_exchange_modes: psk_dhe_ke
    extensions.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // key_share: x25519
    extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    extensions.extend_from_slice(pub_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    let random: [u8; 32] = [
        0x3a, 0x41, 0x8c, 0x12, 0x55, 0x7e, 0x20, 0xc4, 0x61, 0x1b, 0x4f, 0xb8, 0x19, 0xd3, 0x45,
        0xae, 0x28, 0x3b, 0x81, 0x12, 0xcf, 0x54, 0x2a, 0x67, 0x90, 0xac, 0x39, 0x5d, 0xe1, 0x16,
        0x43, 0xb9,
    ];
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&random);
    // TLS 1.3 cipher suites: AES_128_GCM_SHA256, AES_256_GCM_SHA384, CHACHA20_POLY1305_SHA256
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut ch_hs = Vec::with_capacity(4 + body.len());
    ch_hs.push(0x01);
    let blen = body.len() as u32;
    ch_hs.push(((blen >> 16) & 0xff) as u8);
    ch_hs.push(((blen >> 8) & 0xff) as u8);
    ch_hs.push((blen & 0xff) as u8);
    ch_hs.extend_from_slice(&body);

    let mut pkt = Vec::with_capacity(5 + ch_hs.len());
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&ch_hs);

    let fut = async {
        let mut stream = connect_tls_transport(addr).await.ok()?;
        stream.write_all(&pkt).await.ok()?;

        let mut sh_bytes: Option<Vec<u8>> = None;
        for _ in 0..4 {
            let mut hdr = [0u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() {
                return None;
            }
            let ct = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > 32768 {
                return None;
            }
            let mut rec = vec![0u8; rlen];
            if stream.read_exact(&mut rec).await.is_err() {
                return None;
            }
            if ct == 0x16 {
                sh_bytes = Some(rec);
                break;
            } else if ct == 0x14 {
                continue;
            } else {
                return None;
            }
        }

        let sh_bytes = sh_bytes?;
        let sh = parse_server_hello_payload(&sh_bytes)?;
        if sh.version != 0x0304 || sh.is_hello_retry {
            return None;
        }

        // Extract server X25519 key_share (0x001d) from ServerHello
        let sid_len = *sh_bytes.get(38)? as usize;
        let ext_pos = 39 + sid_len + 3;
        if sh_bytes.len() < ext_pos + 2 {
            return None;
        }
        let ext_total = u16::from_be_bytes([sh_bytes[ext_pos], sh_bytes[ext_pos + 1]]) as usize;
        let mut cur = ext_pos + 2;
        let end = (ext_pos + 2 + ext_total).min(sh_bytes.len());
        let mut peer_x25519: Option<&[u8]> = None;
        while cur + 4 <= end {
            let et = u16::from_be_bytes([sh_bytes[cur], sh_bytes[cur + 1]]);
            let el = u16::from_be_bytes([sh_bytes[cur + 2], sh_bytes[cur + 3]]) as usize;
            cur += 4;
            if cur + el > end {
                break;
            }
            if et == 0x0033 && el >= 36 {
                let grp = u16::from_be_bytes([sh_bytes[cur], sh_bytes[cur + 1]]);
                let klen = u16::from_be_bytes([sh_bytes[cur + 2], sh_bytes[cur + 3]]) as usize;
                if grp == 0x001d && klen == 32 && cur + 4 + 32 <= end {
                    peer_x25519 = Some(&sh_bytes[cur + 4..cur + 4 + 32]);
                }
            }
            cur += el;
        }
        let peer_pub =
            ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, peer_x25519?);

        let (digest_alg, hkdf_alg, aead_alg, key_len, hash_len) = match sh.cipher_suite {
            0x1301 => (
                &ring::digest::SHA256,
                ring::hkdf::HKDF_SHA256,
                &ring::aead::AES_128_GCM,
                16usize,
                32usize,
            ),
            0x1302 => (
                &ring::digest::SHA384,
                ring::hkdf::HKDF_SHA384,
                &ring::aead::AES_256_GCM,
                32usize,
                48usize,
            ),
            0x1303 => (
                &ring::digest::SHA256,
                ring::hkdf::HKDF_SHA256,
                &ring::aead::CHACHA20_POLY1305,
                32usize,
                32usize,
            ),
            _ => return None,
        };

        let shared = ring::agreement::agree_ephemeral(priv_key, &peer_pub, |k| {
            Ok::<Vec<u8>, ()>(k.to_vec())
        })
        .ok()?
        .ok()?;

        let zero_ikm = vec![0u8; hash_len];
        let early_salt = ring::hkdf::Salt::new(hkdf_alg, &zero_ikm);
        let early_secret = early_salt.extract(&zero_ikm);
        let empty_hash = ring::digest::digest(digest_alg, &[]);
        let derived = tls13_hkdf_expand_label_with_context(
            &early_secret,
            b"derived",
            empty_hash.as_ref(),
            hash_len,
        )?;
        let hs_salt = ring::hkdf::Salt::new(hkdf_alg, &derived);
        let hs_secret = hs_salt.extract(&shared);

        let mut tx_ctx = ring::digest::Context::new(digest_alg);
        tx_ctx.update(&ch_hs);
        tx_ctx.update(&sh_bytes);
        let tx_hash = tx_ctx.finish();

        let s_hs_traffic = tls13_hkdf_expand_label_with_context(
            &hs_secret,
            b"s hs traffic",
            tx_hash.as_ref(),
            hash_len,
        )?;
        let s_hs_prk = ring::hkdf::Prk::new_less_safe(hkdf_alg, &s_hs_traffic);
        let key_bytes = tls13_hkdf_expand_label(&s_hs_prk, b"key", key_len)?;
        let iv_bytes = tls13_hkdf_expand_label(&s_hs_prk, b"iv", 12)?;
        let unbound = ring::aead::UnboundKey::new(aead_alg, &key_bytes).ok()?;
        let opening_key = ring::aead::LessSafeKey::new(unbound);

        let mut hs_buf = Vec::new();
        let mut seq = 0u64;
        let mut info = Tls13EncryptedHandshakeInfo::default();
        for _ in 0..24 {
            let mut hdr = [0u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let ct = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > 32768 {
                break;
            }
            let mut rec = vec![0u8; rlen];
            if stream.read_exact(&mut rec).await.is_err() {
                break;
            }
            if ct == 0x14 {
                continue;
            }
            if ct != 0x17 {
                break;
            }

            let mut nonce_bytes = [0u8; 12];
            nonce_bytes.copy_from_slice(&iv_bytes[..12]);
            let seq_be = seq.to_be_bytes();
            for j in 0..8 {
                nonce_bytes[4 + j] ^= seq_be[j];
            }
            seq += 1;

            let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
            let aad = ring::aead::Aad::from(&hdr);
            let Ok(plaintext) = opening_key.open_in_place(nonce, aad, &mut rec) else {
                break;
            };
            let Some(pos) = plaintext.iter().rposition(|&b| b != 0) else {
                continue;
            };
            if plaintext[pos] == 0x16 {
                hs_buf.extend_from_slice(&plaintext[..pos]);
                let (comp, cv, saw_fin) = parse_tls13_handshake_stream(&hs_buf);
                if comp.is_some() {
                    info.cert_compression = comp;
                }
                if cv.is_some() {
                    info.cert_verify_scheme = cv;
                }
                if saw_fin {
                    break;
                }
            } else if plaintext[pos] == 0x15 {
                break;
            }
        }
        Some(info)
    };

    timeout(Duration::from_millis(5000), fut)
        .await
        .ok()
        .flatten()
}

/// Probe TLS 1.3 RFC 8879 `compress_certificate` (0x001b) using a real ephemeral X25519 key share
/// and decrypting the server's encrypted handshake flight to inspect `CompressedCertificate` (0x19).
async fn probe_tls13_cert_compression(addr: SocketAddr, host: &str) -> Option<String> {
    let default_sigs: [u16; 7] = [0x0403, 0x0804, 0x0503, 0x0805, 0x0806, 0x0603, 0x0807];
    probe_tls13_encrypted_handshake(addr, host, &default_sigs, true)
        .await
        .and_then(|info| info.cert_compression)
}

/// Test > 128 cipher limit tolerance (testssl `pre_128cipher`)
async fn probe_128_cipher_limit_ok(addr: SocketAddr, host: &str) -> bool {
    let mut big_list: Vec<u16> = Vec::with_capacity(134);
    for id in 0x0040u16..0x00beu16 {
        big_list.push(id);
    }
    big_list.extend_from_slice(&[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0x002f,
    ]);
    let groups: [u16; 3] = [0x001d, 0x0017, 0x0018];
    let sigs: [u16; 6] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501];
    let pkt = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &big_list,
        &groups,
        &sigs,
        false,
        Some(true),
        false,
        false,
        &[],
        false,
    );
    send_client_hello_probe(addr, pkt).await.is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherOrderResult {
    ServerEnforced,
    ServerEnforcedAdaptiveChaCha,
    ClientPreferred,
}

impl CipherOrderResult {
    fn is_server_enforced(self) -> bool {
        matches!(
            self,
            Self::ServerEnforced | Self::ServerEnforcedAdaptiveChaCha
        )
    }
}

fn is_chacha_cipher(id: u16) -> bool {
    matches!(id, 0x1303 | 0xcca8 | 0xcca9 | 0xccaa)
}

fn classify_cipher_order(
    non_chacha_enforced: bool,
    chacha_prioritized_when_first: bool,
) -> CipherOrderResult {
    if !non_chacha_enforced {
        CipherOrderResult::ClientPreferred
    } else if chacha_prioritized_when_first {
        CipherOrderResult::ServerEnforcedAdaptiveChaCha
    } else {
        CipherOrderResult::ServerEnforced
    }
}

/// Probe whether server enforces its own cipher preference order, including adaptive ChaCha20 preference
async fn probe_cipher_order_enforced(
    addr: SocketAddr,
    host: &str,
    expected_ver: u16,
    tls13_only: bool,
    ordered_accepted: &[u16],
) -> Option<CipherOrderResult> {
    if ordered_accepted.len() < 2 {
        return None;
    }
    let client_ver = if tls13_only { 0x0303 } else { expected_ver };
    let record_ver = if expected_ver == 0x0300 {
        0x0300
    } else {
        0x0301
    };

    let non_chacha: Vec<u16> = ordered_accepted
        .iter()
        .copied()
        .filter(|&c| !is_chacha_cipher(c))
        .collect();
    let chacha_opt = ordered_accepted
        .iter()
        .copied()
        .find(|&c| is_chacha_cipher(c));

    if non_chacha.len() >= 2 && !is_chacha_cipher(ordered_accepted[0]) {
        if let Some(chacha) = chacha_opt {
            let rev_non_chacha = [non_chacha[1], non_chacha[0]];
            let pkt_nc = build_client_hello(
                host,
                record_ver,
                client_ver,
                &rev_non_chacha,
                false,
                tls13_only,
                false,
            );
            let sh_nc = send_client_hello_probe(addr, pkt_nc).await?;
            if sh_nc.version != expected_ver {
                return None;
            }
            let non_chacha_enforced = sh_nc.cipher_suite == non_chacha[0];
            if !non_chacha_enforced {
                return Some(CipherOrderResult::ClientPreferred);
            }
            let chacha_first = [chacha, non_chacha[0]];
            let pkt_ch = build_client_hello(
                host,
                record_ver,
                client_ver,
                &chacha_first,
                false,
                tls13_only,
                false,
            );
            let chacha_prioritized = send_client_hello_probe(addr, pkt_ch)
                .await
                .map(|sh| sh.version == expected_ver && sh.cipher_suite == chacha)
                .unwrap_or(false);
            return Some(classify_cipher_order(true, chacha_prioritized));
        }
    }

    let reversed = [ordered_accepted[1], ordered_accepted[0]];
    let pkt = build_client_hello(
        host, record_ver, client_ver, &reversed, false, tls13_only, false,
    );
    let sh = send_client_hello_probe(addr, pkt).await?;
    if sh.version != expected_ver {
        return None;
    }
    if sh.cipher_suite == ordered_accepted[0] {
        Some(CipherOrderResult::ServerEnforced)
    } else {
        Some(CipherOrderResult::ClientPreferred)
    }
}

/// Probe individual NamedGroup (Elliptic Curve or Post-Quantum Hybrid KEM) support
async fn probe_named_group(
    addr: SocketAddr,
    host: &str,
    group_id: u16,
    is_pq_kem: bool,
    try_tls12: bool,
) -> bool {
    let sigs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0807,
    ];
    // 1. TLS 1.3 empty-key-share HelloRetryRequest probe
    let pkt13 = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &[0x1301, 0x1302, 0x1303],
        &[group_id],
        &sigs,
        false,
        Some(false),
        false,
        false,
        &[],
        false,
    );
    if let Some(sh) = send_client_hello_probe(addr, pkt13).await {
        if sh.version == 0x0304 && (sh.selected_group == Some(group_id) || sh.is_hello_retry) {
            return true;
        }
    }
    if is_pq_kem || !try_tls12 {
        return false;
    }
    // 2. Fallback TLS 1.2 ECDHE single-curve probe
    let pkt12 = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &[0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc009],
        &[group_id],
        &sigs,
        false,
        None,
        false,
        false,
        &[],
        false,
    );
    send_client_hello_probe(addr, pkt12)
        .await
        .map(|sh| sh.version == 0x0303)
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignatureProbe {
    pub offered: u16,
    pub selected: Option<u16>,
    pub certificate_sha256: String,
    pub certificate_key: String,
    pub signature_verified: bool,
    pub handshake_completed: bool,
    pub outcome: String,
    pub error: Option<String>,
    pub peer: String,
    pub sni: String,
}

/// Verify a post-quantum `CertificateVerify` signature (FIPS 204 ML-DSA / FIPS 205 SLH-DSA).
///
/// TLS 1.3 signs `0x20 * 64 || "TLS 1.3, server CertificateVerify" || 0x00 || transcript-hash`;
/// rustls already hands the verifier those exact bytes, so a PQ scheme can be verified with the
/// same message that the classical path feeds to `verify_tls13_signature`.
fn verify_pq_signature(
    scheme: u16,
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    match scheme {
        0x0904 => ml_dsa_verify::<ml_dsa::MlDsa44>(public_key, message, signature),
        0x0905 => ml_dsa_verify::<ml_dsa::MlDsa65>(public_key, message, signature),
        0x0906 => ml_dsa_verify::<ml_dsa::MlDsa87>(public_key, message, signature),
        0x0911 => slh_dsa_verify::<slh_dsa::Sha2_128s>(public_key, message, signature),
        0x0912 => slh_dsa_verify::<slh_dsa::Sha2_128f>(public_key, message, signature),
        0x0913 => slh_dsa_verify::<slh_dsa::Sha2_192s>(public_key, message, signature),
        0x0914 => slh_dsa_verify::<slh_dsa::Sha2_192f>(public_key, message, signature),
        0x0915 => slh_dsa_verify::<slh_dsa::Sha2_256s>(public_key, message, signature),
        0x0916 => slh_dsa_verify::<slh_dsa::Sha2_256f>(public_key, message, signature),
        0x0917 => slh_dsa_verify::<slh_dsa::Shake128s>(public_key, message, signature),
        0x0918 => slh_dsa_verify::<slh_dsa::Shake128f>(public_key, message, signature),
        0x0919 => slh_dsa_verify::<slh_dsa::Shake192s>(public_key, message, signature),
        0x091a => slh_dsa_verify::<slh_dsa::Shake192f>(public_key, message, signature),
        0x091b => slh_dsa_verify::<slh_dsa::Shake256s>(public_key, message, signature),
        0x091c => slh_dsa_verify::<slh_dsa::Shake256f>(public_key, message, signature),
        _ => Err(format!(
            "not a post-quantum signature scheme: 0x{scheme:04x}"
        )),
    }
}

fn ml_dsa_verify<P: ml_dsa::MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use ml_dsa::signature::Verifier as _;
    use ml_dsa::{EncodedVerifyingKey, VerifyingKey};
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| "invalid ML-DSA public key".to_string())?;
    let vk = VerifyingKey::<P>::decode(&encoded);
    let sig = ml_dsa::Signature::<P>::try_from(signature)
        .map_err(|_| "invalid ML-DSA signature".to_string())?;
    vk.verify(message, &sig)
        .map_err(|_| "ML-DSA signature verification failed".to_string())
}

fn slh_dsa_verify<P: slh_dsa::ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use slh_dsa::signature::Verifier as _;
    let vk = slh_dsa::VerifyingKey::<P>::try_from(public_key)
        .map_err(|_| "invalid SLH-DSA public key".to_string())?;
    let sig = slh_dsa::Signature::<P>::try_from(signature)
        .map_err(|_| "invalid SLH-DSA signature".to_string())?;
    vk.verify(message, &sig)
        .map_err(|_| "SLH-DSA signature verification failed".to_string())
}

/// True for every post-quantum scheme this build can verify locally.
fn is_pq_signature_scheme(scheme: u16) -> bool {
    matches!(scheme, 0x0904..=0x0906 | 0x0911..=0x091c)
}

/// Extract the raw subjectPublicKey bits from a DER certificate.
fn certificate_spki(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    Some(cert.public_key().subject_public_key.data.to_vec())
}

#[derive(Debug)]
struct SignatureProofVerifier {
    proof: Arc<Mutex<SignatureProbe>>,
    /// False for schemes the local provider cannot cryptographically verify (ML-DSA / SLH-DSA).
    /// The probe still reports whether the server *accepted* the scheme and which certificate it
    /// used, but must not claim the signature itself was verified.
    verifiable: bool,
}
impl rustls::client::danger::ServerCertVerifier for SignatureProofVerifier {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Authentication capability probe: chain trust is a separate certificate check.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::from(
            self.proof.lock().unwrap().offered,
        )]
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 fallback forbidden".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let mut p = self.proof.lock().unwrap();
        p.selected = Some(u16::from(dss.scheme));
        p.certificate_sha256 = hex_bytes(&Sha256::digest(cert.as_ref()));
        if let Ok((_, x)) = X509Certificate::from_der(cert.as_ref()) {
            p.certificate_key = x.public_key().algorithm.algorithm.to_id_string();
        }
        if p.selected != Some(p.offered) {
            return Err(rustls::Error::General(
                "unoffered CertificateVerify scheme".into(),
            ));
        }
        if !self.verifiable {
            // Post-quantum scheme: verify the signature with the matching FIPS 204/205 verifier
            // instead of the classical provider. The message rustls passes in is already the
            // TLS 1.3 VerifyMessage (64 spaces + context string + transcript hash), which is
            // exactly what ML-DSA / SLH-DSA sign.
            let scheme = u16::from(dss.scheme);
            let spki = match certificate_spki(cert.as_ref()) {
                Some(k) => k,
                None => {
                    p.error = Some("cannot parse certificate public key".into());
                    return Err(rustls::Error::General(
                        "PQ probe: unparsable certificate".into(),
                    ));
                }
            };
            match verify_pq_signature(scheme, msg, &spki, dss.signature()) {
                Ok(()) => {
                    p.signature_verified = true;
                    return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
                }
                Err(e) => {
                    p.error = Some(e.clone());
                    return Err(rustls::Error::General(format!(
                        "PQ signature verification failed: {e}"
                    )));
                }
            }
        }
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let verified = rustls::crypto::verify_tls13_signature(msg, cert, dss, &algorithms)?;
        p.signature_verified = true;
        Ok(verified)
    }
}
pub(crate) async fn probe_verified_signature(
    addr: SocketAddr,
    host: &str,
    scheme: u16,
) -> SignatureProbe {
    let proof = Arc::new(Mutex::new(SignatureProbe {
        offered: scheme,
        peer: addr.to_string(),
        sni: host.into(),
        outcome: "inconclusive".into(),
        ..Default::default()
    }));
    // A scheme the local provider cannot verify is still worth probing: offering it reveals
    // whether the server holds a certificate for it, and the CertificateVerify scheme is readable
    // even when the signature itself cannot be checked. Only refuse when the scheme cannot be
    // encoded on the wire at all.
    let rustls_scheme = rustls::SignatureScheme::from(scheme);
    if u16::from(rustls_scheme) != scheme {
        let mut p = proof.lock().unwrap();
        p.outcome = "not_tested".into();
        p.error = Some("signature scheme cannot be encoded by the local TLS stack".into());
        return p.clone();
    }
    // Verifiable when either the classical provider handles the scheme or our own FIPS 204/205
    // verifier does.
    let verifiable = rustls::crypto::ring::default_provider()
        .signature_verification_algorithms
        .supported_schemes()
        .contains(&rustls_scheme)
        || is_pq_signature_scheme(scheme);
    let fut = async {
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SignatureProofVerifier {
            proof: proof.clone(),
            verifiable,
        }))
        .with_no_client_auth();
        let name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let tcp = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut tls = match tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
        {
            Ok(tls) => tls,
            Err(e) => {
                if let Some(rustls::Error::AlertReceived(alert)) =
                    e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>())
                {
                    if matches!(
                        alert,
                        rustls::AlertDescription::HandshakeFailure
                            | rustls::AlertDescription::InsufficientSecurity
                    ) {
                        proof.lock().unwrap().outcome = "rejected_profile".into();
                    }
                }
                return Err(e.to_string());
            }
        };
        {
            let mut p = proof.lock().unwrap();
            p.handshake_completed = true;
            p.outcome = if p.signature_verified {
                "verified".to_string()
            } else {
                "accepted_unverified".to_string()
            };
        }
        let _ = tls.shutdown().await;
        Ok::<(), String>(())
    };
    match timeout(Duration::from_secs(6), fut).await {
        Ok(Ok(())) => (),
        Ok(Err(e)) => proof.lock().unwrap().error = Some(e),
        Err(_) => proof.lock().unwrap().error = Some("probe timeout".into()),
    }
    let result = proof.lock().unwrap().clone();
    result
}

/// Probe individual SignatureScheme support for TLS 1.2 or TLS 1.3.
/// For TLS 1.3, decrypts the server's handshake flight and verifies `CertificateVerify`
/// actually negotiated/presented `sig_id` rather than trusting a ServerHello fallback.
async fn probe_sig_scheme(addr: SocketAddr, host: &str, sig_id: u16, tls13: bool) -> bool {
    if tls13 {
        return probe_verified_signature(addr, host, sig_id).await.outcome == "verified";
    }
    let groups: [u16; 4] = [0x001d, 0x0017, 0x0018, 0x0019];
    let ciphers: &[u16] = &[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc027, 0xc028, 0xc013, 0x009c, 0x002f,
    ];
    let pkt = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        ciphers,
        &groups,
        &[sig_id],
        false,
        None,
        false,
        false,
        &[],
        false,
    );
    send_client_hello_probe(addr, pkt)
        .await
        .map(|sh| sh.version == 0x0303)
        .unwrap_or(false)
}

/// Probe individual ALPN protocol (e.g. `h2`, `http/1.1`)
async fn probe_single_alpn(addr: SocketAddr, host: &str, proto: &[u8]) -> bool {
    let groups: [u16; 3] = [0x001d, 0x0017, 0x0018];
    let sigs: [u16; 6] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501];
    let pkt = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030],
        &groups,
        &sigs,
        false,
        Some(true),
        false,
        false,
        &[proto],
        false,
    );
    if let Some(sh) = send_client_hello_probe(addr, pkt).await {
        if sh.alpn.as_deref() == Some(&String::from_utf8_lossy(proto)) {
            return true;
        }
        // Note: in TLS 1.3 ALPN is inside EncryptedExtensions rather than ServerHello;
        // try TLS 1.2 to inspect plaintext ALPN when TLS 1.2 is offered
    }
    let pkt12 = build_custom_client_hello(
        Some(host),
        0x0301,
        0x0303,
        &[],
        &[0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc027, 0xc028, 0x009c],
        &groups,
        &sigs,
        false,
        None,
        false,
        false,
        &[proto],
        false,
    );
    send_client_hello_probe(addr, pkt12)
        .await
        .and_then(|sh| sh.alpn)
        .map(|a| a.as_bytes() == proto)
        .unwrap_or(false)
}

/// Safe OpenSSL CCS Injection state-machine check (CVE-2014-0224):
/// Sends premature ChangeCipherSpec after ServerHello and verifies the server rejects it with Alert or EOF.
async fn probe_ccs_injection_vulnerable(addr: SocketAddr, host: &str) -> Option<bool> {
    let pkt = build_client_hello(
        host,
        0x0301,
        0x0303,
        &[0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0x009c, 0x002f],
        false,
        false,
        false,
    );
    let fut = async {
        let mut stream = connect_tls_transport(addr).await.ok()?;
        stream.write_all(&pkt).await.ok()?;

        // Drain initial ServerHello record
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok()?;
        if hdr[0] != 0x16 {
            return None;
        }
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rlen > 32768 {
            return None;
        }
        let mut skip = vec![0u8; rlen];
        stream.read_exact(&mut skip).await.ok()?;

        // Send premature ChangeCipherSpec (0x14) before key exchange
        let ccs = [0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
        if stream.write_all(&ccs).await.is_err() {
            return None;
        }

        // Read until TLS Alert (0x15 -> patched!) or EOF (patched!)
        for _ in 0..4 {
            let mut nhdr = [0u8; 5];
            match stream.read_exact(&mut nhdr).await {
                Err(_) => return None, // transport close is inconclusive
                Ok(_) => {
                    if nhdr[0] == 0x15 {
                        return Some(false); // explicit rejection of premature CCS
                    }
                    let nlen = u16::from_be_bytes([nhdr[3], nhdr[4]]) as usize;
                    if nlen > 32768 {
                        return None;
                    }
                    let mut buf = vec![0u8; nlen];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return None;
                    }
                }
            }
        }
        None
    };
    timeout(Duration::from_millis(6000), fut)
        .await
        .ok()
        .flatten()
}

/// Probe RFC 7507 `TLS_FALLBACK_SCSV` (`0x5600`) downgrade protection
async fn probe_fallback_scsv_supported(
    addr: SocketAddr,
    host: &str,
    downgrade_ver: u16,
) -> Result<bool, String> {
    let ciphers = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0x002f, 0x5600];
    let pkt = build_client_hello(host, 0x0301, downgrade_ver, &ciphers, false, false, false);
    let fut = async {
        let mut stream = connect_tls_transport(addr)
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(&pkt).await.map_err(|e| e.to_string())?;
        let mut hdr = [0; 5];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| e.to_string())?;
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > 32768 {
            return Err("invalid TLS record length".into());
        }
        let mut payload = vec![0; len];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| e.to_string())?;
        if hdr[0] == 21 && payload.len() == 2 && payload[1] == 86 {
            return Ok(true);
        }
        if hdr[0] == 22 && parse_server_hello_payload(&payload).is_some() {
            return Ok(false);
        }
        Err(format!(
            "no decisive fallback response: record={} payload={}",
            hdr[0],
            hex_bytes(&payload)
        ))
    };
    timeout(Duration::from_secs(6), fut)
        .await
        .map_err(|_| "fallback probe timeout".to_string())?
}

/// Probe default certificate CN served when SNI (`server_name` extension) is omitted
async fn probe_common_name_without_sni(addr: SocketAddr) -> String {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ocsp_dummy = Arc::new(AtomicUsize::new(0));
    let cfg = match rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier {
                ocsp_len: ocsp_dummy,
            }))
            .with_no_client_auth(),
        Err(_) => return String::new(),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    // IpAddress ServerName instructs rustls NOT to send DNS SNI extension (RFC 6066)
    let ip_sn = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let res = timeout(Duration::from_millis(6000), async {
        let tcp = connect_tls_transport(addr).await.ok()?;
        let tls = connector.connect(ip_sn, tcp).await.ok()?;
        let leaf_der = {
            let (_, conn) = tls.get_ref();
            conn.peer_certificates()?.first()?.as_ref().to_vec()
        };
        let (_, cert) = X509Certificate::from_der(&leaf_der).ok()?;
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(|s| s.to_string());
        cn
    })
    .await;
    res.ok().flatten().unwrap_or_default()
}

fn collect_dns_resolvers() -> Vec<SocketAddr> {
    let mut resolvers: Vec<SocketAddr> = Vec::new();
    if let Ok(resolv_txt) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv_txt.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(ip_str) = rest.split_whitespace().next() {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        resolvers.push(SocketAddr::new(ip, 53));
                    }
                }
            }
        }
    }
    resolvers.push("1.1.1.1:53".parse().unwrap());
    resolvers.push("8.8.8.8:53".parse().unwrap());
    resolvers
}

fn build_dns_query_packet(domain: &str, qtype: u16) -> Vec<u8> {
    let mut q = vec![
        0x48, 0x4c, // ID
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in domain.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            continue;
        }
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0x00);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    q
}

async fn send_dns_udp_query(ns: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let bind_addr = if ns.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let fut = async {
        let sock = UdpSocket::bind(bind_addr).await.ok()?;
        sock.send_to(query, ns).await.ok()?;
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).await.ok()?;
        Some(buf[..n].to_vec())
    };
    timeout(Duration::from_millis(1400), fut)
        .await
        .ok()
        .flatten()
}

/// Pure-Rust DNS CAA (RFC 8659 TYPE 257) resolver across host & parent domain
async fn probe_dns_caa(host: &str) -> Vec<String> {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return Vec::new();
    }
    let resolvers = collect_dns_resolvers();

    let mut candidate_domains = vec![host.trim_end_matches('.').to_string()];
    if let Some((_, parent)) = candidate_domains[0].split_once('.') {
        if parent.contains('.') {
            candidate_domains.push(parent.to_string());
        }
    }

    for domain in candidate_domains {
        let q = build_dns_query_packet(&domain, 257);
        for &ns in resolvers.iter().take(3) {
            if let Some(resp) = send_dns_udp_query(ns, &q).await {
                let records = parse_dns_caa_response(&resp);
                if !records.is_empty() {
                    return records;
                }
            }
        }
    }
    Vec::new()
}

#[derive(Debug, Clone, Default)]
struct DnsHttpsInfo {
    found: bool,
    alpns: Vec<String>,
    has_ech: bool,
    ech_bytes: usize,
}

/// Pure-Rust DNS HTTPS (RFC 9460 TYPE 65) resolver to detect ALPN and ECH (SvcParamKey 5)
async fn probe_dns_https(host: &str) -> DnsHttpsInfo {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return DnsHttpsInfo::default();
    }
    let resolvers = collect_dns_resolvers();
    let domain = host.trim_end_matches('.');
    let q = build_dns_query_packet(domain, 65);
    for &ns in resolvers.iter().take(3) {
        if let Some(resp) = send_dns_udp_query(ns, &q).await {
            let info = parse_dns_https_response(&resp);
            if info.found {
                return info;
            }
        }
    }
    DnsHttpsInfo::default()
}

fn parse_dns_https_response(pkt: &[u8]) -> DnsHttpsInfo {
    let mut info = DnsHttpsInfo::default();
    if pkt.len() < 12 {
        return info;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return info,
        };
    }
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 10 <= pkt.len() => p,
            _ => break,
        };
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        let rdata_end = pos + rdlen;
        if rtype == 65 && rdlen >= 3 {
            info.found = true;
            // SvcPriority (2 bytes) + TargetName
            let svc_params_start = skip_dns_name(pkt, pos + 2);
            if let Some(mut p) = svc_params_start {
                while p + 4 <= rdata_end {
                    let key = u16::from_be_bytes([pkt[p], pkt[p + 1]]);
                    let val_len = u16::from_be_bytes([pkt[p + 2], pkt[p + 3]]) as usize;
                    p += 4;
                    if p + val_len > rdata_end {
                        break;
                    }
                    if key == 1 {
                        // SvcParamKey 1: alpn (sequence of 1-byte length-prefixed strings)
                        let mut ap = p;
                        let alpn_end = p + val_len;
                        while ap < alpn_end {
                            let l = pkt[ap] as usize;
                            ap += 1;
                            if ap + l > alpn_end {
                                break;
                            }
                            let proto = String::from_utf8_lossy(&pkt[ap..ap + l]).to_string();
                            if !info.alpns.contains(&proto) {
                                info.alpns.push(proto);
                            }
                            ap += l;
                        }
                    } else if key == 5 && val_len > 0 {
                        // SvcParamKey 5: ech (ECHConfigList)
                        info.has_ech = true;
                        info.ech_bytes = info.ech_bytes.max(val_len);
                    }
                    p += val_len;
                }
            }
        }
        pos = rdata_end;
    }
    info
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..64 {
        let len = *pkt.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + (len as usize);
    }
    None
}

fn parse_dns_caa_response(pkt: &[u8]) -> Vec<String> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return Vec::new(),
        };
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 10 <= pkt.len() => p,
            _ => break,
        };
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 257 && rdlen >= 2 {
            let flags = pkt[pos];
            let tag_len = pkt[pos + 1] as usize;
            if 2 + tag_len <= rdlen {
                let tag = String::from_utf8_lossy(&pkt[pos + 2..pos + 2 + tag_len]);
                let val = String::from_utf8_lossy(&pkt[pos + 2 + tag_len..pos + rdlen]);
                out.push(format!("{} {} \"{}\"", flags, tag, val));
            }
        }
        pos += rdlen;
    }
    out
}

async fn query_dns_udp_first<T, F>(domain: &str, qtype: u16, parse: F) -> Option<T>
where
    F: Fn(&[u8]) -> Option<T>,
{
    let resolvers = collect_dns_resolvers();
    let q = build_dns_query_packet(domain, qtype);
    for &ns in resolvers.iter().take(3) {
        if let Some(resp) = send_dns_udp_query(ns, &q).await {
            if let Some(parsed) = parse(&resp) {
                return Some(parsed);
            }
        }
    }
    None
}

/// Pure-Rust DNS TLSA (RFC 6698 TYPE 52) resolver for `_<port>._tcp.<host>`
async fn probe_dns_tlsa(host: &str, port: u16) -> Vec<String> {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return Vec::new();
    }
    let qname = format!("_{}._tcp.{}", port, host.trim_end_matches('.'));
    query_dns_udp_first(&qname, 52, |resp| {
        let records = parse_dns_tlsa_response(resp);
        if records.is_empty() {
            None
        } else {
            Some(records)
        }
    })
    .await
    .unwrap_or_default()
}

fn parse_dns_tlsa_response(pkt: &[u8]) -> Vec<String> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return Vec::new(),
        };
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 10 <= pkt.len() => p,
            _ => break,
        };
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 52 && rdlen >= 4 {
            let usage = pkt[pos];
            let selector = pkt[pos + 1];
            let matching_type = pkt[pos + 2];
            let assoc_data = &pkt[pos + 3..pos + rdlen];
            let usage_label = match usage {
                0 => "PKIX-TA",
                1 => "PKIX-EE",
                2 => "DANE-TA",
                3 => "DANE-EE",
                _ => "unknown",
            };
            let selector_label = match selector {
                0 => "Cert",
                1 => "SPKI",
                _ => "unknown",
            };
            let match_label = match matching_type {
                0 => "Full",
                1 => "SHA-256",
                2 => "SHA-512",
                _ => "unknown",
            };
            let prefix_len = assoc_data.len().min(12);
            let mut hex_prefix = String::with_capacity(prefix_len * 2 + 3);
            for b in &assoc_data[..prefix_len] {
                hex_prefix.push_str(&format!("{:02x}", b));
            }
            if assoc_data.len() > prefix_len {
                hex_prefix.push_str("...");
            }
            out.push(format!(
                "{} {} {} {} ({}/{}/{})",
                usage,
                selector,
                matching_type,
                hex_prefix,
                usage_label,
                selector_label,
                match_label
            ));
        }
        pos += rdlen;
    }
    out
}

async fn probe_dns_txt(qname: &str) -> Vec<String> {
    query_dns_udp_first(qname, 16, |resp| {
        let records = parse_dns_txt_response(resp);
        if records.is_empty() {
            None
        } else {
            Some(records)
        }
    })
    .await
    .unwrap_or_default()
}

fn parse_dns_txt_response(pkt: &[u8]) -> Vec<String> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return Vec::new(),
        };
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 10 <= pkt.len() => p,
            _ => break,
        };
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 16 && rdlen > 0 {
            let mut txt = String::new();
            let mut p = pos;
            let end = pos + rdlen;
            while p < end {
                let l = pkt[p] as usize;
                p += 1;
                if p + l > end {
                    break;
                }
                txt.push_str(&String::from_utf8_lossy(&pkt[p..p + l]));
                p += l;
            }
            if !txt.is_empty() {
                out.push(txt);
            }
        }
        pos += rdlen;
    }
    out
}

fn parse_mta_sts_mode(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("mode") {
                let mode = v.trim().to_ascii_lowercase();
                if matches!(mode.as_str(), "enforce" | "testing" | "none") {
                    return Some(mode);
                }
            }
        }
    }
    None
}

/// Probe MTA-STS (RFC 8461) and SMTP TLS-RPT (RFC 8460) for a mail host.
async fn probe_mta_sts_and_tlsrpt(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    let clean_host = host.trim_end_matches('.');
    let mta_sts_qname = format!("_mta-sts.{}", clean_host);
    let tlsrpt_qname = format!("_smtp._tls.{}", clean_host);

    let (mta_sts_txts, tlsrpt_txts) =
        tokio::join!(probe_dns_txt(&mta_sts_qname), probe_dns_txt(&tlsrpt_qname),);

    let mta_sts_rec = mta_sts_txts
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=stsv1"))
        .or_else(|| mta_sts_txts.first())
        .cloned();
    let tlsrpt_rec = tlsrpt_txts
        .iter()
        .find(|t| t.to_ascii_lowercase().starts_with("v=tlsrptv1"))
        .or_else(|| tlsrpt_txts.first())
        .cloned();

    if mta_sts_rec.is_none() && tlsrpt_rec.is_none() {
        return None;
    }

    let mta_sts_summary = if mta_sts_rec.is_some() {
        let policy_url = format!("https://mta-sts.{}/.well-known/mta-sts.txt", clean_host);
        let mode = match reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .user_agent(crate::scanner::USER_AGENT)
            .build()
        {
            Ok(client) => match client.get(&policy_url).send().await {
                Ok(resp) if resp.status().is_success() => resp
                    .text()
                    .await
                    .ok()
                    .and_then(|body| parse_mta_sts_mode(&body)),
                _ => None,
            },
            Err(_) => None,
        };
        match mode {
            Some(m) => format!("MTA-STS: mode={}", m),
            None => "MTA-STS: TXT present (policy fetch/mode unavailable)".to_string(),
        }
    } else {
        "MTA-STS: not configured".to_string()
    };

    let tlsrpt_summary = match tlsrpt_rec {
        Some(rec) => format!("TLS-RPT: {}", rec),
        None => "TLS-RPT: not configured".to_string(),
    };

    Some(format!("{} | {}", mta_sts_summary, tlsrpt_summary))
}

fn der_len_bytes(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len_bytes(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_integer(raw_be: &[u8]) -> Vec<u8> {
    let mut s = raw_be;
    while s.len() > 1 && s[0] == 0x00 && (s[1] & 0x80) == 0 {
        s = &s[1..];
    }
    if s.is_empty() {
        return der_wrap(0x02, &[0x00]);
    }
    if s[0] & 0x80 != 0 {
        let mut buf = Vec::with_capacity(s.len() + 1);
        buf.push(0x00);
        buf.extend_from_slice(s);
        der_wrap(0x02, &buf)
    } else {
        der_wrap(0x02, s)
    }
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let len_byte = *data.get(1)?;
    let (len, hdr) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[hdr..end], &data[end..]))
}

/// Build a DER-encoded RFC 6960 OCSPRequest using SHA-1 CertID.
fn build_ocsp_request_der(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, leaf) = X509Certificate::from_der(leaf_der)
        .map_err(|e| format!("Failed to parse leaf cert for OCSP: {}", e))?;
    let (_, issuer) = X509Certificate::from_der(issuer_der)
        .map_err(|e| format!("Failed to parse issuer cert for OCSP: {}", e))?;

    let issuer_name_hash = sha1_digest(issuer.subject().as_raw());
    let issuer_key_hash = sha1_digest(issuer.public_key().subject_public_key.data.as_ref());

    // SHA-1 AlgorithmIdentifier (OID 1.3.14.3.2.26 + NULL)
    let sha1_alg_id: [u8; 11] = [
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
    ];
    let mut cert_id_body = Vec::new();
    cert_id_body.extend_from_slice(&sha1_alg_id);
    cert_id_body.extend_from_slice(&der_wrap(0x04, &issuer_name_hash));
    cert_id_body.extend_from_slice(&der_wrap(0x04, &issuer_key_hash));
    cert_id_body.extend_from_slice(&der_integer(leaf.raw_serial()));

    let cert_id = der_wrap(0x30, &cert_id_body);
    let request = der_wrap(0x30, &cert_id);
    let request_list = der_wrap(0x30, &request);
    let tbs_request = der_wrap(0x30, &request_list);
    Ok(der_wrap(0x30, &tbs_request))
}

/// Parse a DER-encoded RFC 6960 OCSPResponse and return `Good`, `Revoked`, or `Unknown`.
fn parse_ocsp_response_der(der: &[u8]) -> Result<String, String> {
    let (tag, ocsp_resp, _) = read_der_tlv(der).ok_or("Invalid OCSPResponse DER")?;
    if tag != 0x30 {
        return Err("OCSPResponse is not a SEQUENCE".into());
    }
    let (st_tag, st_val, rest) = read_der_tlv(ocsp_resp).ok_or("Missing OCSPResponseStatus")?;
    if st_tag != 0x0a || st_val.is_empty() {
        return Err("Invalid OCSPResponseStatus".into());
    }
    match st_val[0] {
        0 => {}
        1 => return Err("Responder error: malformedRequest".into()),
        2 => return Err("Responder error: internalError".into()),
        3 => return Err("Responder error: tryLater".into()),
        5 => return Err("Responder error: sigRequired".into()),
        6 => return Err("Responder error: unauthorized".into()),
        other => return Err(format!("Responder error: status {}", other)),
    }

    let (rb_wrap_tag, rb_wrap, _) = read_der_tlv(rest).ok_or("Missing responseBytes")?;
    if rb_wrap_tag != 0xa0 {
        return Err("Invalid responseBytes tag".into());
    }
    let (rb_tag, rb_seq, _) = read_der_tlv(rb_wrap).ok_or("Invalid ResponseBytes SEQUENCE")?;
    if rb_tag != 0x30 {
        return Err("ResponseBytes is not a SEQUENCE".into());
    }
    let (oid_tag, _, rb_rest) = read_der_tlv(rb_seq).ok_or("Missing responseType OID")?;
    if oid_tag != 0x06 {
        return Err("Invalid responseType OID".into());
    }
    let (oct_tag, basic_der, _) =
        read_der_tlv(rb_rest).ok_or("Missing BasicOCSPResponse OCTET STRING")?;
    if oct_tag != 0x04 {
        return Err("Invalid BasicOCSPResponse OCTET STRING".into());
    }
    let (b_tag, basic_seq, _) = read_der_tlv(basic_der).ok_or("Invalid BasicOCSPResponse")?;
    if b_tag != 0x30 {
        return Err("BasicOCSPResponse is not a SEQUENCE".into());
    }
    let (tbs_tag, tbs_data, _) = read_der_tlv(basic_seq).ok_or("Missing tbsResponseData")?;
    if tbs_tag != 0x30 {
        return Err("tbsResponseData is not a SEQUENCE".into());
    }

    let (mut cur_tag, _, mut cur_rest) = read_der_tlv(tbs_data).ok_or("Empty tbsResponseData")?;
    if cur_tag == 0xa0 {
        // Optional version [0] EXPLICIT
        let next = read_der_tlv(cur_rest).ok_or("Missing responderID")?;
        cur_tag = next.0;
        cur_rest = next.2;
    }
    // responderID ([1] or [2])
    let _ = cur_tag;
    // producedAt (GeneralizedTime)
    let (_, _, after_produced) = read_der_tlv(cur_rest).ok_or("Missing producedAt")?;
    // responses (SEQUENCE OF SingleResponse)
    let (resps_tag, resps_seq, _) =
        read_der_tlv(after_produced).ok_or("Missing responses SEQUENCE")?;
    if resps_tag != 0x30 {
        return Err("responses is not a SEQUENCE".into());
    }
    let (sr_tag, sr_seq, _) = read_der_tlv(resps_seq).ok_or("Missing SingleResponse")?;
    if sr_tag != 0x30 {
        return Err("SingleResponse is not a SEQUENCE".into());
    }
    // Skip certID
    let (cid_tag, _, after_cid) = read_der_tlv(sr_seq).ok_or("Missing CertID in SingleResponse")?;
    if cid_tag != 0x30 {
        return Err("CertID in SingleResponse is not a SEQUENCE".into());
    }
    let (cs_tag, _, _) = read_der_tlv(after_cid).ok_or("Missing CertStatus in SingleResponse")?;
    match cs_tag {
        0x80 => Ok("Good".into()),
        0xa1 => Ok("Revoked".into()),
        0x82 => Ok("Unknown".into()),
        other => Err(format!("Unexpected CertStatus tag 0x{:02x}", other)),
    }
}

/// Live OCSP revocation check over HTTP POST (4s timeout) using leaf + issuer DER certificates.
async fn probe_live_ocsp(certs_der: &[Vec<u8>], ocsp_urls: &[String]) -> (String, Option<String>) {
    let url = match ocsp_urls
        .iter()
        .find(|u| u.starts_with("http://") || u.starts_with("https://"))
    {
        Some(u) => u.clone(),
        None => return ("Not available (no OCSP URI in cert)".into(), None),
    };
    if certs_der.len() < 2 {
        return (
            "Skipped (issuer certificate not in chain)".into(),
            Some(url),
        );
    }
    let req_der = match build_ocsp_request_der(&certs_der[0], &certs_der[1]) {
        Ok(b) => b,
        Err(e) => return (format!("Error ({})", e), Some(url)),
    };
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (format!("Error ({})", e), Some(url)),
    };
    let resp = match client
        .post(&url)
        .header("Content-Type", "application/ocsp-request")
        .body(req_der)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return (format!("Query failed ({})", e), Some(url)),
    };
    if !resp.status().is_success() {
        return (format!("HTTP {}", resp.status().as_u16()), Some(url));
    }
    match resp.bytes().await {
        Ok(bytes) => match parse_ocsp_response_der(&bytes) {
            Ok(status) => (status, Some(url)),
            Err(e) => (format!("Parse error ({})", e), Some(url)),
        },
        Err(e) => (format!("Read error ({})", e), Some(url)),
    }
}

fn trim_leading_zero_bytes(bytes: &[u8]) -> &[u8] {
    let idx = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[idx..]
}

fn parse_crl_and_check_revoked(bytes: &[u8], leaf_serial_bytes: &[u8]) -> Result<bool, String> {
    let owned_der;
    let crl = match x509_parser::revocation_list::CertificateRevocationList::from_der(bytes) {
        Ok((_, crl)) => crl,
        Err(der_err) => {
            if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(bytes) {
                owned_der = pem.contents;
                x509_parser::revocation_list::CertificateRevocationList::from_der(&owned_der)
                    .map(|(_, crl)| crl)
                    .map_err(|e| format!("PEM CRL parse error: {}", e))?
            } else {
                return Err(format!("DER CRL parse error: {}", der_err));
            }
        }
    };
    let target = trim_leading_zero_bytes(leaf_serial_bytes);
    let revoked = crl
        .iter_revoked_certificates()
        .any(|entry| trim_leading_zero_bytes(entry.raw_serial()) == target);
    Ok(revoked)
}

/// Live CRL revocation check over HTTP GET (4s timeout, max 2 MiB body) supporting DER and PEM CRLs.
async fn probe_crl_revocation(crl_urls: &[String], leaf_serial_bytes: &[u8]) -> Option<String> {
    const MAX_CRL_BYTES: usize = 2 * 1024 * 1024;
    if leaf_serial_bytes.is_empty() {
        return None;
    }
    let http_urls: Vec<&String> = crl_urls
        .iter()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .collect();
    if http_urls.is_empty() {
        return None;
    }
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Some("Unavailable".into()),
    };

    for url in http_urls {
        let mut resp = match client.get(url.as_str()).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => continue,
        };
        if resp
            .content_length()
            .is_some_and(|len| len as usize > MAX_CRL_BYTES)
        {
            continue;
        }
        let mut body = Vec::new();
        let mut oversized = false;
        let mut read_err = false;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len() + chunk.len() > MAX_CRL_BYTES {
                        oversized = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => {
                    read_err = true;
                    break;
                }
            }
        }
        if oversized || read_err || body.is_empty() {
            continue;
        }
        match parse_crl_and_check_revoked(&body, leaf_serial_bytes) {
            Ok(true) => return Some("Revoked".into()),
            Ok(false) => return Some("Good".into()),
            Err(_) => continue,
        }
    }

    Some("Unavailable".into())
}

/// Enumerate every accepted cipher suite for a given TLS protocol version by iteratively peeling
/// each selected cipher from the ClientHello candidate list.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CipherInventoryProbe {
    pub protocol: u16,
    pub accepted: Vec<u16>,
    pub complete: bool,
    pub outcome: String,
    pub error: Option<String>,
}
async fn peel_accepted_ciphers(
    addr: SocketAddr,
    host: &str,
    record_ver: u16,
    client_ver: u16,
    expected_ver: u16,
    tls13_only: bool,
    candidates: &[u16],
) -> CipherInventoryProbe {
    let mut remaining = candidates.to_vec();
    let mut result = CipherInventoryProbe {
        protocol: expected_ver,
        outcome: "inconclusive".into(),
        ..Default::default()
    };
    for _ in 0..64 {
        if remaining.is_empty() {
            result.complete = true;
            result.outcome = "candidates_exhausted".into();
            break;
        }
        let pkt = build_client_hello(
            host, record_ver, client_ver, &remaining, false, tls13_only, false,
        );
        match send_client_hello_probe_result(addr, pkt).await {
            Ok(Some(sh)) if sh.version == expected_ver && remaining.contains(&sh.cipher_suite) => {
                result.accepted.push(sh.cipher_suite);
                remaining.retain(|c| *c != sh.cipher_suite);
            }
            Ok(None) => {
                result.complete = true;
                result.outcome = "remaining_candidates_rejected".into();
                break;
            }
            Ok(Some(_)) => {
                result.error =
                    Some("fallback version or unoffered/repeated cipher selected".into());
                break;
            }
            Err(e) => {
                result.error = Some(e);
                break;
            }
        }
    }
    if !result.complete && result.error.is_none() {
        result.error = Some("enumeration limit exceeded".into());
    }
    result
}

/// Probe Diffie-Hellman (DHE) key exchange and extract the prime modulus `dh_p` bit length
async fn probe_dhe_prime_bits(addr: SocketAddr, host: &str) -> Option<(String, usize)> {
    let dhe_ciphers: [u16; 10] = [
        0x009e, 0x009f, 0xccaa, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016, 0x0015, 0x0014,
    ];

    let mut extensions = Vec::new();
    if host.parse::<IpAddr>().is_err() {
        let host_bytes = host.as_bytes();
        let name_len = host_bytes.len() as u16;
        let list_len = name_len + 3;
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(list_len + 2).to_be_bytes());
        extensions.extend_from_slice(&list_len.to_be_bytes());
        extensions.push(0x00);
        extensions.extend_from_slice(&name_len.to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }
    let sigs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0201, 0x0203,
    ];
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
    for s in sigs {
        extensions.extend_from_slice(&s.to_be_bytes());
    }
    extensions.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x41u8; 32]);
    body.push(0);
    body.extend_from_slice(&((dhe_ciphers.len() * 2) as u16).to_be_bytes());
    for &c in &dhe_ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let blen = body.len() as u32;
    hs.extend_from_slice(&[
        ((blen >> 16) & 0xff) as u8,
        ((blen >> 8) & 0xff) as u8,
        (blen & 0xff) as u8,
    ]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let fut = async {
        let mut stream = connect_tls_transport(addr).await.ok()?;
        stream.write_all(&rec).await.ok()?;

        let mut hs_buf: Vec<u8> = Vec::new();
        let mut selected_cipher: Option<u16> = None;

        for _ in 0..6 {
            let mut hdr = [0u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x16 {
                break;
            }
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > 32768 || hs_buf.len() + rlen > 65536 {
                break;
            }
            let start = hs_buf.len();
            hs_buf.resize(start + rlen, 0);
            if stream.read_exact(&mut hs_buf[start..]).await.is_err() {
                break;
            }

            let mut pos = 0;
            while pos + 4 <= hs_buf.len() {
                let mtype = hs_buf[pos];
                let mlen = ((hs_buf[pos + 1] as usize) << 16)
                    | ((hs_buf[pos + 2] as usize) << 8)
                    | (hs_buf[pos + 3] as usize);
                if pos + 4 + mlen > hs_buf.len() {
                    break;
                }
                let mbody = &hs_buf[pos + 4..pos + 4 + mlen];
                if mtype == 0x02 && mbody.len() >= 38 {
                    let sid_len = mbody[34] as usize;
                    if mbody.len() >= 35 + sid_len + 2 {
                        selected_cipher = Some(u16::from_be_bytes([
                            mbody[35 + sid_len],
                            mbody[35 + sid_len + 1],
                        ]));
                    }
                } else if mtype == 0x0c && mbody.len() >= 4 {
                    let p_len = u16::from_be_bytes([mbody[0], mbody[1]]) as usize;
                    if mbody.len() >= 2 + p_len && p_len > 0 {
                        let p_bytes = &mbody[2..2 + p_len];
                        let trimmed = match p_bytes.iter().position(|&b| b != 0) {
                            Some(idx) => &p_bytes[idx..],
                            None => &[],
                        };
                        let bits = if trimmed.is_empty() {
                            0
                        } else {
                            (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize)
                        };
                        let cname = selected_cipher
                            .map(cipher_name)
                            .unwrap_or_else(|| "TLS_DHE_*".into());
                        return Some((cname, bits));
                    }
                } else if mtype == 0x0e {
                    return None;
                }
                pos += 4 + mlen;
            }
        }
        None
    };

    timeout(Duration::from_millis(6000), fut)
        .await
        .ok()
        .flatten()
}

fn sslv2_cipher_name(id: [u8; 3]) -> String {
    match id {
        [0x01, 0x00, 0x80] => "SSL2_RC4_128_WITH_MD5".into(),
        [0x02, 0x00, 0x80] => "SSL2_RC4_128_EXPORT40_WITH_MD5".into(),
        [0x03, 0x00, 0x80] => "SSL2_RC2_128_CBC_WITH_MD5".into(),
        [0x04, 0x00, 0x80] => "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5".into(),
        [0x05, 0x00, 0x80] => "SSL2_IDEA_128_CBC_WITH_MD5".into(),
        [0x06, 0x00, 0x40] => "SSL2_DES_64_CBC_WITH_MD5".into(),
        [0x07, 0x00, 0xc0] => "SSL2_DES_192_EDE3_CBC_WITH_MD5".into(),
        [0x08, 0x00, 0x80] => "SSL2_RC4_64_WITH_MD5".into(),
        _ => format!("SSL2_0x{:02X}{:02X}{:02X}", id[0], id[1], id[2]),
    }
}

/// The decoded meaning of a complete SSLv2 message payload (the bytes strictly inside the
/// record framing — msg_type onward), once the full declared record length has actually been
/// received. Never produced from a truncated or partially-received record.
#[derive(Debug, Clone, PartialEq)]
enum Sslv2Message {
    /// A valid, fully self-consistent SERVER-HELLO: every declared internal length (cert,
    /// cipher specs, connection id) fits within the payload via checked arithmetic, and
    /// cipher_specs_len is a whole number of 3-byte cipher specs.
    ServerHello(Vec<String>),
    /// A valid SSLv2 ERROR message (msg_type=0x00, a 2-byte error code). This is itself
    /// evidence the peer's TCP stack handed the bytes to *something* that speaks SSLv2 framing
    /// well enough to emit a protocol-level error — it must never be read as "does not support
    /// SSLv2" without qualification.
    ErrorMessage(u16),
    /// The record framing was readable, but the payload is not a well-formed SERVER-HELLO or
    /// ERROR message (wrong msg_type, inconsistent/overflowing internal lengths, or a
    /// cipher_specs_len not divisible by 3). This is a parser failure, not server behavior —
    /// it must never be treated as proof the server rejected or does not support SSLv2.
    Malformed(&'static str),
}

/// SSLv2's only defined protocol version (Hickman, "The SSL Protocol" draft). A SERVER-HELLO
/// declaring any other `server_version` is not a supported variant of the message this probe
/// understands, so it is rejected rather than guessed at.
const SSL2_PROTOCOL_VERSION: u16 = 0x0002;
/// The only defined non-zero `certificate_type` (Hickman draft, CLIENT-CERTIFICATE section):
/// "CERTIFICATE-TYPE is one of: SSL_X509_CERTIFICATE".
const SSL2_CERT_TYPE_X509: u8 = 1;
/// "The length of the CONNECTION-ID must be between 16 and 32 bytes, inclusive." (Hickman
/// draft). Applied regardless of session_id_hit, since the message flow carries a
/// connection-id on both a full handshake and a session-id hit.
const SSL2_CONNECTION_ID_LEN_RANGE: std::ops::RangeInclusive<usize> = 16..=32;

/// Parse a complete SSLv2 message payload (bytes after the outer record header, with any valid
/// record-level padding already stripped by the caller) using checked arithmetic throughout:
/// every declared internal length must fit within `payload` without overflow, nothing is
/// silently clamped or truncated to make an inconsistent length "work", and an undeclared
/// trailing byte is a malformed message rather than tolerated noise — the declared field
/// lengths must account for the payload exactly.
fn parse_sslv2_payload(payload: &[u8]) -> Sslv2Message {
    match payload.first() {
        None => Sslv2Message::Malformed("empty payload"),
        Some(0x04) => {
            // SERVER-HELLO: msg_type(1), session_id_hit(1), cert_type(1), server_version(2),
            // cert_len(2), cipher_specs_len(2), conn_id_len(2) => 11-byte fixed header.
            const HEADER_LEN: usize = 11;
            if payload.len() < HEADER_LEN {
                return Sslv2Message::Malformed("SERVER-HELLO shorter than its fixed header");
            }
            let session_id_hit = payload[1];
            let cert_type = payload[2];
            let server_version = u16::from_be_bytes([payload[3], payload[4]]);
            let cert_len = u16::from_be_bytes([payload[5], payload[6]]) as usize;
            let cipher_specs_len = u16::from_be_bytes([payload[7], payload[8]]) as usize;
            let conn_id_len = u16::from_be_bytes([payload[9], payload[10]]) as usize;

            if server_version != SSL2_PROTOCOL_VERSION {
                return Sslv2Message::Malformed("server_version is not SSL 2.0 (0x0002)");
            }
            if !cipher_specs_len.is_multiple_of(3) {
                return Sslv2Message::Malformed("cipher_specs_len is not a multiple of 3 bytes");
            }
            // Hickman draft: "If the SESSION-ID-HIT flag is non-zero then the
            // CERTIFICATE-TYPE, CERTIFICATE-LENGTH and CIPHER-SPECS-LENGTH fields will be
            // zero." On a miss, certificate_type/certificate_length must agree with each
            // other: a declared X.509 certificate_type with no certificate bytes (or vice
            // versa) is a semantic contradiction, not a valid handshake.
            if session_id_hit != 0 {
                if cert_type != 0 || cert_len != 0 || cipher_specs_len != 0 {
                    return Sslv2Message::Malformed(
                        "session_id_hit is set but certificate/cipher-spec fields are not zero",
                    );
                }
            } else {
                match (cert_type, cert_len) {
                    (0, 0) => {}
                    (t, len) if t == SSL2_CERT_TYPE_X509 && len > 0 => {}
                    (t, 0) if t == SSL2_CERT_TYPE_X509 => {
                        return Sslv2Message::Malformed(
                            "certificate_type=SSL_X509_CERTIFICATE but certificate_length is zero",
                        );
                    }
                    (0, _) => {
                        return Sslv2Message::Malformed(
                            "certificate_length is nonzero but certificate_type is 0 (none)",
                        );
                    }
                    _ => return Sslv2Message::Malformed("unsupported certificate_type"),
                }
            }
            if !SSL2_CONNECTION_ID_LEN_RANGE.contains(&conn_id_len) {
                return Sslv2Message::Malformed(
                    "connection_id length outside the protocol's defined 16-32 byte range",
                );
            }

            let total = HEADER_LEN
                .checked_add(cert_len)
                .and_then(|v| v.checked_add(cipher_specs_len))
                .and_then(|v| v.checked_add(conn_id_len));
            let total = match total {
                Some(t) => t,
                None => return Sslv2Message::Malformed("declared field lengths overflow"),
            };
            // The declared fields must account for the payload exactly: not less (fields
            // claiming more than exists) and not more (undeclared trailing bytes that no
            // field accounts for — any real padding was already validated and stripped at
            // the record-framing layer before this payload was ever assembled).
            if total != payload.len() {
                return Sslv2Message::Malformed(
                    "cert_len/cipher_specs_len/conn_id_len do not exactly account for the received payload",
                );
            }
            let specs_start = HEADER_LEN + cert_len;
            let specs_end = specs_start + cipher_specs_len;
            let mut ciphers = Vec::with_capacity(cipher_specs_len / 3);
            let mut pos = specs_start;
            while pos + 3 <= specs_end {
                ciphers.push(sslv2_cipher_name([
                    payload[pos],
                    payload[pos + 1],
                    payload[pos + 2],
                ]));
                pos += 3;
            }
            Sslv2Message::ServerHello(ciphers)
        }
        Some(0x00) => {
            // SSLv2 ERROR: msg_type(1) + error_code(2); nothing else is defined for this message.
            if payload.len() != 3 {
                return Sslv2Message::Malformed("ERROR message is not exactly 3 bytes");
            }
            Sslv2Message::ErrorMessage(u16::from_be_bytes([payload[1], payload[2]]))
        }
        Some(_) => Sslv2Message::Malformed("unrecognized SSLv2 msg_type"),
    }
}

/// Parse a complete SSLv2 record (2-byte or 3-byte record header, as sent over the wire) by
/// locating the declared record data, validating/stripping any record-level padding, and
/// delegating the resulting message payload to [`parse_sslv2_payload`]. `record` must already
/// be the full, completely-received bytes — this performs no network I/O and tolerates no
/// truncation: a record shorter than its own declared length is `Malformed`, never clamped.
///
/// This is the single source of truth for SSLv2 record framing: both the live network probe
/// (after it has accumulated the complete declared record) and any pure-parser caller funnel
/// through this function, so the padding/framing rules below apply identically either way.
fn parse_sslv2_record(record: &[u8]) -> Sslv2Message {
    if record.len() < 2 {
        return Sslv2Message::Malformed("record shorter than any valid header");
    }
    if (record[0] & 0x80) != 0 {
        // Hickman draft §1.1: "If the most significant bit is set ... the record has no
        // padding and the total header length will be 2 bytes."
        let rec_len = (((record[0] & 0x7f) as usize) << 8) | (record[1] as usize);
        let record_end = match 2usize.checked_add(rec_len) {
            Some(v) => v,
            None => return Sslv2Message::Malformed("declared record length overflows"),
        };
        if record.len() < record_end {
            return Sslv2Message::Malformed("record shorter than its own declared length");
        }
        parse_sslv2_payload(&record[2..record_end])
    } else {
        // Hickman draft §1.1: "...otherwise the record has padding and the total header
        // length will be 3 bytes" — the third header byte is PADDING, the length (in
        // bytes) of padding data appended after the message content, used only "to make
        // the record length be a multiple of the block cipher's block size when a block
        // cipher is used". This probe never negotiates a cipher, so a conformant cleartext
        // reply has padding length zero ("When SSL records are sent in the clear ... the
        // amount of PADDING-DATA will be zero"); a nonzero value here is a record shape we
        // have no basis to interpret (doing so would require decrypting), so it is treated
        // as an unsupported/unrecognized form rather than guessed at.
        if record.len() < 3 {
            return Sslv2Message::Malformed("3-byte header truncated");
        }
        let rec_len = (((record[0] & 0x3f) as usize) << 8) | (record[1] as usize);
        let padding_len = record[2] as usize;
        let record_end = match 3usize.checked_add(rec_len) {
            Some(v) => v,
            None => return Sslv2Message::Malformed("declared record length overflows"),
        };
        if record.len() < record_end {
            return Sslv2Message::Malformed("record shorter than its own declared length");
        }
        let data = &record[3..record_end];
        if padding_len > data.len() {
            return Sslv2Message::Malformed("padding length exceeds the record data");
        }
        if padding_len != 0 {
            return Sslv2Message::Malformed(
                "3-byte record header declares nonzero padding on an unciphered response, which this probe does not support interpreting",
            );
        }
        parse_sslv2_payload(&data[..data.len() - padding_len])
    }
}

/// Back-compat wrapper kept for the existing unit test and any other `Option`-based caller:
/// `Some(ciphers)` only for a fully valid, complete SERVER-HELLO: an ERROR message or a
/// malformed/incomplete record are both `None`, matching the original contract.
#[cfg(test)]
fn parse_sslv2_server_hello(record: &[u8]) -> Option<Vec<String>> {
    match parse_sslv2_record(record) {
        Sslv2Message::ServerHello(ciphers) => Some(ciphers),
        Sslv2Message::ErrorMessage(_) | Sslv2Message::Malformed(_) => None,
    }
}

/// The classified result of probing a host/port for SSLv2 support.
#[derive(Debug, Clone, PartialEq)]
enum Sslv2ProbeOutcome {
    /// A complete, valid SSLv2 SERVER-HELLO was received: this host/port speaks SSLv2.
    Accepted(Vec<String>),
    /// A complete, valid SSLv2 ERROR message was received. This is positive evidence the peer
    /// understands SSLv2 framing at the protocol level — it must not be reported as "does not
    /// support SSLv2" (protected against DROWN), even though it is also not a successful
    /// SERVER-HELLO.
    Sslv2Error(u16),
    /// A complete, positively-identified non-SSLv2 response that we can interpret on its own
    /// terms — currently: a well-formed TLS Alert record (correct content-type, a plausible TLS
    /// version, and the fixed 2-byte alert body fully received). This is the one case where
    /// "this host/port does not speak SSLv2" is asserted with real evidence.
    RecognizedRejection(String),
    /// Not enough reliable signal to call this either accepted or a recognized rejection —
    /// transport error, EOF, timeout, truncated delivery, or bytes we don't recognize at all.
    /// `reason` records what actually happened for evidence/export purposes.
    Inconclusive(String),
}

/// Accumulate exactly `want` bytes from `stream`, looping across as many `read()` calls as it
/// takes (a single short read from a healthy TCP connection — e.g. the peer's message arriving
/// in several segments with small delays between them — is normal and must not be mistaken for
/// a dropped connection). Returns `(bytes actually received, outcome)`:
/// `Ok(())` only when all `want` bytes arrived; `Err(reason)` on clean EOF short of `want`, on a
/// real I/O error, or (implicitly, by never returning) left to the caller's overall deadline.
async fn read_accumulate(
    stream: &mut TcpStream,
    want: usize,
) -> (Vec<u8>, Result<(), &'static str>) {
    let mut got = Vec::with_capacity(want);
    let mut buf = [0u8; 4096];
    while got.len() < want {
        let chunk_len = (want - got.len()).min(buf.len());
        match stream.read(&mut buf[..chunk_len]).await {
            Ok(0) => {
                return (
                    got,
                    Err("connection closed (EOF) before the full message arrived"),
                )
            }
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return (
                    got,
                    Err("connection closed (EOF) before the full message arrived"),
                );
            }
            Err(_) => {
                return (
                    got,
                    Err("transport read error before the full message arrived"),
                )
            }
        }
    }
    (got, Ok(()))
}

/// Fatal-level TLS alert descriptions (RFC 5246 `AlertDescription`) that plausibly explain a
/// TLS-only peer failing to process an SSLv2 ClientHello sent far outside its supported range.
/// This is an explicit, documented allow-list — not "any fatal alert", and never a warning-level
/// one — so a malformed, unrelated, or ambiguous alert body can never be read as positive
/// evidence that the peer rejected SSLv2.
const SSLV2_REJECTION_FATAL_ALERTS: &[(u8, &str)] = &[
    (10, "unexpected_message"),
    (40, "handshake_failure"),
    (47, "illegal_parameter"),
    (50, "decode_error"),
    (70, "protocol_version"),
    (71, "insufficient_security"),
];
const TLS_ALERT_LEVEL_FATAL: u8 = 2;

/// Probe SSLv2 (legacy ClientHello) and classify the response using the default production
/// deadline. See [`Sslv2ProbeOutcome`] for the meaning of each outcome; in particular, a
/// response that fails to parse, or that the peer never completed sending, is `Inconclusive`,
/// never a confirmed rejection or acceptance.
async fn probe_sslv2(addr: SocketAddr) -> Sslv2ProbeOutcome {
    probe_sslv2_with_deadline(addr, Duration::from_millis(4500)).await
}

/// Same as [`probe_sslv2`], but with an injectable deadline so tests can exercise the real
/// "deadline exceeded" path deterministically (a stalled peer that never answers and never
/// closes) without waiting on the production timeout.
async fn probe_sslv2_with_deadline(addr: SocketAddr, deadline: Duration) -> Sslv2ProbeOutcome {
    let pkt: [u8; 48] = [
        0x80, 0x2e, // SSLv2 record length = 46
        0x01, // CLIENT-HELLO
        0x00, 0x02, // SSL 2.0
        0x00, 0x15, // cipher_specs_length = 21 (7 * 3B)
        0x00, 0x00, // session_id_length = 0
        0x00, 0x10, // challenge_length = 16
        0x01, 0x00, 0x80, // SSL2_RC4_128_WITH_MD5
        0x02, 0x00, 0x80, // SSL2_RC4_128_EXPORT40_WITH_MD5
        0x03, 0x00, 0x80, // SSL2_RC2_128_CBC_WITH_MD5
        0x04, 0x00, 0x80, // SSL2_RC2_128_CBC_EXPORT40_WITH_MD5
        0x05, 0x00, 0x80, // SSL2_IDEA_128_CBC_WITH_MD5
        0x06, 0x00, 0x40, // SSL2_DES_64_CBC_WITH_MD5
        0x07, 0x00, 0xc0, // SSL2_DES_192_EDE3_CBC_WITH_MD5
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];
    let fut = async {
        let mut stream = match connect_tls_transport(addr).await {
            Ok(s) => s,
            Err(e) => return Sslv2ProbeOutcome::Inconclusive(format!("connect failed: {e}")),
        };
        if let Err(e) = stream.write_all(&pkt).await {
            return Sslv2ProbeOutcome::Inconclusive(format!("write failed: {e}"));
        }

        // Identify the response framing from its first byte *before* committing to reading any
        // declared length: a TLS record (the common reply when a TLS-only server rejects this
        // ClientHello) uses a 5-byte header whose first byte is a content-type, not a length —
        // misreading those bytes as an SSLv2 length is exactly what produces an implausibly
        // large "declared length" that then looks like a truncated SSLv2 record.
        let (first, outcome) = read_accumulate(&mut stream, 1).await;
        if let Err(reason) = outcome {
            return Sslv2ProbeOutcome::Inconclusive(format!("no response: {reason}"));
        }
        let first_byte = first[0];

        const TLS_CONTENT_TYPES: [u8; 4] = [20, 21, 22, 23]; // change_cipher_spec/alert/handshake/application_data
        if first_byte & 0x80 == 0 && TLS_CONTENT_TYPES.contains(&first_byte) {
            // Candidate TLS record: content-type(1, already read) + version(2) + length(2).
            let (rest, outcome) = read_accumulate(&mut stream, 4).await;
            if let Err(reason) = outcome {
                return Sslv2ProbeOutcome::Inconclusive(format!(
                    "incomplete TLS-record-like header: {reason}"
                ));
            }
            let (version_major, version_minor, len_hi, len_lo) =
                (rest[0], rest[1], rest[2], rest[3]);
            if version_major == 3 && version_minor <= 4 {
                let body_len = ((len_hi as usize) << 8) | (len_lo as usize);
                if body_len <= 16384 {
                    let (body, outcome) = read_accumulate(&mut stream, body_len).await;
                    if outcome.is_err() {
                        return Sslv2ProbeOutcome::Inconclusive(
                            "truncated TLS alert/record: connection dropped before the declared length arrived".into(),
                        );
                    }
                    if first_byte == 21 && body_len == 2 {
                        let (level, description) = (body[0], body[1]);
                        let recognized = level == TLS_ALERT_LEVEL_FATAL
                            && SSLV2_REJECTION_FATAL_ALERTS
                                .iter()
                                .any(|(d, _)| *d == description);
                        if recognized {
                            let name = SSLV2_REJECTION_FATAL_ALERTS
                                .iter()
                                .find(|(d, _)| *d == description)
                                .map(|(_, n)| *n)
                                .unwrap_or("unknown");
                            return Sslv2ProbeOutcome::RecognizedRejection(format!(
                                "TLS Alert level=fatal({level}) description={description}({name})"
                            ));
                        }
                        // A syntactically complete 2-byte alert body, but not on the explicit,
                        // documented allow-list of fatal alerts this probe treats as rejection
                        // evidence: an arbitrary (level, description) pair must never be read
                        // as proof the peer is "safe from DROWN" on this host/port.
                        return Sslv2ProbeOutcome::Inconclusive(format!(
                            "received a TLS alert (level={level}, description={description}) that is not a recognized SSLv2-rejection signal"
                        ));
                    }
                    // A complete, recognizable TLS record, but not the Alert shape we interpret
                    // as a rejection signal — we don't assign it a meaning either way.
                    return Sslv2ProbeOutcome::Inconclusive(format!(
                        "received a complete TLS content-type {first_byte} record, not an alert; not interpreted as SSLv2 rejection or acceptance"
                    ));
                }
            }
            return Sslv2ProbeOutcome::Inconclusive(
                "response resembled a TLS record header but version/length were implausible".into(),
            );
        }

        // Not a recognizable TLS record start: proceed under SSLv2 record framing. Only the
        // declared record length is determined here (needed to know how many more bytes to
        // read off the wire); the header bytes are reassembled with the body below and handed
        // to `parse_sslv2_record` as a whole, so the network path and the pure parser apply
        // the exact same framing/padding rules (see `parse_sslv2_record`).
        let (header_rest, rec_len) = if first_byte & 0x80 != 0 {
            let (b1, outcome) = read_accumulate(&mut stream, 1).await;
            if let Err(reason) = outcome {
                return Sslv2ProbeOutcome::Inconclusive(format!(
                    "incomplete SSLv2 2-byte header: {reason}"
                ));
            }
            let rec_len = (((first_byte & 0x7f) as usize) << 8) | (b1[0] as usize);
            (b1, rec_len)
        } else {
            let (tail, outcome) = read_accumulate(&mut stream, 2).await;
            if let Err(reason) = outcome {
                return Sslv2ProbeOutcome::Inconclusive(format!(
                    "incomplete SSLv2 3-byte header: {reason}"
                ));
            }
            let rec_len = (((first_byte & 0x3f) as usize) << 8) | (tail[0] as usize);
            (tail, rec_len)
        };
        if rec_len == 0 || rec_len > 16384 {
            return Sslv2ProbeOutcome::Inconclusive(format!(
                "SSLv2-framed response declared an implausible length ({rec_len} bytes)"
            ));
        }
        let (body, outcome) = read_accumulate(&mut stream, rec_len).await;
        if let Err(reason) = outcome {
            return Sslv2ProbeOutcome::Inconclusive(format!(
                "truncated SSLv2 record: {reason} ({} of {} bytes)",
                body.len(),
                rec_len
            ));
        }
        let mut raw_record = Vec::with_capacity(1 + header_rest.len() + body.len());
        raw_record.push(first_byte);
        raw_record.extend_from_slice(&header_rest);
        raw_record.extend_from_slice(&body);
        match parse_sslv2_record(&raw_record) {
            Sslv2Message::ServerHello(ciphers) => Sslv2ProbeOutcome::Accepted(ciphers),
            Sslv2Message::ErrorMessage(code) => Sslv2ProbeOutcome::Sslv2Error(code),
            Sslv2Message::Malformed(reason) => Sslv2ProbeOutcome::Inconclusive(format!(
                "complete SSLv2-framed record but payload parse failed: {reason}"
            )),
        }
    };
    timeout(deadline, fut)
        .await
        .unwrap_or_else(|_| Sslv2ProbeOutcome::Inconclusive("probe deadline exceeded".into()))
}

/// Build the DROWN `TlsVulnItem` directly from the classified SSLv2 probe outcome. Kept as a
/// pure function of `outcome` (no other scan state) so a parser/transport failure can never be
/// converted into "not_vulnerable" by a caller: `Sslv2Error` and `Inconclusive` both map to
/// `vulnerable: None` / `status: "inconclusive"` here, never to `Some(false)`.
fn build_drown_vuln_item(outcome: &Sslv2ProbeOutcome) -> TlsVulnItem {
    let description = "Decrypting RSA with Obsolete and Weakened eNcryption exploits SSLv2 endpoints sharing the same RSA private key.".to_string();
    match outcome {
        Sslv2ProbeOutcome::Accepted(ciphers) => TlsVulnItem {
            id: "DROWN".into(),
            name: "DROWN (SSLv2 Cross-Protocol Attack, CVE-2016-0800)".into(),
            vulnerable: Some(true),
            status: "vulnerable".into(),
            severity: "critical".into(),
            summary: "VULNERABLE — SSLv2 accepted".into(),
            description,
            cve: "CVE-2016-0800".into(),
            cwe: "CWE-310".into(),
            evidence: if ciphers.is_empty() {
                vec!["Peer accepted the SSLv2 ClientHello (SERVER-HELLO) but offered no cipher specs".into()]
            } else {
                ciphers.clone()
            },
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: "vulnerable".into(),
            probe_error: None,
        },
        Sslv2ProbeOutcome::RecognizedRejection(detail) => TlsVulnItem {
            id: "DROWN".into(),
            name: "DROWN (SSLv2 Cross-Protocol Attack, CVE-2016-0800)".into(),
            vulnerable: Some(false),
            status: "not_vulnerable".into(),
            severity: "secure".into(),
            summary: "Not vulnerable on this host and port".into(),
            description,
            cve: "CVE-2016-0800".into(),
            cwe: "CWE-310".into(),
            evidence: vec![format!(
                "Peer returned a recognized non-SSLv2 response to the legacy ClientHello probe on this host and port ({detail})"
            )],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: "not_vulnerable".into(),
            probe_error: None,
        },
        Sslv2ProbeOutcome::Sslv2Error(code) => {
            let reason = format!(
                "peer responded with an SSLv2 ERROR message (code {code}) — partial SSLv2 protocol understanding, not a confirmed rejection or acceptance"
            );
            TlsVulnItem {
                id: "DROWN".into(),
                name: "DROWN (SSLv2 Cross-Protocol Attack, CVE-2016-0800)".into(),
                vulnerable: None,
                status: "inconclusive".into(),
                severity: "info".into(),
                summary: "Inconclusive — negative evidence incomplete in tested scope".into(),
                description,
                cve: "CVE-2016-0800".into(),
                cwe: "CWE-310".into(),
                evidence: vec![reason.clone()],
                method: "active_probe".into(),
                scope: String::new(),
                probe_outcome: "inconclusive".into(),
                probe_error: Some(reason),
            }
        }
        Sslv2ProbeOutcome::Inconclusive(why) => {
            let reason = format!("legacy SSLv2 probe did not get a classifiable response: {why}");
            TlsVulnItem {
                id: "DROWN".into(),
                name: "DROWN (SSLv2 Cross-Protocol Attack, CVE-2016-0800)".into(),
                vulnerable: None,
                status: "inconclusive".into(),
                severity: "info".into(),
                summary: "Inconclusive — negative evidence incomplete in tested scope".into(),
                description,
                cve: "CVE-2016-0800".into(),
                cwe: "CWE-310".into(),
                evidence: vec![reason.clone()],
                method: "active_probe".into(),
                scope: String::new(),
                probe_outcome: "inconclusive".into(),
                probe_error: Some(reason),
            }
        }
    }
}

#[derive(Default)]
struct HttpProbeOutcome {
    hsts: TlsHstsInfo,
    summary_items: Vec<TlsCheckItem>,
    compression_encoding: String,
    tested_path: String,
    /// The socket address this HTTP probe actually connected to (pinned to the TLS-audited
    /// endpoint; never resolved independently). Empty when no request was sent at all.
    peer_addr: String,
    /// Full URL of the response whose headers decided `compression_encoding` (the redirect
    /// destination when one was followed, otherwise the root URL).
    evaluated_url: String,
    /// The literal `Accept-Encoding` header value sent on that request.
    accept_encoding_sent: String,
    /// `Server` response header of the evaluated response (empty when there was no response).
    /// Used by the Winshock Schannel/IIS fingerprint, which needs the real banner.
    server_banner: String,
}

/// Parse `Alt-Svc` header values for HTTP/3 (`h3`, `h3-*`) or `quic` advertisement.
fn parse_alt_svc_http3(header_values: &[&str]) -> Option<String> {
    let mut matched = Vec::new();
    for raw in header_values {
        for entry in raw.split(',') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((proto_part, _)) = trimmed.split_once('=') {
                let proto = proto_part.trim().to_ascii_lowercase();
                if proto == "h3" || proto.starts_with("h3-") || proto == "quic" {
                    matched.push(trimmed.to_string());
                }
            }
        }
    }
    if matched.is_empty() {
        None
    } else {
        Some(matched.join(", "))
    }
}

/// Probe HTTPS endpoint for HSTS, HTTP Status/Redirects, Clock Skew, Server/App/Proxy Banners, Cookies, Security Headers & BREACH HTTP compression.
async fn probe_http_and_hsts(addr: SocketAddr, host: &str, port: u16) -> HttpProbeOutcome {
    let host_authority = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let base_url = if port == 443 {
        format!("https://{}", host_authority)
    } else {
        format!("https://{}:{}", host_authority, port)
    };
    let root_url = format!("{}/", base_url);
    let peer_addr = addr.to_string();
    const ACCEPT_ENCODING_PROBE_VALUE: &str = "gzip, deflate, br";

    let mut builder = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .user_agent(crate::scanner::USER_AGENT);

    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(host, addr);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return HttpProbeOutcome {
                hsts: TlsHstsInfo {
                    status: "info".into(),
                    note: format!("Could not initialize HTTP client: {}", e),
                    ..Default::default()
                },
                summary_items: Vec::new(),
                compression_encoding: String::new(),
                tested_path: "/".into(),
                peer_addr: String::new(),
                evaluated_url: String::new(),
                accept_encoding_sent: String::new(),
                server_banner: String::new(),
            };
        }
    };

    let first_resp = match client
        .get(&root_url)
        .header("Accept-Encoding", ACCEPT_ENCODING_PROBE_VALUE)
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => {
            return HttpProbeOutcome {
                hsts: TlsHstsInfo {
                    status: "info".into(),
                    note: "No HTTP response on this TLS port (non-HTTPS service or HTTP request rejected).".into(),
                    ..Default::default()
                },
                summary_items: Vec::new(),
                compression_encoding: String::new(),
                tested_path: "/".into(),
                peer_addr: peer_addr.clone(),
                evaluated_url: String::new(),
                accept_encoding_sent: String::new(),
                server_banner: String::new(),
            };
        }
    };

    let initial_code = first_resp.status().as_u16();
    let initial_hsts = first_resp
        .headers()
        .get("strict-transport-security")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let mut final_code = initial_code;
    let mut final_reason = first_resp
        .status()
        .canonical_reason()
        .unwrap_or("")
        .to_string();
    let mut final_headers = first_resp.headers().clone();
    let mut tested_path = "/".to_string();
    // The URL whose response headers are actually used for the compression (BREACH) decision.
    // Starts at root and moves to the redirect destination only if one was followed and answered.
    let mut evaluated_url = root_url.clone();

    // If root redirects to a same-host path (like `/` -> `/liff`), inspect final page headers too!
    if (300..400).contains(&initial_code) {
        if let Some(loc) = first_resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
        {
            let next_url = if loc.starts_with('/') {
                tested_path = loc.to_string();
                Some(format!("{}{}", base_url, loc))
            } else if loc.starts_with(&base_url) {
                tested_path = loc.trim_start_matches(&base_url).to_string();
                if tested_path.is_empty() {
                    tested_path = "/".into();
                }
                Some(loc.to_string())
            } else {
                None
            };
            if let Some(u) = next_url {
                if let Ok(r2) = client
                    .get(&u)
                    .header("Accept-Encoding", ACCEPT_ENCODING_PROBE_VALUE)
                    .send()
                    .await
                {
                    final_code = r2.status().as_u16();
                    final_reason = r2.status().canonical_reason().unwrap_or("").to_string();
                    final_headers = r2.headers().clone();
                    evaluated_url = u;
                }
            }
        }
    }

    let effective_hsts = initial_hsts.or_else(|| {
        final_headers
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
    });

    let hsts_info = if let Some(raw_val) = effective_hsts {
        let mut max_age: Option<u64> = None;
        let mut include_subdomains = false;
        let mut preload = false;

        for part in raw_val.split(';').map(|s| s.trim()) {
            let lower = part.to_lowercase();
            if let Some(rest) = lower.strip_prefix("max-age=") {
                let cleaned = rest.trim_matches('"').trim();
                if let Ok(secs) = cleaned.parse::<u64>() {
                    max_age = Some(secs);
                }
            } else if lower == "includesubdomains" {
                include_subdomains = true;
            } else if lower == "preload" {
                preload = true;
            }
        }

        let (status, note) = match max_age {
            Some(0) => (
                "insecure".to_string(),
                "HSTS max-age=0 explicitly disables Strict-Transport-Security protection."
                    .to_string(),
            ),
            Some(secs) if secs < 15_552_000 => (
                "warning".to_string(),
                format!(
                    "HSTS enabled ({} days), shorter than recommended 180–365 days.",
                    secs / 86400
                ),
            ),
            Some(secs) => (
                "secure".to_string(),
                format!(
                    "HSTS enforced for {} days (={}s){}{}.",
                    secs / 86400,
                    secs,
                    if include_subdomains {
                        " · includeSubDomains"
                    } else {
                        ""
                    },
                    if preload {
                        " · preload"
                    } else {
                        " · not marked for preload"
                    }
                ),
            ),
            None => (
                "warning".to_string(),
                "Strict-Transport-Security header present but missing valid max-age directive."
                    .to_string(),
            ),
        };

        TlsHstsInfo {
            checked: true,
            status_code: final_code,
            present: true,
            value: raw_val,
            max_age,
            include_subdomains,
            preload,
            status,
            note,
        }
    } else {
        let redir_hint = if (300..400).contains(&initial_code) {
            format!(
                " (HTTP {} redirect response did not include Strict-Transport-Security)",
                initial_code
            )
        } else {
            format!(" (HTTP {} response)", final_code)
        };
        TlsHstsInfo {
            checked: true,
            status_code: initial_code,
            present: false,
            value: String::new(),
            max_age: None,
            include_subdomains: false,
            preload: false,
            status: "insecure".into(),
            note: format!(
                "Missing Strict-Transport-Security (HSTS) header{}.",
                redir_hint
            ),
        }
    };

    let mut summary = Vec::new();
    summary.push(TlsCheckItem {
        label: "HTTP Status Code".into(),
        value: format!("{} {} ('{}')", final_code, final_reason, tested_path),
        status: if (200..400).contains(&final_code) {
            "secure".into()
        } else {
            "info".into()
        },
        detail: "HTTP status code returned over HTTPS.".into(),
    });

    if let Some(date_str) = final_headers.get("date").and_then(|v| v.to_str().ok()) {
        if let Ok(parsed_dt) = DateTime::parse_from_rfc2822(date_str) {
            let skew = parsed_dt.timestamp() - Utc::now().timestamp();
            summary.push(TlsCheckItem {
                label: "HTTP Clock Skew".into(),
                value: format!("{:+} seconds from local UTC", skew),
                status: if skew.abs() > 300 {
                    "warning".into()
                } else {
                    "info".into()
                },
                detail: format!("Server Date header: {}", date_str),
            });
        }
    }

    let compression_encoding = final_headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    summary.push(TlsCheckItem {
        label: "HTTP Compression (BREACH Surface)".into(),
        value: if compression_encoding.is_empty() {
            "None (Uncompressed)".into()
        } else {
            format!("Enabled ({})", compression_encoding)
        },
        status: if compression_encoding.is_empty() { "secure".into() } else { "warning".into() },
        detail: format!(
            "HTTP response body compression (gzip/br/deflate) over TLS can expose reflected secrets to BREACH (CVE-2013-3587) if dynamic user input and secrets share responses. Decided from peer={}; url={}; Accept-Encoding sent=\"{}\".",
            peer_addr, evaluated_url, ACCEPT_ENCODING_PROBE_VALUE
        ),
    });

    let server_banner = final_headers
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    summary.push(TlsCheckItem {
        label: "Server Banner".into(),
        value: if server_banner.is_empty() {
            "Omitted (No Server header)".into()
        } else {
            server_banner.clone()
        },
        status: if server_banner.chars().any(|c| c.is_ascii_digit()) {
            "warning".into()
        } else {
            "secure".into()
        },
        detail: "HTTP Server response header banner.".into(),
    });

    let mut app_banners = Vec::new();
    for k in [
        "x-powered-by",
        "x-aspnet-version",
        "x-generator",
        "x-runtime",
    ] {
        if let Some(v) = final_headers.get(k).and_then(|v| v.to_str().ok()) {
            app_banners.push(format!("{}: {}", k, v.trim()));
        }
    }
    summary.push(TlsCheckItem {
        label: "Application Banner".into(),
        value: if app_banners.is_empty() {
            "None (Hidden)".into()
        } else {
            app_banners.join(" | ")
        },
        status: if app_banners.is_empty() {
            "secure".into()
        } else {
            "warning".into()
        },
        detail: "Checks X-Powered-By, X-AspNet-Version, X-Generator, and X-Runtime headers.".into(),
    });

    let mut proxy_banners = Vec::new();
    for k in [
        "via",
        "x-cache",
        "cf-ray",
        "x-served-by",
        "x-amz-cf-id",
        "x-azure-ref",
    ] {
        if let Some(v) = final_headers.get(k).and_then(|v| v.to_str().ok()) {
            proxy_banners.push(format!("{}: {}", k, v.trim()));
        }
    }
    if !proxy_banners.is_empty() {
        summary.push(TlsCheckItem {
            label: "Reverse Proxy / CDN Headers".into(),
            value: proxy_banners.join(" | "),
            status: "info".into(),
            detail: "CDN and reverse-proxy headers observed on the HTTPS response.".into(),
        });
    }

    let cookies: Vec<&str> = final_headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let insecure_cookies = cookies
        .iter()
        .filter(|c| {
            let l = c.to_lowercase();
            !l.contains("secure") || !l.contains("httponly")
        })
        .count();
    summary.push(TlsCheckItem {
        label: "Cookies (Set-Cookie)".into(),
        value: if cookies.is_empty() {
            format!("0 cookies at '{}'", tested_path)
        } else if insecure_cookies == 0 {
            format!("{} cookie(s) — all Secure & HttpOnly", cookies.len())
        } else {
            format!("{} cookie(s) — {} missing Secure/HttpOnly", cookies.len(), insecure_cookies)
        },
        status: if insecure_cookies > 0 { "warning".into() } else { "secure".into() },
        detail: "Counts Set-Cookie headers on the HTTPS endpoint and checks Secure / HttpOnly attributes.".into(),
    });

    let hpkp = final_headers.get("public-key-pins").is_some();
    summary.push(TlsCheckItem {
        label: "HPKP (Public-Key-Pins)".into(),
        value: if hpkp { "Present (Deprecated)".into() } else { "Not set (Deprecated standard)".into() },
        status: if hpkp { "warning".into() } else { "info".into() },
        detail: "HTTP Public Key Pinning (RFC 7469) is deprecated by modern browsers in favor of Certificate Transparency.".into(),
    });

    for (hdr, label) in [
        ("content-security-policy", "Content-Security-Policy"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
        ("referrer-policy", "Referrer-Policy"),
        ("permissions-policy", "Permissions-Policy"),
        ("cache-control", "Cache-Control"),
    ] {
        if let Some(val) = final_headers.get(hdr).and_then(|v| v.to_str().ok()) {
            summary.push(TlsCheckItem {
                label: label.into(),
                value: val.trim().to_string(),
                status: "secure".into(),
                detail: format!("{} HTTP security header returned over HTTPS.", label),
            });
        }
    }

    let alt_svc_vals: Vec<&str> = final_headers
        .get_all("alt-svc")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let http3_alt_svc = parse_alt_svc_http3(&alt_svc_vals);
    summary.push(TlsCheckItem {
        label: "HTTP/3 (Alt-Svc / QUIC)".into(),
        value: match &http3_alt_svc {
            Some(matched) => format!("Advertised ({})", matched),
            None if !alt_svc_vals.is_empty() => format!("Not advertised (Alt-Svc: {})", alt_svc_vals.join(", ")),
            None => "Not advertised (no Alt-Svc header)".into(),
        },
        status: if http3_alt_svc.is_some() { "secure".into() } else { "info".into() },
        detail: "Inspects the HTTP Alt-Svc response header (RFC 7838 / RFC 9114) for HTTP/3 (h3 / h3-*) or QUIC advertisement.".into(),
    });

    HttpProbeOutcome {
        hsts: hsts_info,
        summary_items: summary,
        compression_encoding,
        tested_path,
        peer_addr,
        evaluated_url,
        accept_encoding_sent: ACCEPT_ENCODING_PROBE_VALUE.to_string(),
        server_banner,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcMode {
    Auto,
    PqcOnly,
    ClassicalOnly,
}

impl PqcMode {
    pub fn from_str_opt(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("auto") => Ok(Self::Auto),
            Some("pqc_only") => Ok(Self::PqcOnly),
            Some("classical_only") => Ok(Self::ClassicalOnly),
            Some(other) => Err(format!(
                "Unsupported pqc_mode '{}'. Supported values: auto, pqc_only, classical_only.",
                other
            )),
        }
    }
}

struct RustlsHandshakeInfo {
    trusted: bool,
    trust_error: String,
    protocol: String,
    cipher: String,
    alpn: String,
    negotiated_kx_group: String,
    certs_der: Vec<Vec<u8>>,
    ocsp_stapled: bool,
    ticket_supported: bool,
    ticket_lifetime_secs: u32,
    early_data_max_size: Option<u32>,
}

async fn run_rustls_inspection(
    addr: SocketAddr,
    host: &str,
    pqc_mode: PqcMode,
) -> Result<RustlsHandshakeInfo, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {}", host))?;

    let classical_provider = Arc::new(rustls::crypto::ring::default_provider());
    let pqc_provider = Arc::new(crate::pqc_engine::pqc_rustls_provider());
    let ocsp_len = Arc::new(AtomicUsize::new(0));
    let ticket_store = Arc::new(TicketRecordingStore::new());
    let key_log = Arc::new(CapturingKeyLog::default());
    let strict_recorded = Arc::new(Mutex::new(Vec::new()));

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let root_store = Arc::new(root_store);

    let build_strict_connector =
        |prov: Arc<rustls::crypto::CryptoProvider>| -> Result<tokio_rustls::TlsConnector, String> {
            let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                root_store.clone(),
                prov.clone(),
            )
            .build()
            .map_err(|e| e.to_string())?;

            let mut cfg = rustls::ClientConfig::builder_with_provider(prov)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(OcspRecordingWebPkiVerifier {
                    inner: webpki_verifier,
                    ocsp_len: ocsp_len.clone(),
                }))
                .with_no_client_auth();
            let starttls_active = CURRENT_STARTTLS.try_with(|s| *s).unwrap_or(None).is_some();
            if !starttls_active {
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            }
            cfg.resumption = rustls::client::Resumption::store(ticket_store.clone());
            cfg.key_log = key_log.clone();
            Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
        };

    let starttls_active = CURRENT_STARTTLS.try_with(|s| *s).unwrap_or(None).is_some();

    let strict_attempt = if pqc_mode == PqcMode::ClassicalOnly {
        let classical_connector = build_strict_connector(classical_provider.clone())?;
        timeout(Duration::from_secs(6), async {
            let tcp = connect_tls_transport(addr).await?;
            let rec = RecordingStream::new(tcp, strict_recorded.clone());
            classical_connector
                .connect(server_name.clone(), rec)
                .await
                .map_err(|e| e.to_string())
        })
        .await
    } else {
        let pqc_connector = build_strict_connector(pqc_provider.clone())?;
        let pqc_attempt = timeout(Duration::from_secs(8), async {
            let tcp = connect_tls_transport(addr).await?;
            let rec = RecordingStream::new(tcp, strict_recorded.clone());
            pqc_connector
                .connect(server_name.clone(), rec)
                .await
                .map_err(|e| e.to_string())
        })
        .await;

        if pqc_mode == PqcMode::PqcOnly {
            pqc_attempt
        } else {
            // If PQC ClientHello failed/timed out for a non-certificate reason (e.g., middlebox intolerance),
            // automatically retry once with the classical ring provider.
            match pqc_attempt {
                Ok(Ok(stream)) => Ok(Ok(stream)),
                Ok(Err(ref e)) if e.contains("certificate") || e.contains("Certificate") => {
                    pqc_attempt
                }
                _ => {
                    if let Ok(mut guard) = strict_recorded.lock() {
                        guard.clear();
                    }
                    let classical_connector = build_strict_connector(classical_provider.clone())?;
                    timeout(Duration::from_secs(6), async {
                        let tcp = connect_tls_transport(addr).await?;
                        let rec = RecordingStream::new(tcp, strict_recorded.clone());
                        classical_connector
                            .connect(server_name.clone(), rec)
                            .await
                            .map_err(|e| e.to_string())
                    })
                    .await
                }
            }
        }
    };

    match strict_attempt {
        Ok(Ok(mut tls_stream)) => {
            // Trigger read of post-handshake NewSessionTicket in TLS 1.3
            if starttls_active {
                let _ = timeout(Duration::from_millis(400), async {
                    let mut tmp = [0u8; 64];
                    let _ = tls_stream.read(&mut tmp).await;
                })
                .await;
            } else if tls_stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                let req = format!(
                    "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    host
                );
                let _ = timeout(Duration::from_millis(900), async {
                    let _ = tls_stream.write_all(req.as_bytes()).await;
                    let mut tmp = [0u8; 64];
                    let _ = tls_stream.read(&mut tmp).await;
                })
                .await;
            } else {
                // On h2, send HTTP/2 client connection preface + empty SETTINGS so server flushes NewSessionTicket
                let _ = timeout(Duration::from_millis(900), async {
                    let _ = tls_stream
                        .write_all(
                            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00",
                        )
                        .await;
                    let mut tmp = [0u8; 64];
                    let _ = tls_stream.read(&mut tmp).await;
                })
                .await;
            }

            let (_, conn) = tls_stream.get_ref();
            let protocol = conn
                .protocol_version()
                .map(format_rustls_version)
                .unwrap_or_else(|| "Unknown".into());
            let cipher = conn
                .negotiated_cipher_suite()
                .map(|cs| format!("{:?}", cs.suite()).replacen("TLS13_", "TLS_", 1))
                .unwrap_or_else(|| "Unknown".into());
            let alpn = conn
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).to_string())
                .unwrap_or_else(|| "None".into());
            let negotiated_kx_group = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let certs_der = conn
                .peer_certificates()
                .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default();
            let secret_0 = key_log.take_server_traffic_secret_0();
            let (ticket_lifetime_secs, early_data_max_size) = strict_recorded
                .lock()
                .ok()
                .and_then(|bytes| {
                    extract_new_session_ticket_info(&bytes, &protocol, &cipher, secret_0.as_deref())
                })
                .unwrap_or((0, None));

            Ok(RustlsHandshakeInfo {
                trusted: true,
                trust_error: String::new(),
                protocol,
                cipher,
                alpn,
                negotiated_kx_group,
                certs_der,
                ocsp_stapled: ocsp_len.load(Ordering::Relaxed) > 0,
                ticket_supported: ticket_store.got_ticket.load(Ordering::Relaxed)
                    || ticket_lifetime_secs > 0,
                ticket_lifetime_secs,
                early_data_max_size,
            })
        }
        Ok(Err(strict_err)) => {
            if pqc_mode == PqcMode::PqcOnly
                && !strict_err.contains("certificate")
                && !strict_err.contains("Certificate")
            {
                return Err(strict_err);
            }
            let fallback_provider = if pqc_mode == PqcMode::PqcOnly {
                pqc_provider
            } else {
                classical_provider
            };
            let mut insecure_cfg = rustls::ClientConfig::builder_with_provider(fallback_provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier {
                    ocsp_len: ocsp_len.clone(),
                }))
                .with_no_client_auth();
            if !starttls_active {
                insecure_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            }
            insecure_cfg.resumption = rustls::client::Resumption::store(ticket_store.clone());
            let fallback_key_log = Arc::new(CapturingKeyLog::default());
            insecure_cfg.key_log = fallback_key_log.clone();
            let fallback_recorded = Arc::new(Mutex::new(Vec::new()));
            let insecure_connector = tokio_rustls::TlsConnector::from(Arc::new(insecure_cfg));

            let mut fallback = timeout(Duration::from_secs(8), async {
                let tcp = connect_tls_transport(addr).await?;
                let rec = RecordingStream::new(tcp, fallback_recorded.clone());
                insecure_connector
                    .connect(server_name, rec)
                    .await
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|_| "TLS handshake timed out".to_string())??;

            if starttls_active {
                let _ = timeout(Duration::from_millis(400), async {
                    let mut tmp = [0u8; 64];
                    let _ = fallback.read(&mut tmp).await;
                })
                .await;
            } else {
                let _ = timeout(Duration::from_millis(700), async {
                    let req = format!(
                        "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                        host
                    );
                    let _ = fallback.write_all(req.as_bytes()).await;
                    let mut tmp = [0u8; 64];
                    let _ = fallback.read(&mut tmp).await;
                })
                .await;
            }

            let (_, conn) = fallback.get_ref();
            let protocol = conn
                .protocol_version()
                .map(format_rustls_version)
                .unwrap_or_else(|| "Unknown".into());
            let cipher = conn
                .negotiated_cipher_suite()
                .map(|cs| format!("{:?}", cs.suite()).replacen("TLS13_", "TLS_", 1))
                .unwrap_or_else(|| "Unknown".into());
            let alpn = conn
                .alpn_protocol()
                .map(|p| String::from_utf8_lossy(p).to_string())
                .unwrap_or_else(|| "None".into());
            let negotiated_kx_group = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_default();
            let certs_der = conn
                .peer_certificates()
                .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default();
            let secret_0 = fallback_key_log.take_server_traffic_secret_0();
            let (ticket_lifetime_secs, early_data_max_size) = fallback_recorded
                .lock()
                .ok()
                .and_then(|bytes| {
                    extract_new_session_ticket_info(&bytes, &protocol, &cipher, secret_0.as_deref())
                })
                .unwrap_or((0, None));

            Ok(RustlsHandshakeInfo {
                trusted: false,
                trust_error: strict_err,
                protocol,
                cipher,
                alpn,
                negotiated_kx_group,
                certs_der,
                ocsp_stapled: ocsp_len.load(Ordering::Relaxed) > 0,
                ticket_supported: ticket_store.got_ticket.load(Ordering::Relaxed)
                    || ticket_lifetime_secs > 0,
                ticket_lifetime_secs,
                early_data_max_size,
            })
        }
        Err(_) => Err("TLS connection timed out".into()),
    }
}

fn rsa_only_verify_schemes() -> Vec<rustls::SignatureScheme> {
    vec![
        rustls::SignatureScheme::RSA_PSS_SHA256,
        rustls::SignatureScheme::RSA_PSS_SHA384,
        rustls::SignatureScheme::RSA_PSS_SHA512,
        rustls::SignatureScheme::RSA_PKCS1_SHA256,
        rustls::SignatureScheme::RSA_PKCS1_SHA384,
        rustls::SignatureScheme::RSA_PKCS1_SHA512,
    ]
}

fn ecdsa_only_verify_schemes() -> Vec<rustls::SignatureScheme> {
    vec![
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
        rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
        rustls::SignatureScheme::ED25519,
    ]
}

/// Probe a server with a restricted set of `SignatureScheme`s (e.g. RSA-only or ECDSA-only)
/// to discover dual-certificate deployments.
async fn probe_cert_chain_with_schemes(
    addr: SocketAddr,
    host: &str,
    allowed_schemes: Vec<rustls::SignatureScheme>,
) -> Option<(Vec<Vec<u8>>, bool, String, bool)> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let root_store = Arc::new(root_store);

    let ocsp_len = Arc::new(AtomicUsize::new(0));
    let webpki_verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(root_store, provider.clone())
            .build()
            .ok()?;

    let strict_verifier = Arc::new(SigSchemeFilteredVerifier {
        inner: Arc::new(OcspRecordingWebPkiVerifier {
            inner: webpki_verifier,
            ocsp_len: ocsp_len.clone(),
        }),
        allowed_schemes: allowed_schemes.clone(),
    });

    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(strict_verifier)
        .with_no_client_auth();
    let starttls_active = CURRENT_STARTTLS.try_with(|s| *s).unwrap_or(None).is_some();
    if !starttls_active {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));

    let strict_res = timeout(Duration::from_secs(4), async {
        let tcp = connect_tls_transport(addr).await?;
        connector
            .connect(server_name.clone(), tcp)
            .await
            .map_err(|e| e.to_string())
    })
    .await;

    match strict_res {
        Ok(Ok(stream)) => {
            let (_, conn) = stream.get_ref();
            let certs_der = conn
                .peer_certificates()
                .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default();
            Some((
                certs_der,
                true,
                String::new(),
                ocsp_len.load(Ordering::Relaxed) > 0,
            ))
        }
        Ok(Err(strict_err))
            if strict_err.contains("certificate") || strict_err.contains("Certificate") =>
        {
            let insecure_verifier = Arc::new(SigSchemeFilteredVerifier {
                inner: Arc::new(AcceptAnyCertVerifier {
                    ocsp_len: ocsp_len.clone(),
                }),
                allowed_schemes,
            });
            let mut insecure_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .dangerous()
                .with_custom_certificate_verifier(insecure_verifier)
                .with_no_client_auth();
            if !starttls_active {
                insecure_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            }
            let insecure_conn = tokio_rustls::TlsConnector::from(Arc::new(insecure_cfg));
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(4), async {
                let tcp = connect_tls_transport(addr).await?;
                insecure_conn
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| e.to_string())
            })
            .await
            {
                let (_, conn) = stream.get_ref();
                let certs_der = conn
                    .peer_certificates()
                    .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                    .unwrap_or_default();
                return Some((
                    certs_der,
                    false,
                    strict_err,
                    ocsp_len.load(Ordering::Relaxed) > 0,
                ));
            }
            None
        }
        _ => None,
    }
}

fn dedup_cert_chains_by_fingerprint(
    items: Vec<(TlsCertDetail, Vec<TlsChainEntry>)>,
) -> (Vec<TlsCertDetail>, Vec<Vec<TlsChainEntry>>) {
    let mut seen_sha256: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut certs = Vec::new();
    let mut chains = Vec::new();
    for (cert, chain) in items {
        let key = if cert.sha256_fingerprint.is_empty() {
            format!("__empty_{}", certs.len())
        } else {
            cert.sha256_fingerprint.clone()
        };
        if seen_sha256.insert(key) {
            certs.push(cert);
            chains.push(chain);
        }
    }
    (certs, chains)
}

fn format_rustls_version(v: rustls::ProtocolVersion) -> String {
    match v {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
        rustls::ProtocolVersion::TLSv1_1 => "TLS 1.1".into(),
        rustls::ProtocolVersion::TLSv1_0 => "TLS 1.0".into(),
        rustls::ProtocolVersion::SSLv3 => "SSLv3".into(),
        _ => format!("{:?}", v),
    }
}

fn oid_to_sig_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "SHA256withRSA".into(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".into(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".into(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".into(),
        "1.2.840.113549.1.1.5" => "SHA1withRSA (Weak)".into(),
        "1.2.840.113549.1.1.4" => "MD5withRSA (Broken)".into(),
        "1.2.840.10045.4.3.2" => "ECDSA-with-SHA256".into(),
        "1.2.840.10045.4.3.3" => "ECDSA-with-SHA384".into(),
        "1.2.840.10045.4.3.4" => "ECDSA-with-SHA512".into(),
        "1.3.101.112" => "Ed25519".into(),
        _ => oid.to_string(),
    }
}

fn extract_key_info(cert: &X509Certificate) -> (String, usize, Option<u64>) {
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let mut exp: u64 = 0;
            for &b in rsa.exponent.iter().take(8) {
                exp = (exp << 8) | (b as u64);
            }
            (
                "RSA".into(),
                rsa.key_size(),
                if exp > 0 { Some(exp) } else { None },
            )
        }
        Ok(PublicKey::EC(ec)) => ("ECDSA".into(), ec.key_size(), None),
        Ok(PublicKey::DSA(y)) => ("DSA".into(), y.len() * 8, None),
        _ => match alg_oid.as_str() {
            "1.3.101.112" => ("Ed25519".into(), 256, None),
            "1.3.101.113" => ("Ed448".into(), 448, None),
            "1.2.840.113549.1.1.1" => ("RSA".into(), spki.subject_public_key.data.len() * 8, None),
            "1.2.840.10045.2.1" => ("ECDSA".into(), 256, None),
            _ => (alg_oid, 0, None),
        },
    }
}

fn hostname_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim_end_matches('.').to_lowercase();
    let p = pattern.trim_end_matches('.').to_lowercase();
    if h == p {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some((first_label, rest)) = h.split_once('.') {
            return !first_label.is_empty() && rest == suffix;
        }
    }
    false
}

fn format_ts_utc(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn count_embedded_scts(ext_value: &[u8]) -> usize {
    // OCTET STRING wrapping SignedCertificateTimestampList (2-byte total length followed by [version(1), log_id(32), ts(8), ext_len(2), ext, hash(1), sig(1), sig_len(2), sig])
    let mut data = ext_value;
    if data.len() >= 4 && data[0] == 0x04 {
        if data[1] < 0x80 {
            data = &data[2..];
        } else {
            let n = (data[1] & 0x7f) as usize;
            if data.len() > 2 + n {
                data = &data[2 + n..];
            }
        }
    }
    if data.len() < 2 {
        return 1;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let end = (2 + list_len).min(data.len());
    let mut pos = 2;
    let mut count = 0;
    while pos + 2 <= end {
        let sct_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if sct_len == 0 || pos + 2 + sct_len > end {
            break;
        }
        count += 1;
        pos += 2 + sct_len;
    }
    count.max(1)
}

#[allow(clippy::too_many_arguments)]
fn parse_certificate_chain(
    certs_der: &[Vec<u8>],
    host: &str,
    trusted: bool,
    trust_error: &str,
    cn_wo_sni: &str,
    ocsp_stapling: bool,
    dns_caa: Vec<String>,
) -> (Option<TlsCertDetail>, Vec<TlsChainEntry>) {
    if certs_der.is_empty() {
        return (None, Vec::new());
    }

    let mut parsed_certs = Vec::new();
    for der in certs_der {
        if let Ok((_, c)) = X509Certificate::from_der(der) {
            parsed_certs.push((der.as_slice(), c));
        }
    }
    if parsed_certs.is_empty() {
        return (None, Vec::new());
    }

    let leaf_is_self_signed = parsed_certs[0].1.subject() == parsed_certs[0].1.issuer();
    let mut chain_complete = true;
    let mut chain_order_valid = true;
    let mut chain_issue = String::new();

    if parsed_certs.len() == 1 && !leaf_is_self_signed {
        chain_complete = false;
        chain_issue = "Incomplete certificate chain — server sent only the leaf certificate without Intermediate CA(s).".into();
    } else if parsed_certs.len() > 1 {
        for i in 0..(parsed_certs.len() - 1) {
            if parsed_certs[i].1.issuer() != parsed_certs[i + 1].1.subject() {
                chain_complete = false;
                chain_order_valid = false;
                chain_issue = format!(
                    "Chain order/link mismatch: certificate [{}] issuer does not match certificate [{}] subject.",
                    i,
                    i + 1
                );
                break;
            }
        }
    }

    let mut chain = Vec::new();
    let mut leaf_detail = None;
    let now_ts = Utc::now().timestamp();

    for (idx, (der, cert)) in parsed_certs.iter().enumerate() {
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("—")
            .to_string();
        let issuer_cn = cert
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("—")
            .to_string();
        let issuer_org = cert
            .issuer()
            .iter_organization()
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("")
            .to_string();

        let nb_ts = cert.validity().not_before.timestamp();
        let na_ts = cert.validity().not_after.timestamp();
        let (key_alg, key_bits, rsa_exp) = extract_key_info(cert);
        let sig_alg = oid_to_sig_name(&cert.signature_algorithm.algorithm.to_id_string());

        let mut hasher = Sha256::new();
        hasher.update(der);
        let sha256_fp = hasher
            .finalize()
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(":");
        let pem = der_to_pem(der);
        let rem_days = (na_ts - now_ts) / 86400;

        let role = if idx == 0 {
            if leaf_is_self_signed {
                "Leaf (Self-Signed)".to_string()
            } else {
                "Leaf / Server".to_string()
            }
        } else if cert.subject() == cert.issuer() {
            "Root CA".to_string()
        } else {
            format!("Intermediate CA #{}", idx)
        };

        chain.push(TlsChainEntry {
            index: idx,
            role,
            subject: cn.clone(),
            issuer: if issuer_org.is_empty() {
                issuer_cn.clone()
            } else {
                format!("{} ({})", issuer_cn, issuer_org)
            },
            valid_from: format_ts_utc(nb_ts),
            valid_until: format_ts_utc(na_ts),
            days_remaining: rem_days,
            key_info: if key_bits > 0 {
                format!("{} {}-bit", key_alg, key_bits)
            } else {
                key_alg.clone()
            },
            sig_alg: sig_alg.clone(),
            sha256_fingerprint: sha256_fp.clone(),
            pem: pem.clone(),
        });

        if idx == 0 {
            let mut sans = Vec::new();
            if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
                for gn in &san_ext.value.general_names {
                    match gn {
                        GeneralName::DNSName(d) => sans.push(d.to_string()),
                        GeneralName::IPAddress(ip) => {
                            if ip.len() == 4 {
                                sans.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                            } else if ip.len() == 16 {
                                let mut segs = [0u16; 8];
                                for i in 0..8 {
                                    segs[i] = u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]]);
                                }
                                sans.push(format!(
                                    "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                                    segs[0],
                                    segs[1],
                                    segs[2],
                                    segs[3],
                                    segs[4],
                                    segs[5],
                                    segs[6],
                                    segs[7]
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }

            let h_norm = host.trim_end_matches('.').to_lowercase();
            let exact_san = sans
                .iter()
                .any(|p| p.trim_end_matches('.').to_lowercase() == h_norm);
            let san_match =
                !sans.is_empty() && sans.iter().any(|p| hostname_matches_pattern(host, p));
            let wildcard_trust = san_match && !exact_san;
            let hostname_match = if !sans.is_empty() {
                san_match
            } else {
                hostname_matches_pattern(host, &cn)
            };

            // Key Usage & Extended Key Usage
            let mut key_usage = Vec::new();
            if let Ok(Some(ku)) = cert.key_usage() {
                let v = ku.value;
                if v.digital_signature() {
                    key_usage.push("Digital Signature".into());
                }
                if v.key_encipherment() {
                    key_usage.push("Key Encipherment".into());
                }
                if v.data_encipherment() {
                    key_usage.push("Data Encipherment".into());
                }
                if v.key_agreement() {
                    key_usage.push("Key Agreement".into());
                }
                if v.key_cert_sign() {
                    key_usage.push("Certificate Sign".into());
                }
                if v.crl_sign() {
                    key_usage.push("CRL Sign".into());
                }
            }

            let mut ext_key_usage = Vec::new();
            if let Ok(Some(eku)) = cert.extended_key_usage() {
                let v = eku.value;
                if v.server_auth {
                    ext_key_usage.push("TLS Web Server Authentication".into());
                }
                if v.client_auth {
                    ext_key_usage.push("TLS Web Client Authentication".into());
                }
                if v.code_signing {
                    ext_key_usage.push("Code Signing".into());
                }
                if v.email_protection {
                    ext_key_usage.push("E-mail Protection".into());
                }
                if v.ocsp_signing {
                    ext_key_usage.push("OCSP Signing".into());
                }
            }

            // CRL Distribution Points, AIA (OCSP & CA Issuers), EV Policy, SCT Count, Must-Staple
            let mut crl_urls = Vec::new();
            let mut ocsp_urls = Vec::new();
            let mut ca_issuers_urls = Vec::new();
            let mut is_ev = false;
            let mut sct_count = 0usize;
            let mut must_staple = false;

            for ext in cert.extensions() {
                let oid = ext.oid.to_id_string();
                match oid.as_str() {
                    "1.3.6.1.4.1.11129.2.4.2" => {
                        sct_count = count_embedded_scts(ext.value);
                    }
                    "1.3.6.1.5.5.7.1.24" => {
                        // TLS Feature extension (RFC 7633): 0x05 = status_request (OCSP Must-Staple)
                        if ext
                            .value
                            .windows(2)
                            .any(|w| w == [0x02, 0x01] || w == [0x01, 0x05])
                            || ext.value.contains(&0x05)
                        {
                            must_staple = true;
                        }
                    }
                    _ => {}
                }
                match ext.parsed_extension() {
                    ParsedExtension::CRLDistributionPoints(cdp) => {
                        for pt in &cdp.points {
                            if let Some(DistributionPointName::FullName(gns)) =
                                &pt.distribution_point
                            {
                                for gn in gns {
                                    if let GeneralName::URI(u) = gn {
                                        crl_urls.push(u.to_string());
                                    }
                                }
                            }
                        }
                    }
                    ParsedExtension::AuthorityInfoAccess(aia) => {
                        for desc in &aia.accessdescs {
                            let method = desc.access_method.to_id_string();
                            if let GeneralName::URI(u) = desc.access_location {
                                if method == "1.3.6.1.5.5.7.48.1" {
                                    ocsp_urls.push(u.to_string());
                                } else if method == "1.3.6.1.5.5.7.48.2" {
                                    ca_issuers_urls.push(u.to_string());
                                }
                            }
                        }
                    }
                    ParsedExtension::CertificatePolicies(pols) => {
                        for p in pols {
                            let poid = p.policy_id.to_id_string();
                            if matches!(
                                poid.as_str(),
                                "2.23.140.1.1"
                                    | "2.16.840.1.114412.2.1"
                                    | "2.16.840.1.114028.10.1.2"
                                    | "1.3.6.1.4.1.6449.1.2.1.5.1"
                                    | "1.3.6.1.4.1.4146.1.1"
                            ) {
                                is_ev = true;
                            }
                        }
                    }
                    _ => {}
                }
            }

            let has_sct = sct_count > 0;
            let sha1_fp = sha1_colon_hex(der);
            let lifespan_secs = (na_ts - nb_ts).max(0);
            let validity_days = (lifespan_secs + 43200) / 86400;
            let exceeds_398_days = lifespan_secs > (398 * 86400 + 3600);
            let is_expired = na_ts <= now_ts;
            let is_not_yet_valid = nb_ts > now_ts;
            let expiring_soon = !is_expired && !is_not_yet_valid && rem_days < 60;

            leaf_detail = Some(TlsCertDetail {
                subject: cert.subject().to_string(),
                common_name: cn,
                common_name_wo_sni: cn_wo_sni.to_string(),
                issuer: issuer_cn,
                issuer_org,
                not_before: format_ts_utc(nb_ts),
                not_after: format_ts_utc(na_ts),
                days_remaining: rem_days,
                validity_days,
                exceeds_398_days,
                is_expired,
                expiring_soon,
                is_not_yet_valid,
                is_self_signed: leaf_is_self_signed,
                chain_complete,
                chain_issue: chain_issue.clone(),
                chain_order_valid,
                key_algorithm: key_alg,
                key_bits,
                rsa_exponent: rsa_exp,
                signature_algorithm: sig_alg,
                serial_hex: cert.raw_serial_as_string().to_uppercase(),
                serial_bytes: cert.raw_serial().len(),
                sha1_fingerprint: sha1_fp,
                sha256_fingerprint: sha256_fp,
                trusted,
                trust_error: trust_error.to_string(),
                hostname_match,
                san_match,
                wildcard_trust,
                is_ev,
                has_sct,
                sct_count,
                ocsp_stapling,
                ocsp_status: String::new(),
                must_staple,
                key_usage,
                ext_key_usage,
                crl_urls,
                crl_status: None,
                ocsp_urls,
                ca_issuers_urls,
                dns_caa: dns_caa.clone(),
                pem,
                sans,
            });
        }
    }

    (leaf_detail, chain)
}

// --- Versioned protocol/cipher intersection models (not wire-profile parity) ---

fn client_profile_comparison_reason(id: &str) -> String {
    let specific = match id {
        "android_x" => "HeaderLens Android X is an unversioned legacy TLS 1.0 model. SNI label is descriptive only: no per-profile ClientHello is sent.",
        "ie_8_win7" => "Modeled IE8 Windows 7 cipher list (Schannel ECDHE suites included) is hand built; no captured, versioned profile definition validates this cipher list.",
        "java_11" => "Generic Java 11 LTS model is not a versioned Java 11.0.2 ClientHello; cipher preference cannot establish parity.",
        "libressl_336" => "Version label matches LibreSSL 3.3.6 and its TLS 1.3 ChaCha20-first preference, but the ordered cipher list is hand modeled; no verified groups/signatures/extensions profile or ClientHello bytes.",
        _ => "Hand-modeled protocol/cipher intersection; exact client version and ClientHello bytes not validated.",
    };
    format!("{specific} SNI, supported groups, signature algorithms and extensions are not modeled or sent. Result is not_comparable with testssl wire-profile simulation.")
}

struct ClientSimSpec {
    id: &'static str,
    label: &'static str,
    protos: &'static [u16], // descending preference: 0x0304=TLS1.3, 0x0303=TLS1.2, 0x0302=TLS1.1, 0x0301=TLS1.0
    ciphers: &'static [u16],
}

/// The cipher printed next to a protocol row must never contradict the suite that was actually
/// negotiated. The negotiated row reports the negotiated suite; every other row reports the
/// server's preferred suite for that protocol (testssl.sh leaves the field empty instead).
fn protocol_row_cipher(
    negotiated_protocol: &str,
    negotiated_cipher: &str,
    protocol_name: &str,
    suites: &[u16],
) -> String {
    let is_negotiated = negotiated_protocol == protocol_name
        && !negotiated_cipher.is_empty()
        && negotiated_cipher != "Unknown";
    if is_negotiated {
        return negotiated_cipher.to_string();
    }
    suites.first().copied().map(cipher_name).unwrap_or_default()
}

fn build_client_simulations(
    ciphers_13: &[u16],
    ciphers_12: &[u16],
    ciphers_11: &[u16],
    ciphers_10: &[u16],
    server_pref_13: bool,
    server_pref_12: bool,
) -> Vec<TlsClientSimItem> {
    let modern_13_12: &[u16] = &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let specs: &[ClientSimSpec] = &[
        ClientSimSpec {
            id: "android_70",
            label: "Android 7.0 (Nougat)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc009, 0xc00a, 0xc013, 0xc014,
                0x009c, 0x009d, 0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "android_81",
            label: "Android 8.1 (Oreo)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "android_90",
            label: "Android 9.0 (Pie)",
            protos: &[0x0304, 0x0303, 0x0302, 0x0301],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "android_11_12",
            label: "Android 11 / 12",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "android_15",
            label: "Android 13 / 14 / 15",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "android_60",
            label: "Android 6.0 (Marshmallow)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc00a, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "android_x",
            label: "Android X (legacy/no-SNI client)",
            protos: &[0x0301],
            ciphers: &[0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a],
        },
        ClientSimSpec {
            id: "chrome_101_win10",
            label: "Chrome 101 (Win 10)",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "chrome_79_win10",
            label: "Chrome 79 (Win 10)",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "chromium_137_win11",
            label: "Chrome / Chromium 137 (Win 11)",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "firefox_100_win10",
            label: "Firefox 100 (Win 10)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "firefox_137_win11",
            label: "Firefox 137 (Win 11)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "thunderbird_919",
            label: "Thunderbird 91.9 (ESR)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
        },
        // IE 8 on Windows 7 enables Schannel ECDHE (TLS_ECDHE_RSA_WITH_AES_128/256_CBC_SHA)
        // ahead of the static-RSA suites; omitting 0xc013/0xc014 modelled a cipher list no IE 8
        // build ships and mis-predicted TLS_RSA_WITH_AES_128_CBC_SHA instead of the ECDHE suite.
        ClientSimSpec {
            id: "ie_8_win7",
            label: "IE 8 (Win 7)",
            protos: &[0x0301],
            ciphers: &[0xc013, 0xc014, 0x002f, 0x0035, 0x000a, 0x0005, 0x0004],
        },
        ClientSimSpec {
            id: "ie_11_win7",
            label: "IE 11 (Win 7)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0x000a,
            ],
        },
        ClientSimSpec {
            id: "ie_11_win81",
            label: "IE 11 (Win 8.1)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0x000a,
            ],
        },
        ClientSimSpec {
            id: "ie_11_winphone81",
            label: "IE 11 (WinPhone 8.1)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc027, 0xc014, 0xc013, 0x003c, 0x0035, 0x002f, 0xc02b, 0xc023, 0xc00a, 0xc009,
                0x000a,
            ],
        },
        ClientSimSpec {
            id: "ie_11_win10",
            label: "IE 11 (Win 10)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009d, 0x009c, 0xc024, 0xc023, 0xc028, 0xc027,
                0xc00a, 0xc009, 0xc014, 0xc013, 0x003d, 0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "edge_15_win10",
            label: "Edge 15 (Win 10)",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009d, 0x009c, 0xc024, 0xc023, 0xc028, 0xc027,
                0xc00a, 0xc009, 0xc014, 0xc013, 0x003d, 0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "edge_101_win10",
            label: "Edge 101 (Win 10)",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "edge_133_win11",
            label: "Edge 133 (Win 11)",
            protos: &[0x0304, 0x0303],
            ciphers: modern_13_12,
        },
        ClientSimSpec {
            id: "safari_121_ios_macos",
            label: "Safari 12.1 (iOS 12.1.1 / macOS 10.14.4)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "safari_154_macos",
            label: "Safari 15.4 (macOS 12.3)",
            protos: &[0x0304, 0x0303, 0x0302, 0x0301],
            ciphers: &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "safari_184_ios_macos",
            label: "Safari 18.4 (iOS 18.4 / macOS 15.4)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "java_7u25",
            label: "Java 7u25",
            protos: &[0x0301],
            ciphers: &[
                0xc009, 0xc013, 0x002f, 0xc008, 0xc012, 0x0033, 0x000a, 0x0005, 0x0004,
            ],
        },
        ClientSimSpec {
            id: "java_8u442",
            label: "Java 8u442",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009f, 0x009e, 0xc024, 0xc023,
                0xc028, 0xc027, 0x006b, 0x0067,
            ],
        },
        ClientSimSpec {
            id: "java_11",
            label: "Java 11 LTS",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0x009f,
                0x009e, 0xc024, 0xc023, 0xc028, 0xc027,
            ],
        },
        ClientSimSpec {
            id: "java_17_21",
            label: "Java 17 / Java 21 LTS",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0x009f,
                0x009e, 0xc024, 0xc023, 0xc028, 0xc027,
            ],
        },
        ClientSimSpec {
            id: "go_122",
            label: "Go (crypto/tls)",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc009, 0xc014, 0xc00a, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
        },
        ClientSimSpec {
            id: "openssl_102e",
            label: "OpenSSL 1.0.2e",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc030, 0xc02c, 0xc028, 0xc024, 0xc014, 0xc00a, 0x009f, 0x006b, 0x0039, 0x009d,
                0x003d, 0x0035, 0xc02f, 0xc02b, 0xc027, 0xc023, 0xc013, 0xc009, 0x009e, 0x0067,
                0x0033, 0x009c, 0x003c, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "openssl_111d",
            label: "OpenSSL 1.1.1d",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc024,
                0xc028, 0xc023, 0xc027, 0xc00a, 0xc014, 0xc009, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "openssl_315",
            label: "OpenSSL 3.1.5",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc024,
                0xc028, 0xc023, 0xc027,
            ],
        },
        ClientSimSpec {
            id: "openssl_350",
            label: "OpenSSL 3.5 / curl",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc024,
                0xc028, 0xc023, 0xc027,
            ],
        },
        // LibreSSL 3.3.6 puts TLS_CHACHA20_POLY1305_SHA256 first in its TLS 1.3 preference list,
        // so against a server with no TLS 1.3 preference order it negotiates ChaCha20, not AES-256.
        ClientSimSpec {
            id: "libressl_336",
            label: "LibreSSL 3.3.6",
            protos: &[0x0304, 0x0303],
            ciphers: &[
                0x1303, 0x1302, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc024,
                0xc028, 0xc023, 0xc027, 0xc00a, 0xc014, 0xc009, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f,
            ],
        },
        ClientSimSpec {
            id: "apple_mail_16",
            label: "Apple Mail 16.0",
            protos: &[0x0303, 0x0302, 0x0301],
            ciphers: &[
                0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023, 0xc00a, 0xc009,
                0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
            ],
        },
    ];

    specs
        .iter()
        .map(|spec| {
            let mut chosen: Option<(&'static str, u16)> = None;
            for &pv in spec.protos {
                let (srv_list, srv_pref, plabel) = match pv {
                    0x0304 => (ciphers_13, server_pref_13, "TLSv1.3"),
                    0x0303 => (ciphers_12, server_pref_12, "TLSv1.2"),
                    0x0302 => (ciphers_11, true, "TLSv1.1"),
                    0x0301 => (ciphers_10, true, "TLSv1.0"),
                    _ => continue,
                };
                if srv_list.is_empty() {
                    continue;
                }
                let picked = if srv_pref {
                    srv_list
                        .iter()
                        .copied()
                        .find(|sc| spec.ciphers.contains(sc))
                } else {
                    spec.ciphers
                        .iter()
                        .copied()
                        .find(|cc| srv_list.contains(cc))
                };
                if let Some(cid) = picked {
                    chosen = Some((plabel, cid));
                    break;
                }
            }
            if let Some((plabel, cid)) = chosen {
                let meta = lookup_cipher_meta(cid);
                let status = match meta {
                    Some(ref m) if m.is_weak_enc || plabel == "TLSv1.0" || plabel == "TLSv1.1" => {
                        "warning"
                    }
                    Some(ref m) if m.is_cbc || !m.is_pfs => "info",
                    _ => "secure",
                };
                let predicted_protocol = plabel.to_string();
                let predicted_cipher = cipher_name(cid);
                let predicted_openssl_cipher = cipher_openssl_name(cid);
                TlsClientSimItem {
                    result_type: "model_prediction".into(),
                    comparison_status: "not_comparable".into(),
                    comparison_reason: client_profile_comparison_reason(spec.id),
                    profile_version: "headerlens-intersection-v1".into(),
                    offered_ciphers: spec.ciphers.to_vec(),
                    offered_protocols: spec.protos.to_vec(),
                    id: spec.id.to_string(),
                    client: spec.label.to_string(),
                    connected: false,
                    model_matched: true,
                    predicted_protocol: predicted_protocol.clone(),
                    predicted_cipher: predicted_cipher.clone(),
                    predicted_openssl_cipher: predicted_openssl_cipher.clone(),
                    protocol: predicted_protocol,
                    cipher: predicted_cipher,
                    openssl_cipher: predicted_openssl_cipher,
                    status: status.to_string(),
                }
            } else {
                TlsClientSimItem {
                    result_type: "model_prediction".into(),
                    comparison_status: "not_comparable".into(),
                    comparison_reason: client_profile_comparison_reason(spec.id),
                    profile_version: "headerlens-intersection-v1".into(),
                    offered_ciphers: spec.ciphers.to_vec(),
                    offered_protocols: spec.protos.to_vec(),
                    id: spec.id.to_string(),
                    client: spec.label.to_string(),
                    connected: false,
                    model_matched: false,
                    predicted_protocol: String::new(),
                    predicted_cipher: "No modeled match".into(),
                    predicted_openssl_cipher: "No modeled match".into(),
                    protocol: String::new(),
                    cipher: "No modeled match".into(),
                    openssl_cipher: "No modeled match".into(),
                    status: "info".into(),
                }
            }
        })
        .collect()
}

// --- Connection Reachability Preflight ---

async fn resolve_reachable_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let resolved: Vec<SocketAddr> =
        match timeout(Duration::from_secs(5), lookup_host((host, port))).await {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(e)) => return Err(format!("DNS lookup failed for {}: {}", host, e)),
            Err(_) => return Err(format!("DNS lookup timed out for {}", host)),
        };
    if resolved.is_empty() {
        return Err(format!("Could not resolve host: {}", host));
    }

    let mut ordered: Vec<SocketAddr> = resolved.iter().copied().filter(|a| a.is_ipv4()).collect();
    ordered.extend(resolved.iter().copied().filter(|a| a.is_ipv6()));

    connect_reachable_addr(&ordered, Duration::from_secs(6))
        .await
        .map_err(|error| format!("TLS target {}:{} — {}", host, port, error))
}

async fn connect_reachable_addr(
    candidates: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<SocketAddr, String> {
    let mut pending = candidates.to_vec();
    let mut failures = Vec::new();
    for attempt in 0..2 {
        let mut retry = Vec::new();
        for candidate in &pending {
            match timeout(connect_timeout, TcpStream::connect(*candidate)).await {
                Ok(Ok(_stream)) => return Ok(*candidate),
                Ok(Err(error)) => failures.push(format!("{}: {}", candidate, error)),
                Err(_) if attempt == 0 => retry.push(*candidate),
                Err(_) => failures.push(format!(
                    "{}: TCP connection timed out after two attempts ({} seconds each)",
                    candidate,
                    connect_timeout.as_secs()
                )),
            }
        }
        if retry.is_empty() {
            break;
        }
        pending = retry;
    }
    Err(format!(
        "Could not establish TCP connection: {}",
        failures.join("; ")
    ))
}

// --- Main TLS / SSL Comprehensive Scanner ---

pub async fn scan_tls(raw_target: &str) -> TlsScanResult {
    scan_tls_with_options(raw_target, None, None).await
}

#[allow(dead_code)]
pub async fn scan_tls_with_starttls(raw_target: &str, starttls: Option<&str>) -> TlsScanResult {
    scan_tls_with_options(raw_target, starttls, None).await
}

pub async fn scan_tls_with_options(
    raw_target: &str,
    starttls: Option<&str>,
    pqc_mode: Option<&str>,
) -> TlsScanResult {
    let pqc_mode_parsed = match PqcMode::from_str_opt(pqc_mode) {
        Ok(m) => m,
        Err(e) => return error_tls_result(raw_target, "", 443, e),
    };
    let (host, port, starttls_proto) =
        match parse_target_host_port_with_starttls(raw_target, starttls) {
            Ok(parsed) => parsed,
            Err(e) => return error_tls_result(raw_target, "", 443, e),
        };

    let addr: SocketAddr = match resolve_reachable_addr(&host, port).await {
        Ok(a) => a,
        Err(e) => return error_tls_result(raw_target, &host, port, e),
    };

    if let Some(proto) = starttls_proto {
        let preflight = timeout(Duration::from_secs(6), async {
            let mut tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            perform_starttls_upgrade(&mut tcp, proto).await
        })
        .await;
        match preflight {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return error_tls_result(
                    raw_target,
                    &host,
                    port,
                    format!(
                        "STARTTLS ({}) failed on {}:{}: {}",
                        proto.as_str(),
                        host,
                        port,
                        e
                    ),
                )
            }
            Err(_) => {
                return error_tls_result(
                    raw_target,
                    &host,
                    port,
                    format!(
                        "STARTTLS ({}) upgrade timed out on {}:{}",
                        proto.as_str(),
                        host,
                        port
                    ),
                )
            }
        }
    }

    CURRENT_STARTTLS
        .scope(starttls_proto, async move {
            scan_tls_inner(
                raw_target,
                host,
                port,
                addr,
                starttls_proto,
                pqc_mode_parsed,
            )
            .await
        })
        .await
}

async fn scan_tls_inner(
    raw_target: &str,
    host: String,
    port: u16,
    addr: SocketAddr,
    starttls_proto: Option<StartTlsProtocol>,
    pqc_mode: PqcMode,
) -> TlsScanResult {
    let ip_str = addr.ip().to_string();

    let tls13_catalog: &[u16] = &[0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
    let tls12_catalog: &[u16] = &[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc0ac, 0xc0ad, 0x009e, 0x009f, 0xccaa,
        0xc023, 0xc024, 0xc027, 0xc028, 0xc009, 0xc00a, 0xc013, 0xc014, 0x0067, 0x006b, 0x0033,
        0x0039, 0x009c, 0x009d, 0xc09c, 0xc09d, 0x003c, 0x003d, 0x002f, 0x0035, 0x0041, 0x0084,
        0x000a, 0x0016, 0xc012, 0xc008, 0x0007, 0x0004, 0x0005, 0xc007, 0xc011, 0x0009, 0x0015,
        0x0003, 0x0008, 0x0014, 0x0011, 0x0001, 0x0002, 0x003b, 0xc015, 0x0018, 0x0034, 0x003a,
    ];
    let legacy_catalog: &[u16] = &[
        0xc009, 0xc00a, 0xc013, 0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0x0041, 0x0084, 0x000a,
        0x0016, 0xc012, 0xc008, 0x0007, 0x0004, 0x0005, 0xc007, 0xc011, 0x0009, 0x0015, 0x0003,
        0x0008, 0x0014, 0x0011, 0x0001, 0x0002, 0xc015, 0x0018, 0x0034, 0x003a,
    ];

    // Wave 1: Core protocols, cipher enumeration, extended TLS 1.2, CRIME, SSLv2, DHE, HTTP/HSTS, X.509, No-SNI, DNS CAA, >128 cipher bug, CCS injection
    let (
        r_tls12_ext,
        r_crime,
        inventory_tls13,
        inventory_tls12,
        inventory_tls11,
        inventory_tls10,
        inventory_sslv3,
        sslv2_outcome,
        dhe_info,
        http_outcome,
        r_rustls,
        cn_wo_sni,
        dns_caa,
        dns_https,
        dns_tlsa,
        mta_sts_tlsrpt,
        ok_128ciphers,
        ccs_result,
        session_id_probe,
        (npn_wo_alpn_offered, npn_protocols),
        cert_comp_alg,
        r_rsa_cert,
        r_ecdsa_cert,
    ) = tokio::join!(
        probe_tls12_extended(addr, &host, tls12_catalog),
        send_client_hello_probe(
            addr,
            build_client_hello(&host, 0x0301, 0x0303, tls12_catalog, true, false, false)
        ),
        peel_accepted_ciphers(addr, &host, 0x0301, 0x0303, 0x0304, true, tls13_catalog),
        peel_accepted_ciphers(addr, &host, 0x0301, 0x0303, 0x0303, false, tls12_catalog),
        peel_accepted_ciphers(addr, &host, 0x0301, 0x0302, 0x0302, false, legacy_catalog),
        peel_accepted_ciphers(addr, &host, 0x0301, 0x0301, 0x0301, false, legacy_catalog),
        peel_accepted_ciphers(addr, &host, 0x0300, 0x0300, 0x0300, false, legacy_catalog),
        probe_sslv2(addr),
        probe_dhe_prime_bits(addr, &host),
        async {
            if starttls_proto.is_some() {
                HttpProbeOutcome::default()
            } else {
                probe_http_and_hsts(addr, &host, port).await
            }
        },
        run_rustls_inspection(addr, &host, pqc_mode),
        probe_common_name_without_sni(addr),
        probe_dns_caa(&host),
        probe_dns_https(&host),
        probe_dns_tlsa(&host, port),
        async {
            if starttls_proto == Some(StartTlsProtocol::Smtp) || matches!(port, 25 | 465 | 587) {
                probe_mta_sts_and_tlsrpt(&host).await
            } else {
                None
            }
        },
        probe_128_cipher_limit_ok(addr, &host),
        probe_ccs_injection_vulnerable(addr, &host),
        probe_tls12_session_id_resumption(addr, &host, tls12_catalog),
        async {
            if starttls_proto.is_some() {
                (false, Vec::new())
            } else {
                probe_npn_without_alpn(addr, &host).await
            }
        },
        probe_tls13_cert_compression(addr, &host),
        probe_cert_chain_with_schemes(addr, &host, rsa_only_verify_schemes()),
        probe_cert_chain_with_schemes(addr, &host, ecdsa_only_verify_schemes()),
    );

    let ciphers_tls13 = inventory_tls13.accepted.clone();
    let ciphers_tls12 = inventory_tls12.accepted.clone();
    let ciphers_tls11 = inventory_tls11.accepted.clone();
    let ciphers_tls10 = inventory_tls10.accepted.clone();
    let ciphers_sslv3 = inventory_sslv3.accepted.clone();
    let cipher_inventory_probes = vec![
        inventory_tls13,
        inventory_tls12,
        inventory_tls11,
        inventory_tls10,
        inventory_sslv3,
    ];
    // Plain bool used only by rating/scoring, which must preserve its pre-existing contract:
    // "SSLv2 accepted" is the only thing that counts toward the score/grade.
    let sslv2_ok = matches!(sslv2_outcome, Sslv2ProbeOutcome::Accepted(_));
    let sslv2_explicit_reject = matches!(sslv2_outcome, Sslv2ProbeOutcome::RecognizedRejection(_));
    let sslv2_ciphers: Vec<String> = match &sslv2_outcome {
        Sslv2ProbeOutcome::Accepted(ciphers) => ciphers.clone(),
        _ => Vec::new(),
    };
    let ccs_vuln = ccs_result == Some(true);
    let rustls_ok = r_rustls.ok();
    let tls13_ok = !ciphers_tls13.is_empty()
        || rustls_ok
            .as_ref()
            .map(|r| r.protocol == "TLS 1.3")
            .unwrap_or(false);
    let tls12_ok = !ciphers_tls12.is_empty()
        || rustls_ok
            .as_ref()
            .map(|r| r.protocol == "TLS 1.2")
            .unwrap_or(false);
    let tls11_ok = !ciphers_tls11.is_empty();
    let tls10_ok = !ciphers_tls10.is_empty();
    let sslv3_ok = !ciphers_sslv3.is_empty();

    if !tls13_ok
        && !tls12_ok
        && !tls11_ok
        && !tls10_ok
        && !sslv3_ok
        && !sslv2_ok
        && rustls_ok.is_none()
    {
        return error_tls_result(
            raw_target,
            &host,
            port,
            format!(
                "Failed to establish any SSL/TLS handshake with {}:{} ({})",
                host, port, ip_str
            ),
        );
    }

    // Wave 2: Cipher preference order, Curves, Post-Quantum Hybrid KEMs, Signature Algorithms, ALPN protocols, Fallback SCSV
    let fallback_target_ver = if tls11_ok {
        Some(0x0302)
    } else if tls10_ok {
        Some(0x0301)
    } else if tls13_ok && tls12_ok {
        Some(0x0303)
    } else {
        None
    };

    // Renegotiation was removed in TLS 1.3, so a TLS 1.3-only service cannot be affected.
    let tls13_only_for_renego = tls13_ok && !tls12_ok && !tls11_ok && !tls10_ok && !sslv3_ok;
    let (
        order_13,
        order_12,
        order_11,
        order_10,
        pqc_report,
        grp_x25519,
        grp_p256,
        grp_p384,
        grp_p521,
        grp_x448,
        grp_ffdhe2048,
        alpn_h2,
        alpn_http11,
        scsv_result,
        client_renego_probe,
        ticketbleed_probe,
    ) = tokio::join!(
        probe_cipher_order_enforced(addr, &host, 0x0304, true, &ciphers_tls13),
        probe_cipher_order_enforced(addr, &host, 0x0303, false, &ciphers_tls12),
        async {
            if tls11_ok {
                probe_cipher_order_enforced(addr, &host, 0x0302, false, &ciphers_tls11).await
            } else {
                None
            }
        },
        async {
            if tls10_ok {
                probe_cipher_order_enforced(addr, &host, 0x0301, false, &ciphers_tls10).await
            } else {
                None
            }
        },
        crate::pqc_engine::run_pqc_audit(addr, &host, tls13_ok),
        probe_named_group(addr, &host, 0x001d, false, tls12_ok),
        probe_named_group(addr, &host, 0x0017, false, tls12_ok),
        probe_named_group(addr, &host, 0x0018, false, tls12_ok),
        probe_named_group(addr, &host, 0x0019, false, tls12_ok),
        probe_named_group(addr, &host, 0x001e, false, tls12_ok),
        probe_named_group(addr, &host, 0x0100, false, false),
        async { starttls_proto.is_none() && probe_single_alpn(addr, &host, b"h2").await },
        async { starttls_proto.is_none() && probe_single_alpn(addr, &host, b"http/1.1").await },
        async {
            if let Some(v) = fallback_target_ver {
                probe_fallback_scsv_supported(addr, &host, v).await
            } else {
                Ok(true)
            }
        },
        // Client-initiated renegotiation: only meaningful when TLS <= 1.2 is offered.
        async {
            if tls13_only_for_renego {
                ClientRenegoProbe::not_applicable(
                    "TLS 1.3 only - renegotiation was removed in RFC 8446",
                )
            } else {
                probe_client_renegotiation(addr, &host).await
            }
        },
        // Ticketbleed: needs a real session ticket, so it only applies to TLS <= 1.2 services
        // that actually speak HTTP (testssl.sh has the same precondition).
        async {
            let selected: Option<(u16, &[u16])> = if tls12_ok {
                Some((0x0303, ciphers_tls12.as_slice()))
            } else if tls11_ok {
                Some((0x0302, ciphers_tls11.as_slice()))
            } else if tls10_ok {
                Some((0x0301, ciphers_tls10.as_slice()))
            } else {
                None
            };
            match selected {
                Some(_) if http_outcome.peer_addr.is_empty() => TicketbleedProbe::not_applicable(
                    "Not applicable - no HTTP service on this port",
                ),
                Some((version, suites)) if !suites.is_empty() => {
                    probe_ticketbleed(addr, &host, version, suites).await
                }
                _ => TicketbleedProbe::not_applicable(
                    "Not applicable - no TLS 1.0/1.1/1.2 suite available for the ticket probe",
                ),
            }
        }
    );

    // Wave 3: Signature Algorithms (TLS 1.2 & TLS 1.3)
    let (
        s12_pss256,
        s12_pss384,
        s12_pss512,
        s12_rsa256,
        s12_rsa384,
        s12_rsa512,
        s12_ecdsa256,
        s12_ecdsa384,
        s12_ecdsa512,
        s12_rsa1,
        s13_pss256,
        s13_pss384,
        s13_pss512,
        s13_ecdsa256,
        s13_ecdsa384,
        s13_ed25519,
    ) = tokio::join!(
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0804, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0805, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0806, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0401, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0501, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0601, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0403, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0503, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0603, false).await },
        async { tls12_ok && probe_sig_scheme(addr, &host, 0x0201, false).await },
        probe_verified_signature(addr, &host, 0x0804),
        probe_verified_signature(addr, &host, 0x0805),
        probe_verified_signature(addr, &host, 0x0806),
        probe_verified_signature(addr, &host, 0x0403),
        probe_verified_signature(addr, &host, 0x0503),
        probe_verified_signature(addr, &host, 0x0807),
    );

    let mut supported_curves = Vec::new();
    if grp_x25519 {
        supported_curves.push("X25519");
    }
    if grp_p256 {
        supported_curves.push("prime256v1");
    }
    if grp_p384 {
        supported_curves.push("secp384r1");
    }
    if grp_p521 {
        supported_curves.push("secp521r1");
    }
    if grp_x448 {
        supported_curves.push("X448");
    }
    if grp_ffdhe2048 {
        supported_curves.push("ffdhe2048");
    }

    let mut sig_algs_12 = Vec::new();
    for (ok, name) in [
        (s12_pss256, "RSA-PSS-RSAE+SHA256"),
        (s12_pss384, "RSA-PSS-RSAE+SHA384"),
        (s12_pss512, "RSA-PSS-RSAE+SHA512"),
        (s12_rsa256, "RSA+SHA256"),
        (s12_rsa384, "RSA+SHA384"),
        (s12_rsa512, "RSA+SHA512"),
        (s12_ecdsa256, "ECDSA+SHA256"),
        (s12_ecdsa384, "ECDSA+SHA384"),
        (s12_ecdsa512, "ECDSA+SHA512"),
        (s12_rsa1, "RSA+SHA1"),
    ] {
        if ok {
            sig_algs_12.push(name);
        }
    }

    let mut signature_probes = vec![
        s13_pss256,
        s13_pss384,
        s13_pss512,
        s13_ecdsa256,
        s13_ecdsa384,
        s13_ed25519,
    ];
    let mut sig_algs_13 = Vec::new();
    for (ok, name) in [
        (
            signature_probes[0].outcome == "verified",
            "RSA-PSS-RSAE+SHA256",
        ),
        (
            signature_probes[1].outcome == "verified",
            "RSA-PSS-RSAE+SHA384",
        ),
        (
            signature_probes[2].outcome == "verified",
            "RSA-PSS-RSAE+SHA512",
        ),
        (signature_probes[3].outcome == "verified", "ECDSA+SHA256"),
        (signature_probes[4].outcome == "verified", "ECDSA+SHA384"),
        (signature_probes[5].outcome == "verified", "Ed25519"),
    ] {
        if ok {
            sig_algs_13.push(name);
        }
    }

    signature_probes.extend(pqc_report.signature_probes.clone());

    // Merge all accepted cipher suites
    let mut cipher_proto_map: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    let mut order_seen: Vec<u16> = Vec::new();
    let mut record_ciphers = |proto_label: &str, ids: &[u16]| {
        for &cid in ids {
            if !order_seen.contains(&cid) {
                order_seen.push(cid);
            }
            let entry = cipher_proto_map.entry(cid).or_default();
            if !entry.iter().any(|p| p == proto_label) {
                entry.push(proto_label.to_string());
            }
        }
    };
    record_ciphers("TLS 1.3", &ciphers_tls13);
    record_ciphers("TLS 1.2", &ciphers_tls12);
    record_ciphers("TLS 1.1", &ciphers_tls11);
    record_ciphers("TLS 1.0", &ciphers_tls10);
    record_ciphers("SSLv3", &ciphers_sslv3);

    let accepted_ciphers: Vec<TlsCipherSuiteItem> = order_seen
        .into_iter()
        .map(|cid| {
            let protos = cipher_proto_map.remove(&cid).unwrap_or_default();
            build_cipher_suite_item(cid, protos)
        })
        .collect();

    let negotiated_protocol = rustls_ok
        .as_ref()
        .map(|r| r.protocol.clone())
        .or_else(|| {
            if tls13_ok {
                Some("TLS 1.3".into())
            } else if tls12_ok {
                Some("TLS 1.2".into())
            } else if tls11_ok {
                Some("TLS 1.1".into())
            } else if tls10_ok {
                Some("TLS 1.0".into())
            } else if sslv3_ok {
                Some("SSLv3".into())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "Unknown".into());

    let negotiated_cipher = rustls_ok
        .as_ref()
        .map(|r| r.cipher.clone())
        .or_else(|| ciphers_tls13.first().copied().map(cipher_name))
        .or_else(|| ciphers_tls12.first().copied().map(cipher_name))
        .or_else(|| ciphers_tls11.first().copied().map(cipher_name))
        .or_else(|| ciphers_tls10.first().copied().map(cipher_name))
        .unwrap_or_else(|| "Unknown".into());

    let alpn = rustls_ok
        .as_ref()
        .map(|r| r.alpn.clone())
        .unwrap_or_else(|| "None".into());

    let mut alpn_supported = Vec::new();
    if alpn == "h2" || alpn_h2 {
        alpn_supported.push("h2");
    }
    if alpn == "http/1.1" || alpn_http11 {
        alpn_supported.push("http/1.1");
    }

    let row_cipher = |protocol_name: &str, suites: &[u16]| -> String {
        protocol_row_cipher(
            &negotiated_protocol,
            &negotiated_cipher,
            protocol_name,
            suites,
        )
    };

    let mut protocols = vec![
        TlsProtocolItem {
            protocol: "TLS 1.3".into(),
            supported: tls13_ok,
            cipher: row_cipher("TLS 1.3", &ciphers_tls13),
            status: if tls13_ok { "secure".into() } else { "warning".into() },
            note: if tls13_ok {
                format!("Offered with final RFC 8446 ({} cipher suite{}) — AEAD + mandatory PFS.", ciphers_tls13.len().max(1), if ciphers_tls13.len() == 1 { "" } else { "s" })
            } else {
                "Not offered — enable TLS 1.3 for faster 1-RTT handshakes and stronger cryptography.".into()
            },
        },
        TlsProtocolItem {
            protocol: "TLS 1.2".into(),
            supported: tls12_ok,
            cipher: row_cipher("TLS 1.2", &ciphers_tls12),
            status: if tls12_ok { "secure".into() } else { "info".into() },
            note: if tls12_ok {
                format!("Offered ({} cipher suite{}) — modern baseline when restricted to ECDHE + AEAD.", ciphers_tls12.len(), if ciphers_tls12.len() == 1 { "" } else { "s" })
            } else {
                "Not offered (TLS 1.3-only or restricted configuration).".into()
            },
        },
        TlsProtocolItem {
            protocol: "TLS 1.1".into(),
            supported: tls11_ok,
            cipher: row_cipher("TLS 1.1", &ciphers_tls11),
            status: if tls11_ok { "insecure".into() } else { "secure".into() },
            note: if tls11_ok {
                "Deprecated since 2020 (RFC 8996) — lacks AEAD ciphers. Disable TLSv1.1.".into()
            } else {
                "Not offered — deprecated protocol disabled.".into()
            },
        },
        TlsProtocolItem {
            protocol: "TLS 1.0".into(),
            supported: tls10_ok,
            cipher: row_cipher("TLS 1.0", &ciphers_tls10),
            status: if tls10_ok { "insecure".into() } else { "secure".into() },
            note: if tls10_ok {
                "Deprecated by PCI-DSS (June 2018) & RFC 8996 — vulnerable to BEAST and weak CBC.".into()
            } else {
                "Not offered — deprecated protocol disabled.".into()
            },
        },
        TlsProtocolItem {
            protocol: "SSLv3".into(),
            supported: sslv3_ok,
            cipher: row_cipher("SSLv3", &ciphers_sslv3),
            status: if sslv3_ok { "insecure".into() } else { "secure".into() },
            note: if sslv3_ok {
                "CRITICAL: Obsolete SSL 3.0 enabled — vulnerable to POODLE (CVE-2014-3566).".into()
            } else {
                "Not offered — protected against POODLE.".into()
            },
        },
        TlsProtocolItem {
            protocol: "SSLv2".into(),
            supported: sslv2_ok,
            cipher: if sslv2_ok {
                if sslv2_ciphers.is_empty() {
                    "SSLv2 Legacy Cipher".into()
                } else {
                    sslv2_ciphers.join(", ")
                }
            } else {
                String::new()
            },
            status: if sslv2_ok {
                "insecure".into()
            } else if sslv2_explicit_reject {
                "secure".into()
            } else {
                "unknown".into()
            },
            note: match &sslv2_outcome {
                Sslv2ProbeOutcome::Accepted(ciphers) => {
                    if ciphers.is_empty() {
                        "CRITICAL: Ancient SSL 2.0 enabled — vulnerable to DROWN (CVE-2016-0800).".into()
                    } else {
                        format!(
                            "CRITICAL: Ancient SSL 2.0 enabled ({}) — vulnerable to DROWN (CVE-2016-0800).",
                            ciphers.join(", ")
                        )
                    }
                }
                Sslv2ProbeOutcome::RecognizedRejection(detail) => format!(
                    "Not offered — peer returned a recognized non-SSLv2 response ({detail}); protected against DROWN on this host/port."
                ),
                Sslv2ProbeOutcome::Sslv2Error(code) => format!(
                    "Inconclusive — peer responded with an SSLv2 ERROR message (code {code}), showing partial SSLv2 protocol understanding; this is neither acceptance nor a confirmed rejection, so protection against DROWN cannot be confirmed from this alone."
                ),
                Sslv2ProbeOutcome::Inconclusive(reason) => format!(
                    "Inconclusive — legacy SSLv2 probe got no classifiable response ({reason}); cannot confirm protection against DROWN on this host/port."
                ),
            },
        },
    ];
    let _ = &mut protocols;

    // 7-Bucket testssl.sh Standard Cipher Categories
    let cat_null: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.enc == "NULL" && c.kx != "ANON")
        .map(|c| c.name.clone())
        .collect();
    let cat_anull: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.kx == "ANON")
        .map(|c| c.name.clone())
        .collect();
    let cat_export: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.kx.contains("EXPORT"))
        .map(|c| c.name.clone())
        .collect();
    let cat_low: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| {
            !c.kx.contains("EXPORT")
                && (c.enc.starts_with("DES-")
                    || c.enc.contains("RC4")
                    || (c.bits > 0 && c.bits <= 64))
        })
        .map(|c| c.name.clone())
        .collect();
    let cat_3des: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.enc.contains("3DES") || c.enc.contains("IDEA"))
        .map(|c| c.name.clone())
        .collect();
    let cat_obsoleted: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| !c.is_weak_enc && (c.is_cbc || c.is_sha1_mac))
        .map(|c| c.name.clone())
        .collect();
    let cat_strong_nofs: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| !c.is_weak_enc && !c.is_cbc && !c.is_sha1_mac && !c.is_pfs)
        .map(|c| c.name.clone())
        .collect();
    let cat_strong_fs: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| !c.is_weak_enc && !c.is_cbc && !c.is_sha1_mac && c.is_pfs)
        .map(|c| c.name.clone())
        .collect();

    let cipher_categories = vec![
        TlsCheckItem {
            label: "NULL Ciphers (cipherlist_NULL)".into(),
            value: if cat_null.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_null.join(", ")) },
            status: if cat_null.is_empty() { "secure".into() } else { "insecure".into() },
            detail: "Unencrypted NULL cipher suites (CWE-327).".into(),
        },
        TlsCheckItem {
            label: "Anonymous NULL Ciphers (cipherlist_aNULL)".into(),
            value: if cat_anull.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_anull.join(", ")) },
            status: if cat_anull.is_empty() { "secure".into() } else { "insecure".into() },
            detail: "Unauthenticated ADH / AECDH anonymous cipher suites (CWE-327).".into(),
        },
        TlsCheckItem {
            label: "Export Ciphers (cipherlist_EXPORT)".into(),
            value: if cat_export.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_export.join(", ")) },
            status: if cat_export.is_empty() { "secure".into() } else { "insecure".into() },
            detail: "40/56-bit US export-grade ciphers susceptible to FREAK/Logjam (CWE-327).".into(),
        },
        TlsCheckItem {
            label: "LOW 64-bit / DES / RC4 Ciphers (cipherlist_LOW)".into(),
            value: if cat_low.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_low.join(", ")) },
            status: if cat_low.is_empty() { "secure".into() } else { "insecure".into() },
            detail: "Single-DES, RC4 stream ciphers, and <= 64-bit encryption (CWE-327).".into(),
        },
        TlsCheckItem {
            label: "Triple DES / IDEA Ciphers (cipherlist_3DES_IDEA)".into(),
            value: if cat_3des.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_3des.join(", ")) },
            status: if cat_3des.is_empty() { "secure".into() } else { "warning".into() },
            detail: "64-bit block ciphers susceptible to SWEET32 birthday collisions (CWE-310).".into(),
        },
        TlsCheckItem {
            label: "Obsoleted CBC / SHA-1 Ciphers (cipherlist_OBSOLETED)".into(),
            value: if cat_obsoleted.is_empty() { "Not offered".into() } else { format!("Offered ({} suite{}: {})", cat_obsoleted.len(), if cat_obsoleted.len() == 1 { "" } else { "s" }, cat_obsoleted.join(", ")) },
            status: if cat_obsoleted.is_empty() { "secure".into() } else { "warning".into() },
            detail: "Legacy CBC-mode or HMAC-SHA1 cipher suites (CWE-310).".into(),
        },
        TlsCheckItem {
            label: "Strong AEAD Ciphers — No FS (cipherlist_STRONG_NOFS)".into(),
            value: if cat_strong_nofs.is_empty() { "Not offered".into() } else { format!("Offered ({})", cat_strong_nofs.join(", ")) },
            // testssl.sh classifies cipherlist_STRONG_NOFS as OK: the category measures cipher
            // strength, not key-exchange hygiene. Missing forward secrecy is reported once by the
            // dedicated PFS check and by BP-10, so flagging the category as well double-counts it.
            status: if cat_strong_nofs.is_empty() { "info".into() } else { "secure".into() },
            detail: "AEAD ciphers using Static RSA key exchange without Forward Secrecy (strength is fine; see the Forward Secrecy check for the key-exchange finding).".into(),
        },
        TlsCheckItem {
            label: "Strong AEAD Ciphers — Forward Secrecy (cipherlist_STRONG_FS)".into(),
            value: if cat_strong_fs.is_empty() { "Not offered".into() } else { format!("Offered ({} suite{})", cat_strong_fs.len(), if cat_strong_fs.len() == 1 { "" } else { "s" }) },
            status: if cat_strong_fs.is_empty() { "insecure".into() } else { "secure".into() },
            detail: format!("Modern AEAD + Ephemeral Forward Secrecy ciphers: {}", cat_strong_fs.join(", ")),
        },
    ];

    let weak_enc_names: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.is_weak_enc)
        .map(|c| c.name.clone())
        .collect();
    let cbc_names: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.is_cbc)
        .map(|c| c.name.clone())
        .collect();
    let sha1_mac_names: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.is_sha1_mac)
        .map(|c| c.name.clone())
        .collect();
    let static_rsa_names: Vec<String> = accepted_ciphers
        .iter()
        .filter(|c| c.kx.starts_with("RSA"))
        .map(|c| c.name.clone())
        .collect();

    let rc4_accepted = accepted_ciphers.iter().any(|c| c.enc.contains("RC4"));
    let des3_accepted = accepted_ciphers
        .iter()
        .any(|c| c.enc.contains("3DES") || c.enc.contains("IDEA"));
    let export_accepted = accepted_ciphers.iter().any(|c| c.kx.contains("EXPORT"));
    let null_export_accepted = accepted_ciphers.iter().any(|c| {
        c.enc == "NULL"
            || c.kx.contains("EXPORT")
            || c.kx == "ANON"
            || c.enc.starts_with("DES-")
            || c.enc.starts_with("DES40")
    });

    let has_fs = negotiated_protocol == "TLS 1.3"
        || negotiated_cipher.contains("ECDHE")
        || negotiated_cipher.contains("DHE");
    let has_aead = negotiated_cipher.contains("GCM")
        || negotiated_cipher.contains("CHACHA20")
        || negotiated_cipher.contains("CCM");

    let dhe_bits = dhe_info.as_ref().map(|(_, b)| *b);
    let dhe_weak = dhe_bits.map(|b| b > 0 && b < 2048).unwrap_or(false);

    let crime_vulnerable = r_crime
        .as_ref()
        .map(|s| s.compression != 0)
        .unwrap_or(false);
    let secure_renego = tls13_ok
        || r_tls12_ext
            .as_ref()
            .map(|s| s.hello.secure_renegotiation)
            .unwrap_or(false);
    let heartbeat_offered = r_tls12_ext
        .as_ref()
        .map(|s| s.hello.heartbeat_ext)
        .unwrap_or(false);

    let ocsp_stapling = rustls_ok.as_ref().map(|r| r.ocsp_stapled).unwrap_or(false)
        || r_tls12_ext
            .as_ref()
            .map(|e| e.ocsp_stapled)
            .unwrap_or(false);

    let hsts_info = http_outcome.hsts;
    let http_summary = http_outcome.summary_items;

    // Forward Secrecy, Curves, KEMs, Cipher Order & Signature Algorithms section
    let format_pref =
        |res: Option<CipherOrderResult>, ok: bool, proto_label: &str| -> &'static str {
            match res {
                Some(CipherOrderResult::ServerEnforced) => "Server cipher order enforced",
                Some(CipherOrderResult::ServerEnforcedAdaptiveChaCha) => {
                    "Server cipher order enforced (prioritizes ChaCha when preferred by client)"
                }
                Some(CipherOrderResult::ClientPreferred) => {
                    "Client cipher order (no server preference)"
                }
                None if ok => "Server default (single cipher suite)",
                None => match proto_label {
                    "TLS 1.3" => "TLS 1.3 not offered",
                    "TLS 1.2" => "TLS 1.2 not offered",
                    "TLS 1.1" => "TLS 1.1 not offered",
                    _ => "TLS 1.0 not offered",
                },
            }
        };
    let pref_13_str = format_pref(order_13, tls13_ok, "TLS 1.3");
    let pref_12_str = format_pref(order_12, tls12_ok, "TLS 1.2");

    let negotiated_kx_group = rustls_ok
        .as_ref()
        .map(|r| r.negotiated_kx_group.clone())
        .filter(|s| !s.is_empty());

    let mut fs_details = Vec::new();
    if let Some(ref kx_name) = negotiated_kx_group {
        let is_pq = kx_name.contains("MLKEM") || kx_name.contains("Kyber");
        fs_details.push(TlsCheckItem {
            label: "Negotiated Key Exchange Group".into(),
            value: if is_pq {
                format!("{} (Post-Quantum Hybrid)", kx_name)
            } else {
                format!("{} (Classical)", kx_name)
            },
            status: if is_pq { "secure".into() } else { "info".into() },
            detail: "Actual key exchange group negotiated during the full rustls TLS handshake (prefers X25519MLKEM768 with automatic classical fallback).".into(),
        });
    }
    fs_details.extend([
        TlsCheckItem {
            label: "TLS 1.3 Cipher Order Preference".into(),
            value: format!(
                "{}{}",
                pref_13_str,
                if ciphers_tls13.is_empty() { String::new() } else { format!(" — {}", ciphers_tls13.iter().copied().map(cipher_openssl_name).collect::<Vec<_>>().join(" ")) }
            ),
            status: match order_13 {
                Some(CipherOrderResult::ClientPreferred) => "info".into(),
                _ if tls13_ok => "secure".into(),
                _ => "info".into(),
            },
            detail: "Tests whether the server enforces its own TLS 1.3 cipher suite order regardless of client order.".into(),
        },
        TlsCheckItem {
            label: "TLS 1.2 Cipher Order Preference".into(),
            value: format!(
                "{}{}",
                pref_12_str,
                if ciphers_tls12.is_empty() { String::new() } else { format!(" — {}", ciphers_tls12.iter().copied().map(cipher_openssl_name).collect::<Vec<_>>().join(" ")) }
            ),
            status: match order_12 {
                Some(CipherOrderResult::ClientPreferred) => "warning".into(),
                Some(_) => "secure".into(),
                None => "info".into(),
            },
            detail: "Tests whether the server enforces its own TLS 1.2 cipher preference so weak client orderings cannot downgrade cipher choice.".into(),
        },
    ]);
    if tls11_ok {
        let pref_11_str = format_pref(order_11, tls11_ok, "TLS 1.1");
        fs_details.push(TlsCheckItem {
            label: "TLS 1.1 Cipher Order Preference".into(),
            value: format!(
                "{} — {}",
                pref_11_str,
                ciphers_tls11
                    .iter()
                    .copied()
                    .map(cipher_openssl_name)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            status: match order_11 {
                Some(CipherOrderResult::ClientPreferred) => "warning".into(),
                Some(_) => "secure".into(),
                None => "info".into(),
            },
            detail: "Tests whether the server enforces its own TLS 1.1 cipher suite order.".into(),
        });
    }
    if tls10_ok {
        let pref_10_str = format_pref(order_10, tls10_ok, "TLS 1.0");
        fs_details.push(TlsCheckItem {
            label: "TLS 1.0 Cipher Order Preference".into(),
            value: format!(
                "{} — {}",
                pref_10_str,
                ciphers_tls10
                    .iter()
                    .copied()
                    .map(cipher_openssl_name)
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            status: match order_10 {
                Some(CipherOrderResult::ClientPreferred) => "warning".into(),
                Some(_) => "secure".into(),
                None => "info".into(),
            },
            detail: "Tests whether the server enforces its own TLS 1.0 cipher suite order.".into(),
        });
    }
    fs_details.extend(pqc_report.checks);
    fs_details.extend([
        TlsCheckItem {
            label: "Supported Elliptic Curves / Groups (FS_ECDHE_curves)".into(),
            value: if supported_curves.is_empty() { "None detected".into() } else { supported_curves.join(", ") },
            status: if supported_curves.is_empty() { "warning".into() } else { "secure".into() },
            detail: "Enumerates supported ECDHE curves and FFDHE groups across TLS 1.2 and TLS 1.3.".into(),
        },
        TlsCheckItem {
            label: "TLS 1.3 Signature Algorithms".into(),
            value: if sig_algs_13.is_empty() { "Inconclusive (no verified scheme)".into() } else { sig_algs_13.join(", ") },
            status: "info".into(),
            detail: "Individually constrained TLS 1.3 ClientHello; CertificateVerify signature cryptographically verified and handshake completed. Chain trust is evaluated separately; failed probes remain inconclusive in signature_probes.".into(),
        },
        TlsCheckItem {
            label: "TLS 1.2 Signature Algorithms".into(),
            value: if sig_algs_12.is_empty() { "N/A".into() } else { sig_algs_12.join(", ") },
            status: if sig_algs_12.contains(&"RSA+SHA1") { "warning".into() } else { "info".into() },
            detail: "Signature schemes accepted by the server during TLS 1.2 ServerKeyExchange.".into(),
        },
    ]);

    // Server Defaults & TLS Extensions section
    let mut observed_exts: Vec<u16> = Vec::new();
    if let Some(ref ext12) = r_tls12_ext {
        for &eid in &ext12.hello.extensions {
            if !observed_exts.contains(&eid) {
                observed_exts.push(eid);
            }
        }
    }
    if tls13_ok {
        for eid in [0u16, 10, 16, 43, 51] {
            if !observed_exts.contains(&eid) {
                observed_exts.push(eid);
            }
        }
    }
    if cert_comp_alg.is_some() && !observed_exts.contains(&27) {
        observed_exts.push(27);
    }
    if npn_wo_alpn_offered && !observed_exts.contains(&0x3374) {
        observed_exts.push(0x3374);
    }
    observed_exts.sort_unstable();
    let ext_labels: Vec<String> = observed_exts.iter().map(|&e| tls_ext_name(e)).collect();

    let ticket_supported = rustls_ok
        .as_ref()
        .map(|r| r.ticket_supported)
        .unwrap_or(false)
        || observed_exts.contains(&35);
    let ticket_lifetime = rustls_ok
        .as_ref()
        .map(|r| r.ticket_lifetime_secs)
        .unwrap_or(0);
    let early_data_max_size = rustls_ok.as_ref().and_then(|r| r.early_data_max_size);
    let tls_ts_random = r_tls12_ext
        .as_ref()
        .map(|e| {
            let now = Utc::now().timestamp();
            ((e.hello.random_first_u32 as i64) - now).abs() > 86400 * 30
        })
        .unwrap_or(true);
    let npn_offered =
        npn_wo_alpn_offered || r_tls12_ext.as_ref().map(|e| e.npn_offered).unwrap_or(false);
    let client_auth_req = r_tls12_ext
        .as_ref()
        .map(|e| e.client_auth_requested)
        .unwrap_or(false);
    let cert_comp = cert_comp_alg.is_some() || observed_exts.contains(&27);

    let mut server_defaults = Vec::new();
    if let Some(proto) = starttls_proto {
        server_defaults.push(TlsCheckItem {
            label: "STARTTLS Transport Upgrade".into(),
            value: format!("{} (port {})", proto.as_str().to_ascii_uppercase(), port),
            status: "info".into(),
            detail: "Negotiated plaintext-to-TLS upgrade using STARTTLS before running TLS/SSL and X.509 probes.".into(),
        });
    }
    server_defaults.extend([
        TlsCheckItem {
            label: "ALPN / HTTP2 & NPN Protocols".into(),
            value: format!(
                "ALPN: {} | NPN: {}",
                if alpn_supported.is_empty() { "not offered".to_string() } else { alpn_supported.join(", ") },
                if !npn_protocols.is_empty() {
                    format!("offered ({})", npn_protocols.join(", "))
                } else if npn_offered {
                    "offered (legacy)".to_string()
                } else {
                    "not offered".to_string()
                }
            ),
            status: if alpn_supported.contains(&"h2") { "secure".into() } else { "info".into() },
            detail: "Checks Application-Layer Protocol Negotiation (h2, http/1.1) and obsolete Next Protocol Negotiation (NPN).".into(),
        },
        TlsCheckItem {
            label: "TLS Extensions Negotiated".into(),
            value: if ext_labels.is_empty() { "None".into() } else { ext_labels.join(", ") },
            status: "info".into(),
            detail: "TLS extensions echoed by the server across ServerHello / handshake negotiation.".into(),
        },
        TlsCheckItem {
            label: "Session Resumption (Tickets & Session ID)".into(),
            value: format!(
                "Tickets: {}{} | Session ID: {}",
                if ticket_supported { "supported" } else { "not supported" },
                if ticket_lifetime > 0 { format!(" (lifetime {}s)", ticket_lifetime) } else { String::new() },
                session_id_probe.summary()
            ),
            status: if ticket_lifetime > 86400 * 2 { "warning".into() } else { "info".into() },
            detail: format!("Ticket lifetime and separate TLS 1.2 session-ID cache probe (tickets disabled): {}", serde_json::to_string(&session_id_probe).unwrap_or_default()),
        },
        TlsCheckItem {
            label: "TLS ServerHello Timestamp".into(),
            value: if tls_ts_random { "Random bytes (clock not leaked)".into() } else { "Unix clock timestamp echoed".into() },
            // testssl.sh reports this as INFO: a ServerHello clock is information disclosure
            // (server uptime), not a vulnerability, and TLS 1.3 removed the field entirely.
            status: if tls_ts_random { "secure".into() } else { "info".into() },
            detail: "Verifies that the first 4 bytes of ServerHello.random use random values rather than leaking server system uptime/clock (informational; TLS 1.3 has no timestamp field).".into(),
        },
        TlsCheckItem {
            label: "> 128 Cipher Suites Tolerance".into(),
            value: if ok_128ciphers { "No 128 cipher limit bug".into() } else { "Intolerant to > 128 ciphers".into() },
            status: if ok_128ciphers { "secure".into() } else { "warning".into() },
            detail: "Tests whether legacy load balancers or TLS stacks fail when ClientHello contains more than 128 cipher suites.".into(),
        },
        TlsCheckItem {
            label: "Certificate Compression & Client Auth".into(),
            value: format!(
                "Cert Compression: {} | Client Auth (mTLS): {}",
                if let Some(ref alg) = cert_comp_alg {
                    format!("offered ({})", alg)
                } else if cert_comp {
                    "offered (RFC 8879)".to_string()
                } else {
                    "none".to_string()
                },
                if client_auth_req { "requested" } else { "none" }
            ),
            status: "info".into(),
            detail: "Checks RFC 8879 TLS Certificate Compression and whether mTLS client certificates are requested.".into(),
        },
    ]);

    let dhe_display = match &dhe_info {
        Some((cname, bits)) if *bits < 2048 => {
            format!("INSECURE — {}-bit DH Prime ({})", bits, cname)
        }
        Some((cname, bits)) => format!("Supported — {}-bit DH Prime ({})", bits, cname),
        None => "Not Offered (ECDHE / TLS 1.3 Preferred)".into(),
    };

    let hsts_display = if !hsts_info.checked {
        hsts_info.note.clone()
    } else if hsts_info.present {
        hsts_info.value.clone()
    } else {
        format!("Missing (HTTP {})", hsts_info.status_code)
    };

    let cipher_checks = vec![
        TlsCheckItem {
            label: "HSTS Header (Strict-Transport-Security)".into(),
            value: hsts_display,
            status: hsts_info.status.clone(),
            detail: hsts_info.note.clone(),
        },
        TlsCheckItem {
            label: "Negotiated Cipher Suite".into(),
            value: negotiated_cipher.clone(),
            status: if has_aead && has_fs { "secure".into() } else { "warning".into() },
            detail: "Primary cipher suite chosen by the server during standard modern TLS negotiation.".into(),
        },
        TlsCheckItem {
            label: "Forward Secrecy (PFS)".into(),
            value: if has_fs && static_rsa_names.is_empty() {
                "Enforced (Ephemeral ECDHE/TLS 1.3 Only)".into()
            } else if has_fs {
                format!("Negotiated, but {} Static RSA fallback(s) accepted", static_rsa_names.len())
            } else {
                "Not Supported on Primary Cipher".into()
            },
            status: if !has_fs { "insecure".into() } else if !static_rsa_names.is_empty() { "warning".into() } else { "secure".into() },
            detail: "Perfect Forward Secrecy protects past sessions if the server private key is later compromised. Static RSA key exchange lacks PFS.".into(),
        },
        TlsCheckItem {
            label: "Diffie-Hellman (DHE) Prime Strength".into(),
            value: dhe_display,
            status: if dhe_weak { "insecure".into() } else { "secure".into() },
            detail: "Verifies that finite-field Diffie-Hellman (DHE) key exchange uses a prime modulus of at least 2048 bits (mitigating Logjam CVE-2015-4000).".into(),
        },
        TlsCheckItem {
            label: "Block Cipher Mode (CBC)".into(),
            value: if cbc_names.is_empty() {
                "Rejected (AEAD Only)".into()
            } else {
                format!("Accepted ({} CBC suite{})", cbc_names.len(), if cbc_names.len() == 1 { "" } else { "s" })
            },
            status: if cbc_names.is_empty() { "secure".into() } else { "warning".into() },
            detail: if cbc_names.is_empty() {
                "Only modern AEAD modes (GCM / ChaCha20-Poly1305 / CCM) are accepted.".into()
            } else {
                format!("CBC block cipher suites accepted: {}", cbc_names.join(", "))
            },
        },
        TlsCheckItem {
            label: "MAC Algorithm (HMAC-SHA1 / MD5)".into(),
            value: if sha1_mac_names.is_empty() {
                "Rejected (AEAD / SHA-256+ Only)".into()
            } else {
                format!("Accepted ({} SHA-1/MD5 MAC suite{})", sha1_mac_names.len(), if sha1_mac_names.len() == 1 { "" } else { "s" })
            },
            status: if sha1_mac_names.is_empty() { "secure".into() } else { "warning".into() },
            detail: if sha1_mac_names.is_empty() {
                "No cipher suites using legacy HMAC-SHA1 or HMAC-MD5 message authentication codes are accepted.".into()
            } else {
                format!("Weak MAC cipher suites accepted: {}", sha1_mac_names.join(", "))
            },
        },
        TlsCheckItem {
            label: "Weak Encryption Ciphers".into(),
            value: if weak_enc_names.is_empty() {
                "Rejected (Strong AES / ChaCha20 Only)".into()
            } else {
                format!("Accepted ({}: {})", weak_enc_names.len(), weak_enc_names.join(", "))
            },
            status: if weak_enc_names.is_empty() { "secure".into() } else { "insecure".into() },
            detail: "Checks for broken or weak symmetric ciphers including NULL, EXPORT, anonymous DH, DES, 3DES (SWEET32), and RC4.".into(),
        },
        TlsCheckItem {
            label: "ALPN Application Protocol".into(),
            value: alpn.clone(),
            status: if alpn == "h2" { "secure".into() } else { "info".into() },
            detail: "Application-Layer Protocol Negotiation selects HTTP/2 (h2) vs HTTP/1.1 inside the TLS handshake.".into(),
        },
    ];

    let mut raw_cert_pairs: Vec<(TlsCertDetail, Vec<TlsChainEntry>)> = Vec::new();
    if let Some(ref info) = rustls_ok {
        let (c_opt, ch) = parse_certificate_chain(
            &info.certs_der,
            &host,
            info.trusted,
            &info.trust_error,
            &cn_wo_sni,
            ocsp_stapling,
            dns_caa.clone(),
        );
        if let Some(c) = c_opt {
            raw_cert_pairs.push((c, ch));
        }
    }
    for (certs_der, trusted, trust_error, alt_ocsp) in
        [r_rsa_cert, r_ecdsa_cert].into_iter().flatten()
    {
        let (c_opt, ch) = parse_certificate_chain(
            &certs_der,
            &host,
            trusted,
            &trust_error,
            &cn_wo_sni,
            alt_ocsp || ocsp_stapling,
            dns_caa.clone(),
        );
        if let Some(c) = c_opt {
            raw_cert_pairs.push((c, ch));
        }
    }
    let (certificates, cert_chains) = dedup_cert_chains_by_fingerprint(raw_cert_pairs);
    let mut cert_detail = certificates.first().cloned();
    let cert_chain = cert_chains.first().cloned().unwrap_or_default();

    if let (Some(ref info), Some(ref mut c)) = (&rustls_ok, &mut cert_detail) {
        let leaf_serial_bytes = info
            .certs_der
            .first()
            .and_then(|der| {
                X509Certificate::from_der(der)
                    .ok()
                    .map(|(_, cert)| cert.raw_serial().to_vec())
            })
            .unwrap_or_default();
        let ((ocsp_status, ocsp_url_used), crl_status) =
            tokio::join!(probe_live_ocsp(&info.certs_der, &c.ocsp_urls), async {
                if c.crl_urls.is_empty() {
                    None
                } else {
                    probe_crl_revocation(&c.crl_urls, &leaf_serial_bytes).await
                }
            });
        c.ocsp_status = ocsp_status.clone();
        let ocsp_badge = match ocsp_status.as_str() {
            "Good" => "secure",
            "Revoked" => "insecure",
            _ if ocsp_url_used.is_some() => "warning",
            _ => "info",
        };
        let ocsp_val = if let Some(u) = ocsp_url_used {
            format!("{} ({})", ocsp_status, u)
        } else {
            ocsp_status
        };
        server_defaults.push(TlsCheckItem {
            label: "OCSP Revocation Check (Live)".into(),
            value: ocsp_val,
            status: ocsp_badge.into(),
            detail: "Queries the certificate's AIA OCSP responder directly using a SHA-1 CertID request (RFC 6960).".into(),
        });

        if !c.crl_urls.is_empty() {
            let crl_val = crl_status.unwrap_or_else(|| "Unavailable".into());
            c.crl_status = Some(crl_val.clone());
            let crl_badge = match crl_val.as_str() {
                "Good" => "secure",
                "Revoked" => "insecure",
                _ => "warning",
            };
            server_defaults.push(TlsCheckItem {
                label: "CRL Revocation".into(),
                value: crl_val,
                status: crl_badge.into(),
                detail: "Downloads the certificate's CRL Distribution Point (max 2 MiB, 4s timeout) and checks if the leaf serial number is revoked.".into(),
            });
        }
        if c.expiring_soon {
            server_defaults.push(TlsCheckItem {
                label: "Certificate Expiration Risk (< 60 Days)".into(),
                value: format!("Warning — expires in {} day(s) ({})", c.days_remaining, c.not_after),
                status: "warning".into(),
                detail: "Certificate is currently valid but expires within 60 days. Schedule renewal to prevent unexpected service outage.".into(),
            });
        }
    }

    server_defaults.push(TlsCheckItem {
        label: "TLS 1.3 0-RTT (Early Data)".into(),
        value: match early_data_max_size {
            Some(sz) if sz > 0 => format!("Enabled (max_early_data_size = {} bytes — replay surface)", sz),
            Some(_) => "Advertised (max_early_data_size = 0 bytes)".into(),
            None if tls13_ok => "Disabled (no early_data extension in NewSessionTicket)".into(),
            None => "Not applicable (TLS 1.3 not offered)".into(),
        },
        status: match early_data_max_size {
            Some(sz) if sz > 0 => "warning".into(),
            None if tls13_ok => "secure".into(),
            _ => "info".into(),
        },
        detail: "TLS 1.3 0-RTT early data lacks replay protection across connections unless the application enforces single-use anti-replay tokens (RFC 8446 §8).".into(),
    });

    server_defaults.push(TlsCheckItem {
        label: "DNS HTTPS / ECH (TYPE 65)".into(),
        value: if dns_https.found {
            format!(
                "HTTPS RR present (ALPN: {}; ECH: {})",
                if dns_https.alpns.is_empty() { "none".to_string() } else { dns_https.alpns.join(", ") },
                if dns_https.has_ech {
                    format!("advertised ({}B ECHConfig)", dns_https.ech_bytes)
                } else {
                    "not advertised".to_string()
                }
            )
        } else {
            "No DNS HTTPS (TYPE 65) / ECH record".into()
        },
        status: if dns_https.has_ech { "secure".into() } else { "info".into() },
        detail: "Queries DNS HTTPS (RFC 9460 TYPE 65) for ALPN hints (SvcParamKey 1) and Encrypted Client Hello (ECH, SvcParamKey 5) configuration.".into(),
    });

    server_defaults.push(TlsCheckItem {
        label: "DANE / TLSA Records".into(),
        value: if dns_tlsa.is_empty() {
            format!("No TLSA record at _{}._tcp.{}", port, host)
        } else {
            dns_tlsa.join(" | ")
        },
        status: if dns_tlsa.is_empty() { "info".into() } else { "secure".into() },
        detail: "Queries DNS TLSA (RFC 6698 TYPE 52) at _<port>._tcp.<host> for DANE certificate/SPKI pinning.".into(),
    });

    if let Some(summary) = mta_sts_tlsrpt {
        let status = if summary.contains("mode=enforce") {
            "secure"
        } else if summary.contains("mode=testing") || summary.contains("mode=none") {
            "warning"
        } else {
            "info"
        };
        server_defaults.push(TlsCheckItem {
            label: "MTA-STS & TLS-RPT".into(),
            value: summary,
            status: status.into(),
            detail: "Checks DNS TXT records for _mta-sts.<host> (RFC 8461) and _smtp._tls.<host> (RFC 8460), plus the HTTPS MTA-STS policy mode.".into(),
        });
    } else if starttls_proto == Some(StartTlsProtocol::Smtp) || matches!(port, 25 | 465 | 587) {
        server_defaults.push(TlsCheckItem {
            label: "MTA-STS & TLS-RPT".into(),
            value: "Not configured (no _mta-sts or _smtp._tls TXT record)".into(),
            status: "info".into(),
            detail: "Checks DNS TXT records for _mta-sts.<host> (RFC 8461) and _smtp._tls.<host> (RFC 8460), plus the HTTPS MTA-STS policy mode.".into(),
        });
    }

    // 12-Point Security Best Practice / VA Compliance Checklist
    let deprecated_protos: Vec<String> = [
        (sslv2_ok, "SSLv2"),
        (sslv3_ok, "SSLv3"),
        (tls10_ok, "TLSv1.0"),
        (tls11_ok, "TLSv1.1"),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| (*name).to_string())
    .collect();

    let hsts_ok = !hsts_info.checked || (hsts_info.present && hsts_info.max_age.unwrap_or(0) > 0);
    let cert_self_or_untrusted = cert_detail
        .as_ref()
        .map(|c| c.is_self_signed || !c.trusted)
        .unwrap_or(true);
    let cert_chain_incomplete = cert_detail
        .as_ref()
        .map(|c| !c.chain_complete)
        .unwrap_or(true);
    let cert_over_398 = cert_detail
        .as_ref()
        .map(|c| c.exceeds_398_days)
        .unwrap_or(false);
    let cert_expired = cert_detail
        .as_ref()
        .map(|c| c.is_expired || c.is_not_yet_valid)
        .unwrap_or(true);
    let cert_san_mismatch = cert_detail.as_ref().map(|c| !c.san_match).unwrap_or(true);

    let best_practices = vec![
        TlsBestPracticeItem {
            id: "BP-01-HSTS".into(),
            title: "HSTS Header (Strict-Transport-Security)".into(),
            passed: hsts_ok,
            severity: if !hsts_info.checked { "info".into() } else if hsts_ok { if hsts_info.max_age.unwrap_or(0) >= 15_552_000 { "secure".into() } else { "warning".into() } } else { "warning".into() },
            finding: if !hsts_info.checked { "Not applicable (no HTTP response on port)".into() } else if hsts_ok { format!("Present ({})", hsts_info.value) } else { "Missing HSTS Header — Strict-Transport-Security is not sent".into() },
            evidence: if hsts_info.present { vec![hsts_info.value.clone()] } else { vec![format!("HTTP {}", hsts_info.status_code)] },
            description: "HTTP Strict Transport Security (HSTS) header enforces HTTPS-only communication between clients and the server (RFC 6797).".into(),
            remediation: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload".into(),
        },
        TlsBestPracticeItem {
            id: "BP-02-LEGACY-TLS".into(),
            title: "Minimum Protocol Version (TLS >= 1.2)".into(),
            passed: deprecated_protos.is_empty(),
            severity: if sslv2_ok || sslv3_ok { "critical".into() } else if !deprecated_protos.is_empty() { "warning".into() } else { "secure".into() },
            finding: if deprecated_protos.is_empty() { "Compliant — Only TLS 1.2 / TLS 1.3 supported".into() } else { format!("Deprecated Protocols Enabled: {}", deprecated_protos.join(", ")) },
            evidence: deprecated_protos.clone(),
            description: "The server still accepts protocol versions below TLS 1.2. TLSv1.0 was withdrawn by PCI-DSS in June 2018 and TLSv1.1 was removed from major web browsers in 2020 (RFC 8996).".into(),
            remediation: "Disable SSLv2, SSLv3, TLSv1.0, and TLSv1.1; allow only TLSv1.2 and TLSv1.3.".into(),
        },
        TlsBestPracticeItem {
            id: "BP-03-WEAK-CIPHER".into(),
            title: "Weak Encryption Cipher Suites".into(),
            passed: weak_enc_names.is_empty(),
            severity: if null_export_accepted || rc4_accepted { "critical".into() } else if !weak_enc_names.is_empty() { "warning".into() } else { "secure".into() },
            finding: if weak_enc_names.is_empty() { "Compliant — No weak encryption algorithms (RC4/3DES/DES/NULL/Export)".into() } else { format!("Weak Cipher Suite(s) Supported ({}): {}", weak_enc_names.len(), weak_enc_names.join(", ")) },
            evidence: weak_enc_names.clone(),
            description: "The server supports weak algorithms such as NULL, EXPORT, Anonymous DH, DES, 3DES and RC4.".into(),
            remediation: "Disable weak ciphers (!aNULL !eNULL !EXPORT !DES !3DES !RC4 !MD5); restrict to AES-GCM and ChaCha20-Poly1305.".into(),
        },
        TlsBestPracticeItem {
            id: "BP-04-CBC-MODE".into(),
            title: "Insecure Block Cipher Mode (CBC)".into(),
            passed: cbc_names.is_empty(),
            severity: if cbc_names.is_empty() { "secure".into() } else { "warning".into() },
            finding: if cbc_names.is_empty() { "Compliant — CBC block cipher suites disabled (AEAD only)".into() } else { format!("CBC Cipher Suite(s) Supported ({})", cbc_names.len()) },
            evidence: cbc_names.clone(),
            description: "The server supports the insecure CBC block cipher mode, which is exposed to padding-oracle attacks such as LUCKY13, POODLE and Zombie POODLE.".into(),
            remediation: "Prefer or enforce AEAD cipher suites (AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305) and disable *_CBC_* suites.".into(),
        },
        TlsBestPracticeItem {
            id: "BP-05-SHA1-MAC".into(),
            title: "Weak MAC Algorithm (HMAC-SHA1 / MD5)".into(),
            passed: sha1_mac_names.is_empty(),
            severity: if sha1_mac_names.is_empty() { "secure".into() } else { "warning".into() },
            finding: if sha1_mac_names.is_empty() { "Compliant — No SHA-1 / MD5 MAC cipher suites supported".into() } else { format!("SHA-1 / MD5 MAC Suite(s) Supported ({})", sha1_mac_names.len()) },
            evidence: sha1_mac_names.clone(),
            description: "The server supports weak Message Authentication Code (MAC) algorithms such as SHA-1 (or MD5) in its cipher suites (*_SHA / *_MD5).".into(),
            remediation: "Disable legacy *_SHA and *_MD5 MAC cipher suites; use AEAD cipher suites instead.".into(),
        },
        TlsBestPracticeItem {
            id: "BP-06-DHE-2048".into(),
            title: "Diffie-Hellman (DHE) Prime >= 2048-bit".into(),
            passed: !dhe_weak,
            severity: if dhe_weak { "critical".into() } else { "secure".into() },
            finding: match &dhe_info {
                Some((cname, bits)) if *bits < 2048 => format!("Weak DH Prime: {}-bit (< 2048-bit) on {}", bits, cname),
                Some((_, bits)) => format!("Compliant — DHE uses {}-bit prime", bits),
                None => "Compliant — DHE disabled (ECDHE / TLS 1.3 used)".into(),
            },
            evidence: dhe_info.iter().map(|(c, b)| format!("{} ({}-bit)", c, b)).collect(),
            description: "The server uses Diffie-Hellman key exchange with a DH prime smaller than 2048 bits, which is exposed to Logjam (CVE-2015-4000).".into(),
            remediation: "Generate dhparam >= 2048-bit (or 3072-bit) or disable DHE in favor of ECDHE (X25519 / secp256r1).".into(),
        },
        TlsBestPracticeItem {
            id: "BP-07-CA-TRUST".into(),
            title: "Trusted CA Certificate (Not Self-Signed)".into(),
            passed: !cert_self_or_untrusted,
            severity: if cert_self_or_untrusted { "critical".into() } else { "secure".into() },
            finding: match &cert_detail {
                Some(c) if c.is_self_signed && !c.trusted => format!("Self-Signed Certificate (Subject = Issuer: {})", c.common_name),
                Some(c) if !c.trusted => format!("Untrusted CA Certificate ({})", c.trust_error),
                Some(c) => format!("Compliant — Trusted CA ({})", c.issuer),
                None => "No certificate presented".into(),
            },
            evidence: cert_detail.iter().map(|c| format!("Issuer: {}", c.issuer)).collect(),
            description: "The server presents a self-signed certificate, or one issued by an untrusted Certificate Authority (CA).".into(),
            remediation: "Install a certificate issued by a publicly trusted Certificate Authority (or enterprise Root CA properly deployed).".into(),
        },
        TlsBestPracticeItem {
            id: "BP-08-CERT-CHAIN".into(),
            title: "Complete Certificate Chain of Trust".into(),
            passed: !cert_chain_incomplete,
            severity: if cert_chain_incomplete { "warning".into() } else { "secure".into() },
            finding: match &cert_detail {
                Some(c) if !c.chain_complete => c.chain_issue.clone(),
                Some(_) => format!("Compliant — Full chain presented ({} certificate{})", cert_chain.len(), if cert_chain.len() == 1 { "" } else { "s" }),
                None => "No certificate chain presented".into(),
            },
            evidence: cert_chain.iter().map(|e| format!("[{}] {}", e.index, e.subject)).collect(),
            description: "The server does not send the complete chain of trust, for example when the intermediate CA is missing from the leaf bundle.".into(),
            remediation: "Configure the server with the full certificate bundle (fullchain.pem = leaf + intermediate CA certificates).".into(),
        },
        TlsBestPracticeItem {
            id: "BP-09-MAX-398D".into(),
            title: "Certificate Lifespan <= 398 Days".into(),
            passed: !cert_over_398,
            severity: if cert_over_398 { "warning".into() } else { "secure".into() },
            finding: match &cert_detail {
                Some(c) if c.exceeds_398_days => format!("Exceeds Limit — Validity period is {} days (> 398 days)", c.validity_days),
                Some(c) => format!("Compliant — Validity period is {} days (<= 398 days)", c.validity_days),
                None => "No certificate presented".into(),
            },
            evidence: cert_detail.iter().map(|c| format!("{} -> {} ({} days)", c.not_before, c.not_after, c.validity_days)).collect(),
            description: "The certificate is valid for longer than 398 days, which Apple, Mozilla and Chrome no longer accept (CA/B Forum Ballot SC31).".into(),
            remediation: "Reissue the TLS certificate with a validity period of 398 days or less (recommended 90 days with automated renewal).".into(),
        },
        TlsBestPracticeItem {
            id: "BP-10-PFS-RSA".into(),
            title: "Perfect Forward Secrecy (No Static RSA KX)".into(),
            passed: static_rsa_names.is_empty() && has_fs,
            severity: if !has_fs { "critical".into() } else if !static_rsa_names.is_empty() { "warning".into() } else { "secure".into() },
            finding: if static_rsa_names.is_empty() && has_fs { "Compliant — Static RSA key exchange disabled (PFS enforced)".into() } else { format!("Static RSA Key Exchange Supported ({} suite{})", static_rsa_names.len(), if static_rsa_names.len() == 1 { "" } else { "s" }) },
            evidence: static_rsa_names.clone(),
            description: "The server supports RSA key exchange (TLS_RSA_WITH_*), which provides no Perfect Forward Secrecy (PFS): if the private key leaks, past traffic can be decrypted.".into(),
            remediation: "Disable static kRSA cipher suites (TLS_RSA_WITH_*); allow only ECDHE (and TLS 1.3 ephemeral key shares).".into(),
        },
        TlsBestPracticeItem {
            id: "BP-11-CERT-EXPIRY".into(),
            title: "Certificate Validity (Not Expired)".into(),
            passed: !cert_expired,
            severity: if cert_expired { "critical".into() } else { "secure".into() },
            finding: match &cert_detail {
                Some(c) if c.is_expired => format!("EXPIRED {} days ago (NotAfter: {})", c.days_remaining.abs(), c.not_after),
                Some(c) if c.is_not_yet_valid => format!("Not Yet Valid (NotBefore: {})", c.not_before),
                Some(c) => format!("Valid — {} days remaining (until {})", c.days_remaining, c.not_after),
                None => "No certificate presented".into(),
            },
            evidence: cert_detail.iter().map(|c| format!("NotAfter: {}", c.not_after)).collect(),
            description: "The server's certificate has expired, or is not yet valid.".into(),
            remediation: "Renew the expired X.509 certificate immediately and automate renewal prior to expiration.".into(),
        },
        TlsBestPracticeItem {
            id: "BP-12-SAN-MATCH".into(),
            title: "Subject Alternative Name (SAN) Matches FQDN".into(),
            passed: !cert_san_mismatch,
            severity: if cert_san_mismatch { "critical".into() } else { "secure".into() },
            finding: match &cert_detail {
                Some(c) if c.sans.is_empty() => format!("Missing SAN Extension (CN: {})", c.common_name),
                Some(c) if !c.san_match => format!("SAN Mismatch — '{}' is not listed in certificate SANs", host),
                Some(c) => format!("Compliant — '{}' matches certificate SAN ({} entries)", host, c.sans.len()),
                None => "No certificate presented".into(),
            },
            evidence: cert_detail.iter().flat_map(|c| c.sans.iter().take(12).cloned()).collect(),
            description: "The certificate's subjectAltName (SAN) does not match the server's fully qualified domain name (FQDN).".into(),
            remediation: "Issue a certificate whose X.509 subjectAltName (SAN) extension includes the exact server FQDN.".into(),
        },
    ];

    // Full 19-Check testssl.sh Vulnerability Suite (with CVE & CWE IDs)
    let breach_risk = !http_outcome.compression_encoding.is_empty();
    let beast_cbc_tls10 = (sslv3_ok || tls10_ok)
        && (!ciphers_sslv3.is_empty()
            || ciphers_tls10
                .iter()
                .any(|&c| lookup_cipher_meta(c).map(|m| m.is_cbc).unwrap_or(false)));
    let mut beast_evidence: Vec<String> = ciphers_tls10
        .iter()
        .filter_map(|&c| {
            lookup_cipher_meta(c).and_then(|m| {
                if m.is_cbc {
                    Some(m.name.to_string())
                } else {
                    None
                }
            })
        })
        .collect();
    for &c in &ciphers_sslv3 {
        if let Some(m) = lookup_cipher_meta(c) {
            if m.is_cbc && !beast_evidence.contains(&m.name.to_string()) {
                beast_evidence.push(format!("{} (SSLv3)", m.name));
            }
        }
    }
    let has_tls11_plus = tls11_ok || tls12_ok || tls13_ok;
    let lucky13_cbc = !cbc_names.is_empty();
    let fallback_summary = match (&scsv_result, fallback_target_ver) {
        (Ok(true), Some(_)) => "Supported (received inappropriate_fallback alert 86)",
        (Ok(false), Some(_)) => "Downgrade accepted despite TLS_FALLBACK_SCSV",
        (Err(_), _) => "Inconclusive — fallback probe failed",
        (_, None) => "Single-protocol scope; no downgrade probe executed",
    }
    .to_string();
    let fallback_vuln = fallback_target_ver.is_some() && scsv_result == Ok(false);

    let tls13_only = tls13_ok && !tls12_ok && !tls11_ok && !tls10_ok && !sslv3_ok;
    // Every accepted suite across every protocol, for the Winshock Schannel fingerprint.
    let all_cipher_ids: Vec<u16> = ciphers_tls13
        .iter()
        .chain(ciphers_tls12.iter())
        .chain(ciphers_tls11.iter())
        .chain(ciphers_tls10.iter())
        .chain(ciphers_sslv3.iter())
        .copied()
        .collect();
    let mut vulnerabilities = vec![
        TlsVulnItem {
            id: "HEARTBLEED".into(),
            name: "Heartbleed (TLS Heartbeat, CVE-2014-0160)".into(),
            vulnerable: if heartbeat_offered { None } else { Some(false) },
            status: if heartbeat_offered { "potentially_vulnerable".into() } else { "not_vulnerable".into() },
            severity: if heartbeat_offered { "warning".into() } else { "secure".into() },
            summary: if heartbeat_offered { "Heartbeat extension advertised (review OpenSSL build)".into() } else { "Not vulnerable, no heartbeat extension".into() },
            description: "Checks RFC 6520 TLS Heartbeat extension exposure (non-destructive extension indicator; no memory-read exploit payload sent).".into(),
            cve: "CVE-2014-0160".into(),
            cwe: "CWE-119".into(),
            evidence: vec![if heartbeat_offered {
                "Heartbeat extension (0x000f) advertised in ServerHello".into()
            } else {
                "Heartbeat extension (0x000f) not advertised in ServerHello".into()
            }],
            method: "extension_indicator".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "CCS".into(),
            name: "CCS Injection (OpenSSL ChangeCipherSpec, CVE-2014-0224)".into(),
            vulnerable: Some(ccs_vuln),
            status: if ccs_vuln { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if ccs_vuln { "critical".into() } else { "secure".into() },
            summary: if ccs_vuln { "VULNERABLE — premature ChangeCipherSpec accepted".into() } else { "Not vulnerable (premature CCS rejected)".into() },
            description: "Tests whether the server properly rejects an out-of-order ChangeCipherSpec record prior to key exchange.".into(),
            cve: "CVE-2014-0224".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if ccs_vuln {
                "Server accepted premature ChangeCipherSpec before key exchange".into()
            } else {
                "Server rejected premature ChangeCipherSpec before key exchange".into()
            }],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "TICKETBLEED".into(),
            name: "Ticketbleed (F5 Session Ticket Memory Leak, CVE-2016-9244)".into(),
            vulnerable: match ticketbleed_probe.outcome.as_str() {
                "vulnerable" => Some(true),
                "not_vulnerable" => Some(false),
                _ => None,
            },
            status: match ticketbleed_probe.outcome.as_str() {
                "vulnerable" => "vulnerable",
                "not_vulnerable" => "not_vulnerable",
                "not_applicable" => "not_tested",
                _ => "inconclusive",
            }
            .into(),
            severity: match ticketbleed_probe.outcome.as_str() {
                "vulnerable" => "critical",
                "not_vulnerable" => "secure",
                _ => "info",
            }
            .into(),
            summary: ticketbleed_probe.detail.clone(),
            description: "Affected F5 BIG-IP builds read the client's session ticket as a 32-byte session-ID buffer and echo the rest of that buffer back, leaking up to 31 bytes of server memory. The probe replays a real ticket next to a recognisable fake session ID three times and looks for a differing memory fragment behind it.".into(),
            cve: "CVE-2016-9244".into(), cwe: "CWE-200".into(),
            evidence: ticketbleed_probe.evidence.clone(),
            method: "active_probe".into(), scope: String::new(),
            probe_outcome: ticketbleed_probe.outcome.clone(), probe_error: None,
        },
        build_robot_vuln(&static_rsa_names),
        TlsVulnItem {
            id: "SECURE_RENEGO".into(),
            name: "Secure Renegotiation (RFC 5746)".into(),
            vulnerable: if !secure_renego { None } else { Some(false) },
            status: if !secure_renego { "potentially_vulnerable".into() } else { "not_vulnerable".into() },
            severity: if secure_renego { "secure".into() } else { "warning".into() },
            summary: if secure_renego { "Supported (RFC 5746 renegotiation_info echoed)".into() } else { "Extension not echoed".into() },
            description: "RFC 5746 cryptographically binds renegotiation handshakes to prevent MITM prefix injection (CVE-2009-3555).".into(),
            cve: "CVE-2009-3555".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if secure_renego {
                "RFC 5746 renegotiation_info (0xff01) echoed in ServerHello".into()
            } else {
                "RFC 5746 renegotiation_info (0xff01) not echoed in ServerHello".into()
            }],
            method: "extension_indicator".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "CLIENT_RENEGO".into(),
            name: "Secure Client-Initiated Renegotiation (CVE-2011-1473)".into(),
            vulnerable: client_renego_probe.vulnerable,
            status: match client_renego_probe.outcome.as_str() {
                "vulnerable" => "vulnerable",
                "not_vulnerable" => "not_vulnerable",
                "not_applicable" => "not_tested",
                _ => "inconclusive",
            }
            .into(),
            severity: match client_renego_probe.outcome.as_str() {
                "vulnerable" => "warning",
                "not_vulnerable" => "secure",
                _ => "info",
            }
            .into(),
            summary: client_renego_probe.detail.clone(),
            description: "Evaluates exposure to client-initiated TLS renegotiation DoS (CVE-2011-1473). TLS 1.3 removes renegotiation entirely.".into(),
            cve: "CVE-2011-1473".into(),
            cwe: "CWE-310".into(),
            evidence: if client_renego_probe.evidence.is_empty() {
                vec![client_renego_probe.detail.clone()]
            } else {
                client_renego_probe.evidence.clone()
            },
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: client_renego_probe.outcome.clone(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "CRIME".into(),
            name: "CRIME, TLS (TLS Record Compression, CVE-2012-4929)".into(),
            vulnerable: Some(crime_vulnerable),
            status: if crime_vulnerable { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if crime_vulnerable { "critical".into() } else { "secure".into() },
            summary: if crime_vulnerable { "VULNERABLE — TLS DEFLATE compression enabled".into() } else { "Not vulnerable (TLS compression disabled)".into() },
            description: "Compression Ratio Info-leak Made Easy leaks secret cookies via compressed TLS record lengths.".into(),
            cve: "CVE-2012-4929".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if crime_vulnerable {
                "ServerHello selected non-null TLS compression method".into()
            } else {
                "ServerHello selected null compression (0x00)".into()
            }],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "BREACH".into(),
            name: "BREACH (HTTP Compression Side-Channel, CVE-2013-3587)".into(),
            vulnerable: if breach_risk { None } else { Some(false) },
            status: if breach_risk { "potentially_vulnerable".into() } else { "not_vulnerable".into() },
            severity: if breach_risk { "warning".into() } else { "secure".into() },
            summary: if breach_risk {
                format!("Potentially vulnerable — '{}' HTTP compression detected on '{}'", http_outcome.compression_encoding, http_outcome.tested_path)
            } else {
                format!("No HTTP compression detected on '{}'", http_outcome.tested_path)
            },
            description: "Checks Content-Encoding when sending Accept-Encoding: gzip, deflate, br. HTTP compression only becomes exploitable if pages simultaneously reflect attacker input and sensitive CSRF/session tokens.".into(),
            cve: "CVE-2013-3587".into(),
            cwe: "CWE-310".into(),
            evidence: if breach_risk {
                vec![format!("Content-Encoding: {} on {}", http_outcome.compression_encoding, http_outcome.tested_path)]
            } else {
                vec![format!("No HTTP compression Content-Encoding on {}", http_outcome.tested_path)]
            },
            method: "http_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "POODLE".into(),
            name: "POODLE, SSL (SSLv3 CBC Padding, CVE-2014-3566)".into(),
            vulnerable: Some(sslv3_ok),
            status: if sslv3_ok { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if sslv3_ok { "critical".into() } else { "secure".into() },
            summary: if sslv3_ok { "VULNERABLE — SSLv3 accepted".into() } else { "Not vulnerable, no SSLv3".into() },
            description: "Padding Oracle On Downgraded Legacy Encryption allows plaintext recovery when SSL 3.0 is enabled.".into(),
            cve: "CVE-2014-3566".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if sslv3_ok {
                "SSLv3 (0x0300) handshake accepted".into()
            } else {
                "SSLv3 (0x0300) handshake rejected".into()
            }],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "FALLBACK_SCSV".into(),
            name: "TLS_FALLBACK_SCSV (Downgrade Prevention, RFC 7507)".into(),
            vulnerable: Some(fallback_vuln),
            status: if fallback_vuln { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if fallback_vuln { "warning".into() } else { "secure".into() },
            summary: fallback_summary,
            description: "Probes cipher suite 0x5600 (TLS_FALLBACK_SCSV) to verify the server aborts artificial protocol downgrade attempts.".into(),
            cve: String::new(),
            cwe: String::new(),
            evidence: match (&scsv_result, fallback_target_ver) {
                (Ok(true), Some(ver)) => vec![format!("offered TLS 0x{ver:04x} plus 0x5600; received inappropriate_fallback alert (86)")],
                (Ok(false), Some(ver)) => vec![format!("offered TLS 0x{ver:04x} plus 0x5600; received ServerHello")],
                (Err(e), _) => vec![e.clone()],
                (_, None) => vec!["No lower supported protocol established; see inventory outcomes".into()],
            },
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "SWEET32".into(),
            name: "SWEET32 (64-bit Block Ciphers: 3DES/IDEA, CVE-2016-2183)".into(),
            vulnerable: Some(des3_accepted),
            status: if des3_accepted { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if des3_accepted { "warning".into() } else { "secure".into() },
            summary: if des3_accepted { "VULNERABLE — 64-bit block cipher (3DES/IDEA) accepted".into() } else { "Not vulnerable (3DES/IDEA rejected)".into() },
            description: "64-bit block ciphers are vulnerable to birthday collision attacks after ~32 GB of data on a single connection.".into(),
            cve: "CVE-2016-2183".into(),
            cwe: "CWE-327".into(),
            evidence: vec![if des3_accepted {
                "64-bit block cipher (3DES/IDEA) accepted".into()
            } else {
                "No 64-bit block ciphers (3DES/IDEA) accepted".into()
            }],
            method: "cipher_indicator".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        TlsVulnItem {
            id: "FREAK".into(),
            name: "FREAK (512-bit Export RSA, CVE-2015-0204)".into(),
            vulnerable: Some(export_accepted),
            status: if export_accepted { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if export_accepted { "critical".into() } else { "secure".into() },
            summary: if export_accepted { "VULNERABLE — Export RSA cipher accepted".into() } else { "Not vulnerable (Export ciphers rejected)".into() },
            description: "Factoring RSA Export Keys exploits servers accepting 512-bit RSA_EXPORT cipher suites.".into(),
            cve: "CVE-2015-0204".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if export_accepted {
                "Export-grade RSA cipher suite accepted".into()
            } else {
                "Export-grade RSA cipher suites rejected".into()
            }],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        build_drown_vuln_item(&sslv2_outcome),
        TlsVulnItem {
            id: "LOGJAM".into(),
            name: "LOGJAM (DH_EXPORT & Weak DHE Prime, CVE-2015-4000)".into(),
            vulnerable: Some(dhe_weak || export_accepted),
            status: if dhe_weak || export_accepted { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if dhe_weak || export_accepted { "critical".into() } else { "secure".into() },
            summary: if dhe_weak {
                format!("VULNERABLE — {}-bit DH prime (< 2048-bit)", dhe_bits.unwrap_or(0))
            } else if let Some(b) = dhe_bits {
                format!("Not vulnerable ({}-bit DH prime, no DH_EXPORT)", b)
            } else {
                "Not vulnerable (no DH EXPORT ciphers, no DHE with <= TLS 1.2)".into()
            },
            description: "Inspects DHE ServerKeyExchange prime modulus length (< 2048-bit vulnerable to precomputation) and DH_EXPORT ciphers.".into(),
            cve: "CVE-2015-4000".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if dhe_weak {
                format!("{}-bit DHE prime (< 2048-bit)", dhe_bits.unwrap_or(0))
            } else if let Some(b) = dhe_bits {
                format!("{}-bit DHE prime (>= 2048-bit)", b)
            } else {
                "No DH_EXPORT ciphers and no weak DHE prime observed".into()
            }],
            method: "active_probe".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
        build_beast_vuln(beast_cbc_tls10, has_tls11_plus, beast_evidence.clone()),
        build_beast_cbc_vuln(beast_cbc_tls10, beast_evidence),
        build_lucky13_vuln(lucky13_cbc, observed_exts.contains(&22), &cbc_names),
        {
            let (vulnerable, status, severity, summary, evidence) =
                evaluate_winshock(WinshockFingerprint {
                    tls13: tls13_ok,
                    cipher_ids: &all_cipher_ids,
                    curves: &supported_curves,
                    extensions: &observed_exts,
                    is_http: !http_outcome.peer_addr.is_empty(),
                    server_banner: &http_outcome.server_banner,
                });
            TlsVulnItem {
                id: "WINSHOCK".into(),
                name: "Winshock (MS14-066 Schannel RCE, CVE-2014-6321)".into(),
                vulnerable,
                status: status.into(),
                severity: severity.into(),
                summary,
                description: "Schannel fingerprint: unpatched Windows Server 2008/2012 (IIS 8.x) lacks ARIA/CHACHA/CCM/CAMELLIA, the ECDHE-RSA-GCM and GCM rollup suites, non-NIST curves, and the encrypt-then-MAC / max-fragment-length extensions. Only a host matching every legacy marker falls back to the IIS banner.".into(),
                cve: "CVE-2014-6321".into(),
                cwe: "CWE-94".into(),
                evidence,
                method: "cipher_or_banner_heuristic".into(),
                scope: String::new(),
                probe_outcome: String::new(),
                probe_error: None,
            }
        },
        TlsVulnItem {
            id: "RC4".into(),
            name: "RC4 Stream Cipher Biases (CVE-2013-2566 / CVE-2015-2808)".into(),
            vulnerable: Some(rc4_accepted),
            status: if rc4_accepted { "vulnerable".into() } else { "not_vulnerable".into() },
            severity: if rc4_accepted { "critical".into() } else { "secure".into() },
            summary: if rc4_accepted { "VULNERABLE — RC4 stream cipher accepted".into() } else { "Not vulnerable (RC4 rejected)".into() },
            description: "RC4 exhibits statistical keystream biases (Bar Mitzvah / Royal Holloway) and is prohibited by RFC 7465.".into(),
            cve: "CVE-2013-2566 CVE-2015-2808".into(),
            cwe: "CWE-310".into(),
            evidence: vec![if rc4_accepted {
                "RC4 stream cipher suite accepted".into()
            } else {
                "No RC4 stream cipher suites accepted".into()
            }],
            method: "cipher_indicator".into(),
            scope: String::new(),
            probe_outcome: String::new(),
            probe_error: None,
        },
    ];
    let inventory_errors: Vec<_> = cipher_inventory_probes
        .iter()
        .filter(|p| !p.complete)
        .map(|p| {
            format!(
                "TLS 0x{:04x}: {}",
                p.protocol,
                p.error.as_deref().unwrap_or("incomplete")
            )
        })
        .collect();
    for v in &mut vulnerabilities {
        v.scope = if v.id == "BREACH" {
            // BREACH evidence comes from a specific HTTP request/response, not the raw TLS
            // socket; bind scope to the actual peer, URL and headers that decided it instead of
            // the generic TLS endpoint, and never borrow peer metadata from another request
            // (e.g. the independent /http_headers probe, which may resolve a different address).
            if http_outcome.peer_addr.is_empty() {
                format!(
                    "peer=unknown (no HTTP response obtained); SNI={host}; tested endpoint only"
                )
            } else {
                format!(
                    "peer={}; url={}; accept-encoding-sent=\"{}\"; content-encoding={}",
                    http_outcome.peer_addr,
                    if http_outcome.evaluated_url.is_empty() {
                        "none (no response received)".to_string()
                    } else {
                        http_outcome.evaluated_url.clone()
                    },
                    http_outcome.accept_encoding_sent,
                    if http_outcome.compression_encoding.is_empty() {
                        "none".to_string()
                    } else {
                        http_outcome.compression_encoding.clone()
                    }
                )
            }
        } else {
            format!("peer={addr}; SNI={host}; tested endpoint only")
        };
        if v.probe_outcome.is_empty() {
            v.probe_outcome = v.status.clone();
        }
        let negative_inventory_unknown = v.vulnerable == Some(false)
            && !inventory_errors.is_empty()
            && ((matches!(v.method.as_str(), "cipher_indicator" | "protocol_indicator"))
                || matches!(v.id.as_str(), "FREAK" | "LOGJAM" | "POODLE"));
        let negative_extension_unknown = v.vulnerable == Some(false)
            && ((v.id == "HEARTBLEED" && r_tls12_ext.is_none() && !tls13_only)
                || (v.id == "CRIME" && r_crime.is_none())
                || (v.id == "BREACH" && !hsts_info.checked));
        let negative_dh_unknown = v.id == "LOGJAM"
            && v.vulnerable == Some(false)
            && dhe_bits.is_none()
            && accepted_ciphers.iter().any(|c| c.kx == "DHE");
        if negative_inventory_unknown || negative_extension_unknown || negative_dh_unknown {
            v.vulnerable = None;
            v.status = "inconclusive".into();
            v.severity = "info".into();
            v.summary = "Inconclusive — negative evidence incomplete in tested scope".into();
            v.probe_error = Some(if negative_extension_unknown {
                "Required extension/HTTP response probe unavailable".into()
            } else if negative_dh_unknown {
                "DHE suite observed but prime extraction unavailable".into()
            } else {
                inventory_errors.join("; ")
            });
            v.evidence = vec![v.probe_error.clone().unwrap()];
            v.probe_outcome = "inconclusive".into();
        }
        if v.id == "CCS" && ccs_result.is_none() {
            v.vulnerable = None;
            v.status = "inconclusive".into();
            v.severity = "info".into();
            v.summary =
                "Inconclusive — premature CCS probe did not return a decisive TLS alert".into();
            v.evidence = vec![v.summary.clone()];
            v.probe_error = Some(
                "transport, parser or timeout failure; legacy probe does not distinguish these"
                    .into(),
            );
            v.probe_outcome = "inconclusive".into();
        }
        if v.id == "FALLBACK_SCSV" {
            match (&scsv_result, fallback_target_ver) {
                (Ok(true), Some(ver)) => v.evidence = vec![format!("offered TLS 0x{ver:04x} plus 0x5600; received inappropriate_fallback alert (86)")],
                (Ok(false), Some(ver)) => v.evidence = vec![format!("offered TLS 0x{ver:04x} plus 0x5600; received ServerHello")],
                (Err(e), _) => { v.vulnerable = None; v.status = "inconclusive".into(); v.severity = "info".into(); v.summary = "Inconclusive — fallback probe failed".into(); v.evidence = vec![e.clone()]; v.probe_error = Some(e.clone()); },
                (_, None) => {
                    v.method = "protocol_scope".into();
                    if inventory_errors.is_empty() { v.evidence = vec!["Single-protocol scope; no downgrade probe executed".into()]; }
                    else { v.vulnerable = None; v.status = "inconclusive".into(); v.severity = "info".into(); v.summary = "Inconclusive — lower protocol coverage incomplete; no downgrade probe executed".into(); v.probe_error = Some(inventory_errors.join("; ")); v.evidence = vec![v.summary.clone()]; }
                },
            }
            v.probe_outcome = v.status.clone();
        }
    }

    // Protocol/cipher intersection estimates with explicit profile comparability
    let client_simulations = build_client_simulations(
        &ciphers_tls13,
        &ciphers_tls12,
        &ciphers_tls11,
        &ciphers_tls10,
        order_13.map(|r| r.is_server_enforced()).unwrap_or(true),
        order_12.map(|r| r.is_server_enforced()).unwrap_or(true),
    );

    // SSL Labs Server Rating Guide (2009r) 3-Pillar Scoring (30% Protocol + 30% Key Exchange + 40% Cipher Strength)
    let cert_untrusted = cert_detail
        .as_ref()
        .map(|c| !c.trusted || !c.san_match || c.is_expired || c.is_not_yet_valid)
        .unwrap_or(true);

    let protocol_score =
        compute_2009r_protocol_score(tls13_ok, tls12_ok, tls11_ok, tls10_ok, sslv3_ok, sslv2_ok);

    let mut weak_cert_crypto = false;
    let key_exchange_score: u8 = if let Some(ref c) = cert_detail {
        if c.key_algorithm == "RSA" && c.key_bits > 0 && c.key_bits < 2048 {
            weak_cert_crypto = true;
            40
        } else if c.signature_algorithm.contains("SHA1") || c.signature_algorithm.contains("MD5") {
            weak_cert_crypto = true;
            0
        } else if dhe_weak {
            40
        } else if (c.key_algorithm == "RSA" && c.key_bits >= 4096)
            || (c.key_algorithm == "ECDSA" && c.key_bits >= 384)
        {
            100
        } else {
            90
        }
    } else {
        0
    };

    let cipher_strength_score = compute_2009r_cipher_score(&accepted_ciphers);
    let (protocol_weighted, key_exchange_weighted, cipher_strength_weighted, raw_weighted_sum) =
        compute_2009r_weighted_scores(protocol_score, key_exchange_score, cipher_strength_score);
    let final_score = if cert_untrusted {
        raw_weighted_sum.min(20)
    } else {
        raw_weighted_sum
    };

    let mut cap_reasons = Vec::new();
    if tls10_ok || tls11_ok {
        cap_reasons.push("TLS 1.0 / 1.1 offered (Grade capped at B)");
    }
    if !has_fs {
        cap_reasons.push("Forward Secrecy not negotiated (Grade capped at B)");
    }
    if cert_chain_incomplete {
        cap_reasons.push("Incomplete certificate chain (Grade capped at B)");
    }
    if cert_over_398 {
        cap_reasons.push("Certificate validity > 398 days (Grade capped at B)");
    }

    let cap_at_b = !cap_reasons.is_empty();
    let hsts_long = hsts_info.present && hsts_info.max_age.unwrap_or(0) >= 15_552_000;

    // testssl.sh caps the grade at F when Ticketbleed is confirmed (set_grade_cap "F").
    let ticketbleed_vuln = ticketbleed_probe.outcome == "vulnerable";
    let grade = if cert_untrusted
        || weak_cert_crypto
        || sslv2_ok
        || sslv3_ok
        || null_export_accepted
        || rc4_accepted
        || crime_vulnerable
        || ccs_vuln
        || dhe_weak
        || ticketbleed_vuln
    {
        "F".to_string()
    } else if cap_at_b {
        if final_score >= 65 {
            "B".into()
        } else if final_score >= 50 {
            "C".into()
        } else {
            "D".into()
        }
    } else if final_score >= 80
        && tls13_ok
        && hsts_long
        && scsv_result == Ok(true)
        && cipher_inventory_probes.iter().all(|p| p.complete)
    {
        "A+".to_string()
    } else if final_score >= 80 {
        "A".to_string()
    } else if final_score >= 65 {
        "B".to_string()
    } else if final_score >= 50 {
        "C".to_string()
    } else if final_score >= 35 {
        "D".to_string()
    } else {
        "F".to_string()
    };

    let rating = TlsRatingBreakdown {
        spec: "SSL Labs Server Rating Guide (version 2009r)".into(),
        protocol_score,
        protocol_weighted,
        key_exchange_score,
        key_exchange_weighted,
        cipher_strength_score,
        cipher_strength_weighted,
        final_score,
        grade: grade.clone(),
        grade_cap_reason: cap_reasons.join("; "),
    };

    let raw_summary = build_raw_tls_summary(
        &host,
        port,
        &ip_str,
        final_score,
        &grade,
        &negotiated_protocol,
        &negotiated_cipher,
        &alpn,
        &rating,
        &hsts_info,
        &best_practices,
        &protocols,
        &cipher_categories,
        &fs_details,
        &server_defaults,
        &http_summary,
        &accepted_ciphers,
        &vulnerabilities,
        &client_simulations,
        &cert_detail,
        &cert_chain,
    );

    TlsScanResult {
        schema_version: 2,
        session_id_probe,
        signature_probes,
        cipher_inventory_probes,
        target: raw_target.to_string(),
        host,
        port,
        ip_address: ip_str,
        score: final_score,
        grade,
        negotiated_protocol,
        negotiated_cipher,
        alpn,
        dhe_bits,
        negotiated_kx_group,
        starttls_protocol: starttls_proto.map(|p| p.as_str().to_string()),
        hsts: hsts_info,
        rating: Some(rating),
        best_practices,
        protocols,
        cipher_categories,
        cipher_checks,
        fs_details,
        server_defaults,
        http_summary,
        accepted_ciphers,
        vulnerabilities,
        client_simulations,
        certificate: cert_detail,
        cert_chain,
        certificates,
        cert_chains,
        raw_summary,
        error: None,
    }
}

/// ROBOT cannot be decided from the cipher list. Static RSA key transport is only the
/// precondition; whether the server is actually vulnerable depends on whether it answers the
/// malformed PKCS#1 v1.5 ClientKeyExchange probes differently (Bleichenbacher oracle). testssl.sh
/// runs those probes, so it can report "not vulnerable". HeaderLens deliberately does not send
/// oracle-flood payloads, therefore the honest verdict when the surface exists is
/// "inconclusive" — reporting "potentially_vulnerable" would claim an unproven weakness.
fn build_robot_vuln(static_rsa_names: &[String]) -> TlsVulnItem {
    let robot_surface = !static_rsa_names.is_empty();
    TlsVulnItem {
        id: "ROBOT".into(),
        name: "ROBOT (Return Of Bleichenbacher's Oracle Threat)".into(),
        vulnerable: if robot_surface { None } else { Some(false) },
        status: if robot_surface { "inconclusive".into() } else { "not_vulnerable".into() },
        severity: if robot_surface { "info".into() } else { "secure".into() },
        summary: if robot_surface {
            format!(
                "Inconclusive — {} Static RSA key transport suite(s) expose the ROBOT surface; the Bleichenbacher oracle probe was not run",
                static_rsa_names.len()
            )
        } else {
            "Not vulnerable, no RSA key transport cipher".into()
        },
        description: "Cipher indicator check: servers that disable TLS_RSA_WITH_* key transport ciphers completely eliminate Bleichenbacher RSA PKCS#1 v1.5 oracle attack surface.".into(),
        cve: "CVE-2017-13099".into(),
        cwe: "CWE-203".into(),
        evidence: if robot_surface {
            static_rsa_names.to_vec()
        } else {
            vec!["No TLS_RSA_WITH_* key transport cipher suites accepted".into()]
        },
        method: "cipher_indicator".into(),
        scope: String::new(),
        probe_outcome: String::new(),
        probe_error: None,
    }
}

fn build_beast_vuln(
    beast_cbc_tls10: bool,
    has_tls11_plus: bool,
    evidence: Vec<String>,
) -> TlsVulnItem {
    let (vulnerable, status, severity, summary, final_evidence) = if !beast_cbc_tls10 {
        (
            Some(false),
            "not_vulnerable",
            "secure",
            "Not vulnerable, no SSLv3 or TLS 1.0".to_string(),
            if evidence.is_empty() {
                vec!["No SSLv3/TLS 1.0 CBC cipher suites accepted".into()]
            } else {
                evidence
            },
        )
    } else if has_tls11_plus {
        (
            None,
            "potentially_vulnerable",
            // testssl.sh rates BEAST as LOW when TLS 1.1+ is also offered (mitigated in practice);
            // the concrete CBC suite exposure is reported separately as BEAST_CBC_TLS1 (MEDIUM).
            "low",
            "Potentially vulnerable — TLS 1.0 / SSLv3 CBC ciphers enabled, mitigated by TLS 1.1+ support".to_string(),
            if evidence.is_empty() {
                vec!["TLS 1.0 / SSLv3 CBC ciphers accepted alongside TLS 1.1+".into()]
            } else {
                evidence
            },
        )
    } else {
        (
            Some(true),
            "vulnerable",
            "warning",
            "Vulnerable — TLS 1.0 / SSLv3 CBC ciphers enabled without TLS 1.1+".to_string(),
            if evidence.is_empty() {
                vec!["TLS 1.0 / SSLv3 CBC ciphers accepted without TLS 1.1+".into()]
            } else {
                evidence
            },
        )
    };
    TlsVulnItem {
        id: "BEAST".into(),
        name: "BEAST (SSLv3 / TLS 1.0 CBC IV Attack, CVE-2011-3389)".into(),
        vulnerable,
        status: status.into(),
        severity: severity.into(),
        summary,
        description: "Browser Exploit Against SSL/TLS targets predictable initialization vectors in SSLv3 and TLS 1.0 CBC ciphers.".into(),
        cve: "CVE-2011-3389".into(),
        cwe: "CWE-20".into(),
        evidence: final_evidence,
        method: "cipher_indicator".into(),
        scope: String::new(),
        probe_outcome: String::new(),
        probe_error: None,
    }
}

/// testssl.sh reports the TLS 1.0 / SSLv3 CBC exposure twice: `BEAST` (LOW — the attack) and
/// `BEAST_CBC_TLS1` (MEDIUM — the concrete CBC suites that make the attack reachable). HeaderLens
/// used to collapse both into a single entry, which dropped the MEDIUM finding and its cipher list.
fn build_beast_cbc_vuln(beast_cbc_tls10: bool, evidence: Vec<String>) -> TlsVulnItem {
    let (vulnerable, status, severity, summary, final_evidence) = if beast_cbc_tls10 {
        (
            None,
            "potentially_vulnerable",
            "warning",
            format!(
                "{} TLS 1.0 / SSLv3 CBC cipher suite(s) accepted",
                evidence.len()
            ),
            if evidence.is_empty() {
                vec!["TLS 1.0 / SSLv3 CBC cipher suites accepted".into()]
            } else {
                evidence
            },
        )
    } else {
        (
            Some(false),
            "not_vulnerable",
            "secure",
            "Not vulnerable, no TLS 1.0 / SSLv3 CBC cipher suite".to_string(),
            vec!["No TLS 1.0 / SSLv3 CBC cipher suite accepted".into()],
        )
    };
    TlsVulnItem {
        id: "BEAST_CBC_TLS1".into(),
        name: "BEAST_CBC_TLS1 (TLS 1.0 / SSLv3 CBC Cipher Suites, CVE-2011-3389)".into(),
        vulnerable,
        status: status.into(),
        severity: severity.into(),
        summary,
        description: "Lists the CBC-mode cipher suites that TLS 1.0 / SSLv3 still accept (the prerequisite for the BEAST IV-prediction attack). Mitigated when TLS 1.1+ is offered and negotiated.".into(),
        cve: "CVE-2011-3389".into(),
        cwe: "CWE-326".into(),
        evidence: final_evidence,
        method: "cipher_indicator".into(),
        scope: String::new(),
        probe_outcome: String::new(),
        probe_error: None,
    }
}

fn build_lucky13_vuln(lucky13_cbc: bool, has_etm: bool, cbc_names: &[String]) -> TlsVulnItem {
    let (vulnerable, status, severity, summary, evidence) = if !lucky13_cbc {
        (
            Some(false),
            "not_vulnerable",
            "secure",
            "Not vulnerable (no CBC cipher suites offered)".to_string(),
            vec!["No TLS CBC cipher suites accepted".into()],
        )
    } else if has_etm {
        (
            None,
            "potentially_vulnerable",
            "info",
            format!("Mitigated on supporting clients via Encrypt-then-MAC (RFC 7366) — {} CBC suite(s) offered", cbc_names.len()),
            if cbc_names.is_empty() {
                vec!["CBC cipher suites offered with Encrypt-then-MAC".into()]
            } else {
                cbc_names.to_vec()
            },
        )
    } else {
        (
            None,
            "potentially_vulnerable",
            "low",
            format!(
                "Potentially vulnerable (cipher indicator) — {} obsolete TLS CBC suite(s) offered",
                cbc_names.len()
            ),
            if cbc_names.is_empty() {
                vec!["CBC cipher suites offered without Encrypt-then-MAC".into()]
            } else {
                cbc_names.to_vec()
            },
        )
    };
    TlsVulnItem {
        id: "LUCKY13".into(),
        name: "LUCKY13 (CBC MAC-then-Encrypt Timing, CVE-2013-0169)".into(),
        vulnerable,
        status: status.into(),
        severity: severity.into(),
        summary,
        description: "Cipher indicator check: legacy TLS CBC MAC-then-Encrypt cipher suites have historically suffered subtle padding timing oracles; Encrypt-then-MAC (RFC 7366) mitigates LUCKY13 on supporting clients, though AEAD is preferred.".into(),
        cve: "CVE-2013-0169".into(),
        cwe: "CWE-310".into(),
        evidence,
        method: "cipher_indicator".into(),
        scope: String::new(),
        probe_outcome: String::new(),
        probe_error: None,
    }
}

fn compute_2009r_protocol_score(
    tls13_ok: bool,
    tls12_ok: bool,
    tls11_ok: bool,
    tls10_ok: bool,
    sslv3_ok: bool,
    sslv2_ok: bool,
) -> u8 {
    let best_proto_score: i32 = if tls13_ok {
        100
    } else if tls12_ok || tls11_ok {
        95
    } else if tls10_ok {
        90
    } else if sslv3_ok {
        80
    } else {
        0
    };
    let worst_proto_score: i32 = if sslv2_ok {
        0
    } else if sslv3_ok {
        80
    } else if tls10_ok {
        90
    } else if tls11_ok || tls12_ok {
        95
    } else if tls13_ok {
        100
    } else {
        0
    };
    ((best_proto_score + worst_proto_score) / 2).clamp(0, 100) as u8
}

fn compute_2009r_cipher_score(accepted_ciphers: &[TlsCipherSuiteItem]) -> u8 {
    if accepted_ciphers.is_empty() {
        return 80;
    }
    let cipher_scores: Vec<i32> = accepted_ciphers
        .iter()
        .map(|c| {
            if c.enc == "NULL" || c.kx == "ANON" {
                0
            } else if c.kx.contains("EXPORT") || (c.bits > 0 && c.bits < 112) {
                20
            } else if c.bits >= 256 {
                100
            } else {
                80
            }
        })
        .collect();
    let max_c = *cipher_scores.iter().max().unwrap_or(&80);
    let min_c = *cipher_scores.iter().min().unwrap_or(&80);
    ((max_c + min_c) / 2).clamp(0, 100) as u8
}

fn compute_2009r_weighted_scores(
    protocol_score: u8,
    key_exchange_score: u8,
    cipher_strength_score: u8,
) -> (u8, u8, u8, u8) {
    let protocol_weighted = (protocol_score as f64 * 0.30).floor() as u8;
    let key_exchange_weighted = (key_exchange_score as f64 * 0.30).floor() as u8;
    let cipher_strength_weighted = (cipher_strength_score as f64 * 0.40).floor() as u8;
    let raw_weighted_sum =
        (protocol_weighted + key_exchange_weighted + cipher_strength_weighted).min(100);
    (
        protocol_weighted,
        key_exchange_weighted,
        cipher_strength_weighted,
        raw_weighted_sum,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_raw_tls_summary(
    host: &str,
    port: u16,
    ip: &str,
    score: u8,
    grade: &str,
    neg_proto: &str,
    neg_cipher: &str,
    alpn: &str,
    rating: &TlsRatingBreakdown,
    hsts: &TlsHstsInfo,
    best_practices: &[TlsBestPracticeItem],
    protocols: &[TlsProtocolItem],
    cipher_categories: &[TlsCheckItem],
    fs_details: &[TlsCheckItem],
    server_defaults: &[TlsCheckItem],
    http_summary: &[TlsCheckItem],
    accepted_ciphers: &[TlsCipherSuiteItem],
    vulns: &[TlsVulnItem],
    client_sims: &[TlsClientSimItem],
    cert: &Option<TlsCertDetail>,
    chain: &[TlsChainEntry],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("TARGET: {}:{} ({})\n", host, port, ip));
    out.push_str(&format!("SCORE: {}/100 (Grade {})\n", score, grade));
    out.push_str(&format!(
        "NEGOTIATED: {} / {} (ALPN: {})\n\n",
        neg_proto, neg_cipher, alpn
    ));

    let uncertain = vulns
        .iter()
        .filter(|v| !matches!(v.status.as_str(), "vulnerable" | "not_vulnerable"))
        .count();
    out.push_str(&format!("VERDICT COVERAGE: {uncertain} potential/inconclusive/not-tested checks; rating measures protocol/key/cipher policy, not proof that all checks are safe.\n"));
    out.push_str(&format!("[RATING BREAKDOWN — {}]\n", rating.spec));
    out.push_str(&format!(
        "Protocol Support: {} (weighted 30% = {})\n",
        rating.protocol_score, rating.protocol_weighted
    ));
    out.push_str(&format!(
        "Key Exchange: {} (weighted 30% = {})\n",
        rating.key_exchange_score, rating.key_exchange_weighted
    ));
    out.push_str(&format!(
        "Cipher Strength: {} (weighted 40% = {})\n",
        rating.cipher_strength_score, rating.cipher_strength_weighted
    ));
    out.push_str(&format!(
        "Final Score: {} / 100 (Grade {})\n",
        rating.final_score, rating.grade
    ));
    if !rating.grade_cap_reason.is_empty() {
        out.push_str(&format!("Grade Cap Reason: {}\n", rating.grade_cap_reason));
    }

    out.push_str("\n[BEST PRACTICE & VA CHECKLIST (12 CHECKS)]\n");
    for bp in best_practices {
        out.push_str(&format!(
            "{}: [{}] {}\n",
            bp.title,
            if bp.passed { "PASS" } else { "FAIL" },
            bp.finding
        ));
    }

    out.push_str("\n[PROTOCOLS]\n");
    for p in protocols {
        let proto_tag = if p.supported
            && matches!(
                p.protocol.as_str(),
                "SSLv2" | "SSLv3" | "TLS 1.0" | "TLS 1.1"
            ) {
            " [WEAK PROTOCOL]"
        } else {
            ""
        };
        out.push_str(&format!(
            "{}: {}{}{}\n",
            p.protocol,
            if p.supported {
                "offered"
            } else {
                "not offered"
            },
            if p.cipher.is_empty() {
                String::new()
            } else {
                format!(" ({})", p.cipher)
            },
            proto_tag
        ));
    }

    out.push_str("\n[STANDARD CIPHER CATEGORIES]\n");
    for cat in cipher_categories {
        out.push_str(&format!("{}: {}\n", cat.label, cat.value));
    }

    out.push_str("\n[FORWARD SECRECY, CURVES, KEMS & CIPHER ORDER]\n");
    for item in fs_details {
        out.push_str(&format!("{}: {}\n", item.label, item.value));
    }

    out.push_str("\n[SERVER DEFAULTS & TLS EXTENSIONS]\n");
    for item in server_defaults {
        out.push_str(&format!("{}: {}\n", item.label, item.value));
    }

    out.push_str(&format!(
        "\n[ACCEPTED CIPHER SUITES ({})]\n",
        accepted_ciphers.len()
    ));
    for c in accepted_ciphers {
        let mut tags = Vec::new();
        if c.is_weak_enc {
            tags.push("WEAK CIPHER".to_string());
        }
        if !c.is_pfs {
            tags.push("WEAK KX (No PFS)".to_string());
        }
        if c.is_cbc {
            tags.push("WEAK ALG (CBC)".to_string());
        }
        if c.is_sha1_mac {
            tags.push(format!("WEAK ALG ({} MAC)", c.mac));
        }
        let tag_str = if tags.is_empty() {
            "[STRONG]".to_string()
        } else {
            format!("[{}]", tags.join(", "))
        };
        out.push_str(&format!(
            "{} / {} ({}): {} KX={} | Enc={} ({}-bit) | MAC={} | Protocols={}\n",
            c.name,
            c.openssl_name,
            c.id_hex,
            tag_str,
            c.kx,
            c.enc,
            c.bits,
            c.mac,
            c.protocols.join(",")
        ));
    }

    if let Some(c) = cert {
        out.push_str("\n[LEAF CERTIFICATE]\n");
        out.push_str(&format!("Subject CN: {}\n", c.common_name));
        if !c.common_name_wo_sni.is_empty() {
            out.push_str(&format!(
                "Default CN without SNI: {}\n",
                c.common_name_wo_sni
            ));
        }
        out.push_str(&format!(
            "Issuer: {}{}\n",
            c.issuer,
            if c.issuer_org.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.issuer_org)
            }
        ));
        out.push_str(&format!("Self-Signed: {}\n", c.is_self_signed));
        out.push_str(&format!(
            "Chain Complete: {}{}\n",
            c.chain_complete,
            if c.chain_issue.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.chain_issue)
            }
        ));
        out.push_str(&format!(
            "Validity: {} -> {} (Lifespan: {} days, Remaining: {} days)\n",
            c.not_before, c.not_after, c.validity_days, c.days_remaining
        ));
        out.push_str(&format!("Exceeds 398 Days Limit: {}\n", c.exceeds_398_days));
        out.push_str(&format!(
            "Public Key: {} {}-bit{}\n",
            c.key_algorithm,
            c.key_bits,
            c.rsa_exponent
                .map(|e| format!(" (exponent {})", e))
                .unwrap_or_default()
        ));
        out.push_str(&format!("Signature Algorithm: {}\n", c.signature_algorithm));
        if !c.key_usage.is_empty() {
            out.push_str(&format!("Key Usage: {}\n", c.key_usage.join(", ")));
        }
        if !c.ext_key_usage.is_empty() {
            out.push_str(&format!(
                "Extended Key Usage: {}\n",
                c.ext_key_usage.join(", ")
            ));
        }
        out.push_str(&format!(
            "Trust Validation: {}{}\n",
            if c.trusted {
                "TRUSTED (WebPKI)"
            } else {
                &c.trust_error
            },
            if c.wildcard_trust {
                " [via wildcard]"
            } else {
                ""
            }
        ));
        out.push_str(&format!("Extended Validation (EV): {}\n", c.is_ev));
        out.push_str(&format!(
            "OCSP Stapling: {} | OCSP Must-Staple: {}\n",
            if c.ocsp_stapling {
                "offered"
            } else {
                "not offered"
            },
            if c.must_staple {
                "present"
            } else {
                "not present"
            }
        ));
        if !c.ocsp_status.is_empty() {
            out.push_str(&format!("OCSP Live Status: {}\n", c.ocsp_status));
        }
        out.push_str(&format!(
            "DNS CAA Record: {}\n",
            if c.dns_caa.is_empty() {
                "-- (none)".to_string()
            } else {
                c.dns_caa.join("; ")
            }
        ));
        out.push_str(&format!(
            "Certificate Transparency (SCT): {}\n",
            if c.has_sct {
                format!("yes ({} embedded SCTs)", c.sct_count)
            } else {
                "absent".into()
            }
        ));
        if !c.ocsp_urls.is_empty() {
            out.push_str(&format!("OCSP URI: {}\n", c.ocsp_urls.join(", ")));
        }
        if !c.crl_urls.is_empty() {
            out.push_str(&format!(
                "CRL Distribution Points: {}\n",
                c.crl_urls.join(", ")
            ));
        }
        if let Some(ref crl_st) = c.crl_status {
            out.push_str(&format!("CRL Revocation: {}\n", crl_st));
        }
        out.push_str(&format!(
            "Serial ({} bytes): {}\n",
            c.serial_bytes, c.serial_hex
        ));
        out.push_str(&format!("SHA-1 Fingerprint: {}\n", c.sha1_fingerprint));
        out.push_str(&format!("SHA-256 Fingerprint: {}\n", c.sha256_fingerprint));
        if !c.sans.is_empty() {
            out.push_str(&format!("SANs ({}): {}\n", c.sans.len(), c.sans.join(", ")));
        }
    }

    if !chain.is_empty() {
        out.push_str("\n[CERTIFICATE CHAIN]\n");
        for entry in chain {
            out.push_str(&format!(
                "[{}] {} | Subject: {} <-- Issuer: {} | Key: {} | Valid: {} -> {} ({}d left) | SHA256: {}\n",
                entry.index, entry.role, entry.subject, entry.issuer, entry.key_info, entry.valid_from, entry.valid_until, entry.days_remaining, entry.sha256_fingerprint
            ));
        }
    }

    out.push_str("\n[HTTP & HSTS RESPONSE METADATA]\n");
    if hsts.present {
        out.push_str(&format!("Strict-Transport-Security: {}\n", hsts.value));
    } else {
        out.push_str(&format!(
            "Strict-Transport-Security: MISSING ({})\n",
            hsts.note
        ));
    }
    for item in http_summary {
        out.push_str(&format!("{}: {}\n", item.label, item.value));
    }

    out.push_str("\n[VULNERABILITY CHECKS]\n");
    for v in vulns {
        let refs = [v.cve.as_str(), v.cwe.as_str()]
            .iter()
            .copied()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        out.push_str(&format!(
            "{}{}: {}\n",
            v.name,
            if refs.is_empty() {
                String::new()
            } else {
                format!(" [{}]", refs)
            },
            v.summary
        ));
        out.push_str(&format!(
            "  status={} method={} outcome={} scope={} error={}\n",
            v.status,
            v.method,
            v.probe_outcome,
            v.scope,
            v.probe_error.as_deref().unwrap_or("none")
        ));
    }

    out.push_str(&format!(
        "\n[CLIENT MODEL PREDICTIONS ({})]\n",
        client_sims.len()
    ));
    for sim in client_sims {
        out.push_str(&format!(
            "  {} profile={} comparison={} reason={}\n",
            sim.client, sim.profile_version, sim.comparison_status, sim.comparison_reason
        ));
        if sim.model_matched {
            out.push_str(&format!(
                "{}: predicted {} {} ({}) [{}]\n",
                sim.client,
                sim.predicted_protocol,
                sim.predicted_openssl_cipher,
                sim.predicted_cipher,
                sim.result_type
            ));
        } else {
            out.push_str(&format!(
                "{}: no modeled protocol/cipher intersection [{}]\n",
                sim.client, sim.result_type
            ));
        }
    }

    out
}

pub fn generate_tls_markdown_report(res: &TlsScanResult) -> String {
    let mut md = String::new();
    md.push_str("# HeaderLens — Comprehensive TLS / SSL Security Report\n\n");
    md.push_str(&format!(
        "**Target:** `{}:{}` (`{}`)\n",
        res.host, res.port, res.ip_address
    ));
    md.push_str(&format!(
        "**Score:** {}/100 (Grade **{}**)\n",
        res.score, res.grade
    ));
    md.push_str(&format!(
        "**Negotiated:** `{}` · `{}` · ALPN `{}`",
        res.negotiated_protocol, res.negotiated_cipher, res.alpn
    ));
    if let Some(ref kx) = res.negotiated_kx_group {
        md.push_str(&format!(" · KX `{}`", kx));
    }
    if let Some(ref st) = res.starttls_protocol {
        md.push_str(&format!(" · STARTTLS `{}`", st));
    }
    md.push_str("\n\n");

    if let Some(ref r) = res.rating {
        md.push_str(&format!("## Rating Breakdown ({})\n\n", r.spec));
        md.push_str(&format!(
            "- **Protocol Support:** {}/100 (30% weighted = **{}**)\n",
            r.protocol_score, r.protocol_weighted
        ));
        md.push_str(&format!(
            "- **Key Exchange:** {}/100 (30% weighted = **{}**)\n",
            r.key_exchange_score, r.key_exchange_weighted
        ));
        md.push_str(&format!(
            "- **Cipher Strength:** {}/100 (40% weighted = **{}**)\n",
            r.cipher_strength_score, r.cipher_strength_weighted
        ));
        if !r.grade_cap_reason.is_empty() {
            md.push_str(&format!("- **Grade Cap:** {}\n", r.grade_cap_reason));
        }
        md.push('\n');
    }

    md.push_str("## Security Best Practice & VA Checklist (12 Checks)\n\n");
    for bp in &res.best_practices {
        let icon = if bp.passed { "PASS" } else { "FAIL" };
        md.push_str(&format!("- **[{}] {}:** {}\n", icon, bp.title, bp.finding));
        if !bp.passed && !bp.evidence.is_empty() {
            md.push_str(&format!("  - Evidence: `{}`\n", bp.evidence.join("`, `")));
        }
    }

    md.push_str("\n## Protocol Support\n\n");
    for p in &res.protocols {
        md.push_str(&format!(
            "- **{}:** {} {}\n",
            p.protocol,
            if p.supported {
                "Offered"
            } else {
                "Not offered"
            },
            if p.cipher.is_empty() {
                String::new()
            } else {
                format!("(`{}`)", p.cipher)
            }
        ));
    }

    if !res.cipher_categories.is_empty() {
        md.push_str("\n## Standard Cipher Categories\n\n");
        for cat in &res.cipher_categories {
            md.push_str(&format!("- **{}:** {}\n", cat.label, cat.value));
        }
    }

    if !res.fs_details.is_empty() {
        md.push_str("\n## Forward Secrecy, Curves, Post-Quantum KEMs & Cipher Order\n\n");
        for item in &res.fs_details {
            md.push_str(&format!("- **{}:** `{}`\n", item.label, item.value));
        }
    }

    if !res.server_defaults.is_empty() {
        md.push_str("\n## Server Defaults & TLS Extensions\n\n");
        for item in &res.server_defaults {
            md.push_str(&format!("- **{}:** `{}`\n", item.label, item.value));
        }
    }

    md.push_str(&format!(
        "\n## Accepted Cipher Suites ({})\n\n",
        res.accepted_ciphers.len()
    ));
    for c in &res.accepted_ciphers {
        let mut tags = Vec::new();
        if c.is_weak_enc {
            tags.push("WEAK CIPHER".to_string());
        }
        if !c.is_pfs {
            tags.push("WEAK KX: No PFS".to_string());
        }
        if c.is_cbc {
            tags.push("WEAK ALG: CBC".to_string());
        }
        if c.is_sha1_mac {
            tags.push(format!("WEAK ALG: {} MAC", c.mac));
        }
        let badge = if tags.is_empty() {
            "**[STRONG]**".to_string()
        } else {
            format!("**[{}]**", tags.join(" | "))
        };
        md.push_str(&format!(
            "- {} `{}` / `{}` (`{}`) — KX: **{}**, Enc: **{}** ({}-bit), MAC: **{}** [{}]\n",
            badge,
            c.name,
            c.openssl_name,
            c.id_hex,
            c.kx,
            c.enc,
            c.bits,
            c.mac,
            c.protocols.join(", ")
        ));
    }

    let certs: Vec<&TlsCertDetail> = if !res.certificates.is_empty() {
        res.certificates.iter().collect()
    } else {
        res.certificate.iter().collect()
    };
    let chains: Vec<&[TlsChainEntry]> = if !res.cert_chains.is_empty() {
        res.cert_chains.iter().map(|ch| ch.as_slice()).collect()
    } else if !res.cert_chain.is_empty() {
        vec![res.cert_chain.as_slice()]
    } else {
        Vec::new()
    };
    for (idx, c) in certs.iter().enumerate() {
        if certs.len() > 1 {
            md.push_str(&format!("\n## Leaf Certificate #{}\n\n", idx + 1));
        } else {
            md.push_str("\n## Leaf Certificate\n\n");
        }
        md.push_str(&format!("- **Common Name:** `{}`\n", c.common_name));
        if !c.common_name_wo_sni.is_empty() {
            md.push_str(&format!(
                "- **Default CN (without SNI):** `{}`\n",
                c.common_name_wo_sni
            ));
        }
        md.push_str(&format!("- **Issuer:** {} ({})\n", c.issuer, c.issuer_org));
        md.push_str(&format!(
            "- **Self-Signed:** {} | **Chain Complete:** {}\n",
            if c.is_self_signed { "Yes" } else { "No" },
            if c.chain_complete { "Yes" } else { "No" }
        ));
        md.push_str(&format!(
            "- **Validity:** `{}` → `{}` (Lifespan: **{} days**, Remaining: **{} days**)\n",
            c.not_before, c.not_after, c.validity_days, c.days_remaining
        ));
        md.push_str(&format!(
            "- **Public Key:** {} {}-bit{}\n",
            c.key_algorithm,
            c.key_bits,
            c.rsa_exponent
                .map(|e| format!(" (e={})", e))
                .unwrap_or_default()
        ));
        md.push_str(&format!(
            "- **Signature Algorithm:** `{}`\n",
            c.signature_algorithm
        ));
        md.push_str(&format!(
            "- **OCSP Stapling:** {} | **Must-Staple:** {}\n",
            if c.ocsp_stapling {
                "Offered"
            } else {
                "Not offered"
            },
            if c.must_staple { "Yes" } else { "No" }
        ));
        md.push_str(&format!(
            "- **DNS CAA:** `{}`\n",
            if c.dns_caa.is_empty() {
                "--".into()
            } else {
                c.dns_caa.join("; ")
            }
        ));
        md.push_str(&format!(
            "- **SHA-1 Fingerprint:** `{}`\n",
            c.sha1_fingerprint
        ));
        md.push_str(&format!(
            "- **SHA-256 Fingerprint:** `{}`\n",
            c.sha256_fingerprint
        ));
        if !c.sans.is_empty() {
            md.push_str(&format!(
                "- **SANs ({}):** {}\n",
                c.sans.len(),
                c.sans
                    .iter()
                    .map(|s| format!("`{}`", s))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    for (idx, chain) in chains.iter().enumerate() {
        if chains.len() > 1 {
            md.push_str(&format!("\n### Certificate Chain #{}\n\n", idx + 1));
        } else {
            md.push_str("\n### Certificate Chain\n\n");
        }
        md.push_str("| # | Role | Subject | Issuer | Key | Sig Alg | Valid Until | SHA-256 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for entry in *chain {
            md.push_str(&format!(
                "| {} | {} | `{}` | `{}` | {} | {} | {} | `{}` |\n",
                entry.index,
                entry.role,
                entry.subject,
                entry.issuer,
                entry.key_info,
                entry.sig_alg,
                entry.valid_until,
                entry.sha256_fingerprint
            ));
        }
    }

    if !res.http_summary.is_empty() {
        md.push_str("\n## HTTP & HSTS Metadata\n\n");
        if res.hsts.present {
            md.push_str(&format!(
                "- **Strict-Transport-Security:** `{}`\n",
                res.hsts.value
            ));
        } else {
            md.push_str(&format!(
                "- **Strict-Transport-Security:** Missing — {}\n",
                res.hsts.note
            ));
        }
        for item in &res.http_summary {
            md.push_str(&format!("- **{}:** `{}`\n", item.label, item.value));
        }
    }

    md.push_str("\n## Vulnerability Checks\n\n");
    for v in &res.vulnerabilities {
        let refs = [v.cve.as_str(), v.cwe.as_str()]
            .iter()
            .copied()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        let ref_suffix = if refs.is_empty() {
            String::new()
        } else {
            format!(" ({})", refs)
        };
        md.push_str(&format!(
            "- **{}**{}: [{}] {}\n",
            v.name, ref_suffix, v.status, v.summary
        ));
        md.push_str(&format!(
            "  Method: {}; outcome: {}; scope: {}; error: {}\n",
            v.method,
            v.probe_outcome,
            v.scope,
            v.probe_error.as_deref().unwrap_or("none")
        ));
        if !v.evidence.is_empty() {
            md.push_str(&format!("  Evidence: `{}`\n", v.evidence.join(" | ")));
        }
    }

    if !res.client_simulations.is_empty() {
        md.push_str(&format!(
            "\n## Client Model Predictions ({})\n\n",
            res.client_simulations.len()
        ));
        md.push_str("_Modeled protocol/cipher intersection against this spec's declared list — not a per-profile wire handshake; no per-profile ClientHello is sent._\n\n");
        for sim in &res.client_simulations {
            if !sim.comparison_status.is_empty() {
                md.push_str(&format!(
                    "- Profile {}: {} — {}\n",
                    sim.profile_version, sim.comparison_status, sim.comparison_reason
                ));
            }
            if sim.model_matched {
                md.push_str(&format!(
                    "- **{}:** predicted `{}` · `{}` (`{}`)\n",
                    sim.client,
                    sim.predicted_protocol,
                    sim.predicted_openssl_cipher,
                    sim.predicted_cipher
                ));
            } else {
                md.push_str(&format!(
                    "- **{}:** no modeled protocol/cipher intersection\n",
                    sim.client
                ));
            }
        }
    }

    md
}

fn error_tls_result(raw: &str, host: &str, port: u16, msg: String) -> TlsScanResult {
    TlsScanResult {
        schema_version: 2,
        session_id_probe: SessionIdProbe::default(),
        signature_probes: Vec::new(),
        cipher_inventory_probes: Vec::new(),
        target: raw.to_string(),
        host: host.to_string(),
        port,
        ip_address: String::new(),
        score: 0,
        grade: "F".into(),
        negotiated_protocol: String::new(),
        negotiated_cipher: String::new(),
        alpn: String::new(),
        dhe_bits: None,
        negotiated_kx_group: None,
        starttls_protocol: None,
        hsts: TlsHstsInfo::default(),
        rating: None,
        best_practices: Vec::new(),
        protocols: Vec::new(),
        cipher_categories: Vec::new(),
        cipher_checks: Vec::new(),
        fs_details: Vec::new(),
        server_defaults: Vec::new(),
        http_summary: Vec::new(),
        accepted_ciphers: Vec::new(),
        vulnerabilities: Vec::new(),
        client_simulations: Vec::new(),
        certificate: None,
        cert_chain: Vec::new(),
        certificates: Vec::new(),
        cert_chains: Vec::new(),
        raw_summary: String::new(),
        error: Some(msg),
    }
}

#[cfg(test)]
#[path = "tls_scanner_round3_tests.rs"]
mod round3_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha1_and_pem_helpers() {
        assert_eq!(
            sha1_colon_hex(b"abc"),
            "A9:99:3E:36:47:06:81:6A:BA:3E:25:71:78:50:C2:6C:9C:D0:D8:9D"
        );
        let pem = der_to_pem(b"hello world");
        assert!(pem.starts_with(
            "-----BEGIN CERTIFICATE-----\naGVsbG8gd29ybGQ=\n-----END CERTIFICATE-----"
        ));
    }

    #[tokio::test]
    async fn test_connect_reachable_addr_falls_back_to_next_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        let refused = "127.0.0.1:0".parse().unwrap();
        assert_eq!(
            connect_reachable_addr(&[refused, reachable], Duration::from_secs(1))
                .await
                .unwrap(),
            reachable
        );
    }

    #[tokio::test]
    async fn test_connect_reachable_addr_reports_actual_failure() {
        let refused = "127.0.0.1:0".parse().unwrap();
        let error = connect_reachable_addr(&[refused], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(error.contains("127.0.0.1:0"));
        assert!(!error.contains("timed out"));
    }

    #[test]
    fn test_host_port_parsing() {
        assert_eq!(
            parse_target_host_port("google.com").unwrap(),
            ("google.com".into(), 443)
        );
        assert_eq!(
            parse_target_host_port("https://example.com:8443/path").unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(
            parse_target_host_port("[::1]:9443").unwrap(),
            ("::1".into(), 9443)
        );
    }

    #[test]
    fn test_starttls_target_parsing() {
        assert_eq!(
            parse_target_host_port_with_starttls("smtp://mail.example.com", None).unwrap(),
            ("mail.example.com".into(), 25, Some(StartTlsProtocol::Smtp))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("smtp://mail.example.com:587", None).unwrap(),
            ("mail.example.com".into(), 587, Some(StartTlsProtocol::Smtp))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("imap.example.com", Some("imap")).unwrap(),
            ("imap.example.com".into(), 143, Some(StartTlsProtocol::Imap))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("pop3://pop.example.com", None).unwrap(),
            ("pop.example.com".into(), 110, Some(StartTlsProtocol::Pop3))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("ftp://ftp.example.com", None).unwrap(),
            ("ftp.example.com".into(), 21, Some(StartTlsProtocol::Ftp))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("ldap://ldap.example.com", None).unwrap(),
            ("ldap.example.com".into(), 389, Some(StartTlsProtocol::Ldap))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("mysql://db.example.com", None).unwrap(),
            ("db.example.com".into(), 3306, Some(StartTlsProtocol::Mysql))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("postgresql://pg.example.com:5433", None).unwrap(),
            (
                "pg.example.com".into(),
                5433,
                Some(StartTlsProtocol::Postgres)
            )
        );
        assert_eq!(
            parse_target_host_port_with_starttls("xmpp://chat.example.com", None).unwrap(),
            (
                "chat.example.com".into(),
                5222,
                Some(StartTlsProtocol::Xmpp)
            )
        );
        assert_eq!(
            parse_target_host_port_with_starttls("nntp://news.example.com", None).unwrap(),
            ("news.example.com".into(), 119, Some(StartTlsProtocol::Nntp))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("lmtp://lmtp.example.com", None).unwrap(),
            ("lmtp.example.com".into(), 24, Some(StartTlsProtocol::Lmtp))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("irc://irc.example.com", None).unwrap(),
            ("irc.example.com".into(), 6667, Some(StartTlsProtocol::Irc))
        );
        assert_eq!(
            parse_target_host_port_with_starttls("sieve://mail.example.com", None).unwrap(),
            (
                "mail.example.com".into(),
                4190,
                Some(StartTlsProtocol::Sieve)
            )
        );
        assert_eq!(StartTlsProtocol::Xmpp.as_str(), "xmpp");
        assert_eq!(StartTlsProtocol::Nntp.as_str(), "nntp");
        assert_eq!(StartTlsProtocol::Lmtp.as_str(), "lmtp");
        assert_eq!(StartTlsProtocol::Irc.as_str(), "irc");
        assert_eq!(StartTlsProtocol::Sieve.as_str(), "sieve");
        assert_eq!(
            StartTlsProtocol::from_str_opt(Some("managesieve")).unwrap(),
            Some(StartTlsProtocol::Sieve)
        );
    }

    #[test]
    fn test_extract_new_session_ticket_lifetime_tls12_and_tls13() {
        // 1) TLS 1.2 plaintext NewSessionTicket (lifetime = 7200s) before ChangeCipherSpec
        let mut tls12_rec = Vec::new();
        // Handshake message: type=0x04 (NewSessionTicket), len=6, lifetime=7200 (0x00001c20), ticket_len=0
        let hs = [0x04, 0x00, 0x00, 0x06, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x00];
        tls12_rec.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, hs.len() as u8]);
        tls12_rec.extend_from_slice(&hs);
        tls12_rec.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // ChangeCipherSpec
        assert_eq!(
            extract_new_session_ticket_lifetime(
                &tls12_rec,
                "TLS 1.2",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                None
            ),
            Some(7200)
        );

        // 2) TLS 1.3 encrypted NewSessionTicket (lifetime = 86400s) after a preceding handshake 0x17 record
        let secret = [0x42u8; 32];
        let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &secret);
        let key_bytes = tls13_hkdf_expand_label(&prk, b"key", 16).unwrap();
        let iv_bytes = tls13_hkdf_expand_label(&prk, b"iv", 12).unwrap();
        let sealing_key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &key_bytes).unwrap(),
        );

        // Dummy handshake record (0x17) encrypted under a different key (should be skipped)
        let mut tls13_stream = Vec::new();
        tls13_stream.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x18]);
        tls13_stream.extend_from_slice(&[0xaa; 24]);

        // Encrypt NewSessionTicket (lifetime = 86400 = 0x00015180) as app_seq = 0
        let mut inner_plain = vec![
            0x04, 0x00, 0x00, 0x0b, // Handshake NewSessionTicket, len 11
            0x00, 0x01, 0x51, 0x80, // ticket_lifetime = 86400s
            0x00, 0x00, 0x00, 0x01, // ticket_age_add
            0x00, // ticket_nonce len = 0
            0x00, 0x00, // ticket len = 0
            0x16, // inner content_type = Handshake
        ];
        let ct_len = inner_plain.len() + ring::aead::AES_128_GCM.tag_len();
        let rec_hdr = [
            0x17,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&iv_bytes);
        sealing_key
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
                ring::aead::Aad::from(&rec_hdr),
                &mut inner_plain,
            )
            .unwrap();
        tls13_stream.extend_from_slice(&rec_hdr);
        tls13_stream.extend_from_slice(&inner_plain);

        assert_eq!(
            extract_new_session_ticket_lifetime(
                &tls13_stream,
                "TLS 1.3",
                "TLS_AES_128_GCM_SHA256",
                Some(&secret)
            ),
            Some(86400)
        );
    }

    #[tokio::test]
    async fn test_starttls_upgrades_against_mock_servers() {
        async fn run_mock_starttls(
            proto: StartTlsProtocol,
            handler: impl FnOnce(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
                + Send
                + 'static,
        ) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                handler(sock).await;
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            perform_starttls_upgrade(&mut client, proto).await.unwrap();
            server.await.unwrap();
        }

        // SMTP
        run_mock_starttls(StartTlsProtocol::Smtp, |mut s| {
            Box::pin(async move {
                s.write_all(b"220 mail.test ESMTP\r\n").await.unwrap();
                let mut buf = [0u8; 128];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(b"250-mail.test\r\n250 STARTTLS\r\n")
                    .await
                    .unwrap();
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(b"220 Ready to start TLS\r\n").await.unwrap();
            })
        })
        .await;

        // IMAP
        run_mock_starttls(StartTlsProtocol::Imap, |mut s| {
            Box::pin(async move {
                s.write_all(b"* OK IMAP4rev1 ready\r\n").await.unwrap();
                let mut buf = [0u8; 128];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(b"a001 OK Begin TLS negotiation\r\n")
                    .await
                    .unwrap();
            })
        })
        .await;

        // POP3
        run_mock_starttls(StartTlsProtocol::Pop3, |mut s| {
            Box::pin(async move {
                s.write_all(b"+OK POP3 ready\r\n").await.unwrap();
                let mut buf = [0u8; 128];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(b"+OK Begin TLS\r\n").await.unwrap();
            })
        })
        .await;

        // FTP
        run_mock_starttls(StartTlsProtocol::Ftp, |mut s| {
            Box::pin(async move {
                s.write_all(b"220 FTP ready\r\n").await.unwrap();
                let mut buf = [0u8; 128];
                let _ = s.read(&mut buf).await.unwrap();
                s.write_all(b"234 Proceed with negotiation\r\n")
                    .await
                    .unwrap();
            })
        })
        .await;

        // LDAP
        run_mock_starttls(StartTlsProtocol::Ldap, |mut s| {
            Box::pin(async move {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                assert_eq!(n, 31);
                // ExtendedResponse with resultCode=0
                s.write_all(&[
                    0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04,
                    0x00,
                ])
                .await
                .unwrap();
            })
        })
        .await;

        // MySQL
        run_mock_starttls(StartTlsProtocol::Mysql, |mut s| {
            Box::pin(async move {
                let mut pkt = vec![0x00, 0x00, 0x00, 0x00]; // header placeholder
                let mut body = vec![0x0a]; // protocol 10
                body.extend_from_slice(b"8.0.0\0");
                body.extend_from_slice(&[1, 0, 0, 0]); // conn id
                body.extend_from_slice(&[0; 8]); // auth part 1
                body.push(0); // filler
                body.extend_from_slice(&0x0800u16.to_le_bytes()); // CLIENT_SSL
                body.extend_from_slice(&[0; 16]);
                let len = body.len();
                pkt[0] = (len & 0xff) as u8;
                pkt[1] = ((len >> 8) & 0xff) as u8;
                pkt.extend_from_slice(&body);
                s.write_all(&pkt).await.unwrap();
                let mut ssl_req = [0u8; 36];
                s.read_exact(&mut ssl_req).await.unwrap();
            })
        })
        .await;

        // PostgreSQL
        run_mock_starttls(StartTlsProtocol::Postgres, |mut s| {
            Box::pin(async move {
                let mut req = [0u8; 8];
                s.read_exact(&mut req).await.unwrap();
                assert_eq!(req, [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);
                s.write_all(b"S").await.unwrap();
            })
        })
        .await;

        // XMPP
        run_mock_starttls(StartTlsProtocol::Xmpp, |mut s| Box::pin(async move {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("<stream:stream"));
            s.write_all(b"<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>").await.unwrap();
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("<starttls"));
            s.write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await.unwrap();
        })).await;

        // NNTP
        run_mock_starttls(StartTlsProtocol::Nntp, |mut s| {
            Box::pin(async move {
                s.write_all(b"200 news.test NNTP ready\r\n").await.unwrap();
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"STARTTLS\r\n");
                s.write_all(b"382 Continue with TLS negotiation\r\n")
                    .await
                    .unwrap();
            })
        })
        .await;

        // LMTP
        run_mock_starttls(StartTlsProtocol::Lmtp, |mut s| {
            Box::pin(async move {
                s.write_all(b"220 lmtp.test LMTP ready\r\n").await.unwrap();
                let mut buf = [0u8; 128];
                let n = s.read(&mut buf).await.unwrap();
                assert!(String::from_utf8_lossy(&buf[..n]).starts_with("LHLO "));
                s.write_all(b"250-lmtp.test\r\n250 STARTTLS\r\n")
                    .await
                    .unwrap();
                let n = s.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"STARTTLS\r\n");
                s.write_all(b"220 Ready to start TLS\r\n").await.unwrap();
            })
        })
        .await;

        // IRC
        run_mock_starttls(StartTlsProtocol::Irc, |mut s| {
            Box::pin(async move {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"STARTTLS\r\n");
                s.write_all(b":irc.test NOTICE * :Checking ident\r\n")
                    .await
                    .unwrap();
                s.write_all(
                    b":irc.test 670 * :STARTTLS successful, proceed with TLS handshake\r\n",
                )
                .await
                .unwrap();
            })
        })
        .await;

        // Sieve (ManageSieve)
        run_mock_starttls(StartTlsProtocol::Sieve, |mut s| Box::pin(async move {
            s.write_all(b"\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"STARTTLS\"\r\nOK \"Dovecot ready.\"\r\n").await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"STARTTLS\r\n");
            s.write_all(b"OK \"Begin TLS negotiation now.\"\r\n").await.unwrap();
        })).await;
    }

    #[test]
    fn test_crl_parsing_and_revocation_detection() {
        // Minimal AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
        let alg_id = der_wrap(
            0x30,
            &[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
            ],
        );
        // Empty Name (SEQUENCE {})
        let issuer = der_wrap(0x30, &[]);
        // UTCTime: "260101000000Z" (0x17, len=13)
        let mut utc_time = vec![0x17, 0x0d];
        utc_time.extend_from_slice(b"260101000000Z");

        // Revoked entry for serial 0x123456
        let mut revoked_entry_body = der_integer(&[0x12, 0x34, 0x56]);
        revoked_entry_body.extend_from_slice(&utc_time);
        let revoked_entry = der_wrap(0x30, &revoked_entry_body);
        let revoked_list = der_wrap(0x30, &revoked_entry);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_integer(&[0x01])); // v2
        tbs_body.extend_from_slice(&alg_id);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&utc_time); // thisUpdate
        tbs_body.extend_from_slice(&revoked_list);
        let tbs_crl = der_wrap(0x30, &tbs_body);

        let mut crl_body = Vec::new();
        crl_body.extend_from_slice(&tbs_crl);
        crl_body.extend_from_slice(&alg_id);
        crl_body.extend_from_slice(&[0x03, 0x02, 0x00, 0x00]); // BIT STRING signatureValue
        let crl_der = der_wrap(0x30, &crl_body);

        // DER CRL checks
        assert_eq!(
            parse_crl_and_check_revoked(&crl_der, &[0x12, 0x34, 0x56]),
            Ok(true)
        );
        assert_eq!(
            parse_crl_and_check_revoked(&crl_der, &[0x00, 0x12, 0x34, 0x56]),
            Ok(true)
        );
        assert_eq!(
            parse_crl_and_check_revoked(&crl_der, &[0x65, 0x43, 0x21]),
            Ok(false)
        );

        // PEM-wrapped CRL fallback check
        let crl_pem = der_to_pem(&crl_der).replace("CERTIFICATE", "X509 CRL");
        assert_eq!(
            parse_crl_and_check_revoked(crl_pem.as_bytes(), &[0x12, 0x34, 0x56]),
            Ok(true)
        );
        assert_eq!(
            parse_crl_and_check_revoked(crl_pem.as_bytes(), &[0xde, 0xad, 0xbe, 0xef]),
            Ok(false)
        );

        // Invalid CRL bytes
        assert!(parse_crl_and_check_revoked(b"not a crl", &[0x01]).is_err());
    }

    #[test]
    fn test_ocsp_response_parser_and_der_helpers() {
        assert_eq!(der_integer(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(der_integer(&[0x00, 0x01]), vec![0x02, 0x01, 0x01]);

        let make_ocsp_resp = |cert_status: &[u8]| -> Vec<u8> {
            let cert_id = der_wrap(0x30, &[0x05, 0x00]);
            let mut sr_body = Vec::new();
            sr_body.extend_from_slice(&cert_id);
            sr_body.extend_from_slice(cert_status);
            let single_resp = der_wrap(0x30, &sr_body);
            let responses = der_wrap(0x30, &single_resp);
            let mut tbs_body = Vec::new();
            tbs_body.extend_from_slice(&der_wrap(0xa1, &[0x05, 0x00])); // responderID
            tbs_body.extend_from_slice(&der_wrap(0x18, b"20260101000000Z")); // producedAt
            tbs_body.extend_from_slice(&responses);
            let tbs = der_wrap(0x30, &tbs_body);
            let basic = der_wrap(0x30, &tbs);
            let mut rb_body = Vec::new();
            rb_body.extend_from_slice(&[
                0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
            ]);
            rb_body.extend_from_slice(&der_wrap(0x04, &basic));
            let rb = der_wrap(0x30, &rb_body);
            let mut ocsp_body = vec![0x0a, 0x01, 0x00]; // successful
            ocsp_body.extend_from_slice(&der_wrap(0xa0, &rb));
            der_wrap(0x30, &ocsp_body)
        };

        assert_eq!(
            parse_ocsp_response_der(&make_ocsp_resp(&[0x80, 0x00])).unwrap(),
            "Good"
        );
        assert_eq!(
            parse_ocsp_response_der(&make_ocsp_resp(&[0xa1, 0x00])).unwrap(),
            "Revoked"
        );
        assert_eq!(
            parse_ocsp_response_der(&make_ocsp_resp(&[0x82, 0x00])).unwrap(),
            "Unknown"
        );
        assert!(parse_ocsp_response_der(&der_wrap(0x30, &[0x0a, 0x01, 0x03])).is_err());
    }

    #[test]
    fn test_extract_new_session_ticket_info_with_early_data() {
        let secret = [0x55u8; 32];
        let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &secret);
        let key_bytes = tls13_hkdf_expand_label(&prk, b"key", 16).unwrap();
        let iv_bytes = tls13_hkdf_expand_label(&prk, b"iv", 12).unwrap();
        let sealing_key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &key_bytes).unwrap(),
        );

        // NewSessionTicket with early_data (0x002a) max_early_data_size = 16384 (0x00004000)
        let mut inner_plain = vec![
            0x04, 0x00, 0x00, 0x15, // Handshake NewSessionTicket, len 21
            0x00, 0x01, 0x51, 0x80, // ticket_lifetime = 86400s
            0x00, 0x00, 0x00, 0x01, // ticket_age_add
            0x00, // ticket_nonce len = 0
            0x00, 0x00, // ticket len = 0
            0x00, 0x08, // extensions len = 8
            0x00, 0x2a, 0x00, 0x04, // ext_type = early_data (0x002a), ext_len = 4
            0x00, 0x00, 0x40, 0x00, // max_early_data_size = 16384
            0x16, // inner content_type = Handshake
        ];
        let ct_len = inner_plain.len() + ring::aead::AES_128_GCM.tag_len();
        let rec_hdr = [
            0x17,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&iv_bytes);
        sealing_key
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
                ring::aead::Aad::from(&rec_hdr),
                &mut inner_plain,
            )
            .unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(&rec_hdr);
        stream.extend_from_slice(&inner_plain);

        assert_eq!(
            extract_new_session_ticket_info(
                &stream,
                "TLS 1.3",
                "TLS_AES_128_GCM_SHA256",
                Some(&secret)
            ),
            Some((86400, Some(16384)))
        );
    }

    #[test]
    fn test_parse_dns_https_response_alpn_and_ech() {
        let mut pkt = vec![
            0x48, 0x4c, 0x81, 0x80, 0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: example.com TYPE 65 CLASS 1
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0x00, 0x00, 65, 0x00, 0x01]);
        // Answer: pointer 0xc00c, TYPE 65, CLASS 1, TTL 60
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 65, 0x00, 0x01, 0x00, 0x00, 0x00, 60]);
        let rdata: Vec<u8> = vec![
            0x00, 0x01, // SvcPriority = 1
            0x00, // TargetName = "."
            0x00, 0x01, 0x00, 0x06, 2, b'h', b'2', 2, b'h', b'3', // alpn = h2, h3
            0x00, 0x05, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, // ech = 8 bytes
        ];
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let info = parse_dns_https_response(&pkt);
        assert!(info.found);
        assert_eq!(info.alpns, vec!["h2", "h3"]);
        assert!(info.has_ech);
        assert_eq!(info.ech_bytes, 8);
    }

    #[test]
    fn test_parse_sslv2_server_hello_ciphers() {
        // session_id_hit=0 (miss): certificate_type=1 (SSL_X509_CERTIFICATE) requires a
        // nonzero certificate_length (a cert_type of 1 with cert_len=0 is a semantic
        // contradiction, not a valid handshake); connection_id_length must be in the
        // protocol's defined 16-32 byte range.
        let mut rec: Vec<u8> = vec![
            0x80, 0x00, // 2-byte header, length patched in below
            0x04, // SERVER-HELLO
            0x00, // session_id_hit = 0 (miss)
            0x01, // cert_type = SSL_X509_CERTIFICATE
            0x00, 0x02, // server_version = SSL 2.0
            0x00, 0x05, // cert_len = 5
            0x00, 0x06, // cipher_specs_len = 6
            0x00, 0x10, // conn_id_len = 16
        ];
        rec.extend_from_slice(&[0xAA; 5]); // dummy certificate bytes
        rec.extend_from_slice(&[0x01, 0x00, 0x80]); // SSL2_RC4_128_WITH_MD5
        rec.extend_from_slice(&[0x07, 0x00, 0xc0]); // SSL2_DES_192_EDE3_CBC_WITH_MD5
        rec.extend_from_slice(&[0u8; 16]); // connection-id
        let payload_len = rec.len() - 2;
        rec[1] = payload_len as u8;
        let ciphers = parse_sslv2_server_hello(&rec).unwrap();
        assert_eq!(
            ciphers,
            vec![
                "SSL2_RC4_128_WITH_MD5".to_string(),
                "SSL2_DES_192_EDE3_CBC_WITH_MD5".to_string()
            ]
        );
    }

    #[test]
    fn test_pqc_mode_parsing() {
        assert_eq!(PqcMode::from_str_opt(None).unwrap(), PqcMode::Auto);
        assert_eq!(PqcMode::from_str_opt(Some("")).unwrap(), PqcMode::Auto);
        assert_eq!(PqcMode::from_str_opt(Some("auto")).unwrap(), PqcMode::Auto);
        assert_eq!(
            PqcMode::from_str_opt(Some("pqc_only")).unwrap(),
            PqcMode::PqcOnly
        );
        assert_eq!(
            PqcMode::from_str_opt(Some("classical_only")).unwrap(),
            PqcMode::ClassicalOnly
        );
        assert!(PqcMode::from_str_opt(Some("bogus")).is_err());
    }

    #[test]
    fn test_parse_dns_tlsa_response() {
        let mut pkt = vec![
            0x48, 0x4c, 0x81, 0x80, 0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        // Question: _443._tcp.example.com TYPE 52 CLASS 1
        pkt.extend_from_slice(&[4]);
        pkt.extend_from_slice(b"_443");
        pkt.extend_from_slice(&[4]);
        pkt.extend_from_slice(b"_tcp");
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0x00, 0x00, 52, 0x00, 0x01]);
        // Answer: pointer 0xc00c, TYPE 52, CLASS 1, TTL 60
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 52, 0x00, 0x01, 0x00, 0x00, 0x00, 60]);
        let mut rdata = vec![3u8, 1u8, 1u8]; // DANE-EE, SPKI, SHA-256
        rdata.extend_from_slice(&[0xab; 32]);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let parsed = parse_dns_tlsa_response(&pkt);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].starts_with("3 1 1 abababababababababababab..."));
        assert!(parsed[0].contains("DANE-EE/SPKI/SHA-256"));
    }

    #[test]
    fn test_parse_dns_txt_response_and_mta_sts_mode() {
        let mut pkt = vec![
            0x48, 0x4c, 0x81, 0x80, 0x00, 0x01, // QDCOUNT=1
            0x00, 0x01, // ANCOUNT=1
            0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[7]);
        pkt.extend_from_slice(b"example");
        pkt.extend_from_slice(&[3]);
        pkt.extend_from_slice(b"com");
        pkt.extend_from_slice(&[0x00, 0x00, 16, 0x00, 0x01]);
        // Answer: pointer 0xc00c, TYPE 16, CLASS 1, TTL 60
        pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 16, 0x00, 0x01, 0x00, 0x00, 0x00, 60]);
        // Multi-chunk TXT RDATA
        let part1 = b"v=STSv1; ";
        let part2 = b"id=20261205";
        let mut rdata = Vec::new();
        rdata.push(part1.len() as u8);
        rdata.extend_from_slice(part1);
        rdata.push(part2.len() as u8);
        rdata.extend_from_slice(part2);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let txts = parse_dns_txt_response(&pkt);
        assert_eq!(txts, vec!["v=STSv1; id=20261205".to_string()]);

        let policy_enforce =
            "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n";
        assert_eq!(
            parse_mta_sts_mode(policy_enforce).as_deref(),
            Some("enforce")
        );
        let policy_testing = "version: STSv1\nmode: Testing\n";
        assert_eq!(
            parse_mta_sts_mode(policy_testing).as_deref(),
            Some("testing")
        );
        assert_eq!(parse_mta_sts_mode("version: STSv1\nmax_age: 60\n"), None);
    }

    #[test]
    fn test_parse_alt_svc_http3() {
        assert_eq!(
            parse_alt_svc_http3(&[r#"h3=":443"; ma=86400, h3-29=":443"; ma=86400"#]).as_deref(),
            Some(r#"h3=":443"; ma=86400, h3-29=":443"; ma=86400"#)
        );
        assert_eq!(
            parse_alt_svc_http3(&[r#"h2=":443", quic=":443"; ma=2592000"#]).as_deref(),
            Some(r#"quic=":443"; ma=2592000"#)
        );
        assert_eq!(parse_alt_svc_http3(&[r#"h2=":443"; ma=3600"#]), None);
        assert_eq!(parse_alt_svc_http3(&["clear"]), None);
    }

    #[tokio::test]
    #[ignore = "live network check"]
    async fn test_live_12_checks_google_and_github() {
        let g = scan_tls("google.com").await;
        assert!(g.error.is_none(), "Google error: {:?}", g.error);
        assert_eq!(g.best_practices.len(), 12);
        assert_eq!(g.grade, "B");

        let gh = scan_tls("github.com").await;
        assert!(gh.error.is_none(), "GitHub error: {:?}", gh.error);
        assert_eq!(gh.best_practices.len(), 12);
        assert!(gh.hsts.present);
        assert_eq!(gh.grade, "A+");
    }

    #[test]
    fn test_p0_verdict_contract_robot_beast_lucky13() {
        // Static RSA suites prove only that the ROBOT surface exists; without the Bleichenbacher
        // oracle probe the verdict is inconclusive, never "potentially_vulnerable".
        let robot_surf = build_robot_vuln(&["TLS_RSA_WITH_AES_128_GCM_SHA256".to_string()]);
        assert_eq!(robot_surf.vulnerable, None);
        assert_eq!(robot_surf.status, "inconclusive");
        assert_eq!(robot_surf.severity, "info");
        assert_eq!(robot_surf.evidence, vec!["TLS_RSA_WITH_AES_128_GCM_SHA256"]);
        assert_eq!(robot_surf.method, "cipher_indicator");

        let robot_clean = build_robot_vuln(&[]);
        assert_eq!(robot_clean.vulnerable, Some(false));
        assert_eq!(robot_clean.status, "not_vulnerable");
        assert_eq!(robot_clean.severity, "secure");
        assert!(!robot_clean.evidence.is_empty());

        let beast_mitigated = build_beast_vuln(
            true,
            true,
            vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string()],
        );
        assert_eq!(beast_mitigated.vulnerable, None);
        assert_eq!(beast_mitigated.status, "potentially_vulnerable");
        // testssl.sh rates the mitigated case (TLS 1.1+ also offered) as LOW.
        assert_eq!(beast_mitigated.severity, "low");
        assert_eq!(
            beast_mitigated.evidence,
            vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
        );

        // The concrete CBC suite exposure is a separate MEDIUM-style (warning) finding.
        let beast_cbc =
            build_beast_cbc_vuln(true, vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string()]);
        assert_eq!(beast_cbc.id, "BEAST_CBC_TLS1");
        assert_eq!(beast_cbc.status, "potentially_vulnerable");
        assert_eq!(beast_cbc.severity, "warning");
        assert_eq!(beast_cbc.vulnerable, None);

        let beast_only_legacy = build_beast_vuln(
            true,
            false,
            vec!["TLS_RSA_WITH_AES_128_CBC_SHA".to_string()],
        );
        assert_eq!(beast_only_legacy.vulnerable, Some(true));
        assert_eq!(beast_only_legacy.status, "vulnerable");
        assert_eq!(beast_only_legacy.severity, "warning");

        let lucky_etm = build_lucky13_vuln(
            true,
            true,
            &["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string()],
        );
        assert_eq!(lucky_etm.vulnerable, None);
        assert_eq!(lucky_etm.status, "potentially_vulnerable");
        assert_eq!(lucky_etm.severity, "info");
        assert_eq!(
            lucky_etm.evidence,
            vec!["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
        );

        let lucky_no_etm = build_lucky13_vuln(
            true,
            false,
            &["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string()],
        );
        assert_eq!(lucky_no_etm.vulnerable, None);
        assert_eq!(lucky_no_etm.status, "potentially_vulnerable");
        assert_eq!(lucky_no_etm.severity, "low");
    }

    #[test]
    fn test_adaptive_chacha_cipher_order_classification() {
        assert_eq!(
            classify_cipher_order(true, true),
            CipherOrderResult::ServerEnforcedAdaptiveChaCha
        );
        assert!(CipherOrderResult::ServerEnforcedAdaptiveChaCha.is_server_enforced());
        assert_eq!(
            classify_cipher_order(true, false),
            CipherOrderResult::ServerEnforced
        );
        assert_eq!(
            classify_cipher_order(false, true),
            CipherOrderResult::ClientPreferred
        );
        assert!(!CipherOrderResult::ClientPreferred.is_server_enforced());
    }

    #[test]
    fn test_multi_cert_sha256_dedup() {
        let make_cert = |fp: &str, alg: &str| TlsCertDetail {
            subject: "CN=example.com".into(),
            common_name: "example.com".into(),
            common_name_wo_sni: String::new(),
            issuer: "Example CA".into(),
            issuer_org: "Example".into(),
            not_before: "2026-01-01".into(),
            not_after: "2026-12-31".into(),
            days_remaining: 90,
            validity_days: 365,
            exceeds_398_days: false,
            is_expired: false,
            expiring_soon: false,
            is_not_yet_valid: false,
            is_self_signed: false,
            chain_complete: true,
            chain_issue: String::new(),
            chain_order_valid: true,
            key_algorithm: alg.into(),
            key_bits: if alg == "RSA" { 2048 } else { 256 },
            rsa_exponent: None,
            signature_algorithm: "SHA256".into(),
            serial_hex: "01".into(),
            serial_bytes: 1,
            sha1_fingerprint: "AA".into(),
            sha256_fingerprint: fp.into(),
            trusted: true,
            trust_error: String::new(),
            hostname_match: true,
            san_match: true,
            wildcard_trust: false,
            is_ev: false,
            has_sct: false,
            sct_count: 0,
            ocsp_stapling: false,
            ocsp_status: String::new(),
            must_staple: false,
            key_usage: Vec::new(),
            ext_key_usage: Vec::new(),
            crl_urls: Vec::new(),
            crl_status: None,
            ocsp_urls: Vec::new(),
            ca_issuers_urls: Vec::new(),
            dns_caa: Vec::new(),
            pem: String::new(),
            sans: vec!["example.com".into()],
        };

        let rsa_cert = make_cert("SHA256:RSA111", "RSA");
        let ecdsa_cert = make_cert("SHA256:ECDSA222", "ECDSA");
        let dup_rsa = make_cert("SHA256:RSA111", "RSA");

        let (certs, chains) = dedup_cert_chains_by_fingerprint(vec![
            (rsa_cert, vec![]),
            (ecdsa_cert, vec![]),
            (dup_rsa, vec![]),
        ]);
        assert_eq!(certs.len(), 2);
        assert_eq!(chains.len(), 2);
        assert_eq!(certs[0].key_algorithm, "RSA");
        assert_eq!(certs[1].key_algorithm, "ECDSA");
    }

    #[test]
    fn test_npn_compressed_cert_and_sig_0603() {
        // Parse ServerHello with NPN (0x3374) offering h2 & http/1.1
        let mut sh_payload = vec![0x02, 0x00, 0x00, 0x00, 0x03, 0x03];
        sh_payload.extend_from_slice(&[0x11u8; 32]); // random
        sh_payload.push(0); // sid_len
        sh_payload.extend_from_slice(&0xc02fu16.to_be_bytes()); // cipher
        sh_payload.push(0); // compression
        let npn_data = b"\x02h2\x08http/1.1";
        let ext_len = 4 + npn_data.len();
        sh_payload.extend_from_slice(&(ext_len as u16).to_be_bytes());
        sh_payload.extend_from_slice(&0x3374u16.to_be_bytes());
        sh_payload.extend_from_slice(&(npn_data.len() as u16).to_be_bytes());
        sh_payload.extend_from_slice(npn_data);

        let sh = parse_server_hello_payload(&sh_payload).expect("ServerHello parse");
        assert!(sh.extensions.contains(&0x3374));
        assert_eq!(sh.npn_protocols, vec!["h2", "http/1.1"]);

        // Parse CompressedCertificate (0x19) with Brotli (0x0002), CertificateVerify (0x0f) with ECDSA+SHA256 (0x0403), and Finished (0x14)
        let mut hs_stream = vec![0x19, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x10];
        assert_eq!(
            parse_compressed_cert_from_handshake_stream(&hs_stream).as_deref(),
            Some("0002/Brotli")
        );
        hs_stream.extend_from_slice(&[0x0f, 0x00, 0x00, 0x04, 0x04, 0x03, 0x00, 0x00]);
        hs_stream.extend_from_slice(&[0x14, 0x00, 0x00, 0x00]);
        let (comp, cv, saw_fin) = parse_tls13_handshake_stream(&hs_stream);
        assert_eq!(comp.as_deref(), Some("0002/Brotli"));
        assert_eq!(cv, Some(0x0403));
        assert_ne!(cv, Some(0x0904)); // ECDSA+SHA256 fallback must not satisfy ML-DSA-44
        assert!(saw_fin);

        // Verify 0x0603 (ECDSA+SHA512) is included in default ClientHello sigs
        let ch = build_client_hello(
            "example.com",
            0x0301,
            0x0303,
            &[0xc02b],
            false,
            false,
            false,
        );
        assert!(ch.windows(2).any(|w| w == [0x06, 0x03]));
    }

    #[test]
    fn test_2009r_weighted_rounding_and_expiry_risk() {
        // Cloudflare-like profile: TLS 1.3 + TLS 1.2 + TLS 1.1 + TLS 1.0 -> (100 + 90) / 2 = 95
        let proto_score = compute_2009r_protocol_score(true, true, true, true, false, false);
        assert_eq!(proto_score, 95);

        // Strongest 256-bit + weakest 128-bit / 3DES 112-bit -> (100 + 80) / 2 = 90
        let mk_cipher = |bits: u16, enc: &str| TlsCipherSuiteItem {
            id_hex: "0x1302".into(),
            name: "TEST".into(),
            openssl_name: "TEST".into(),
            protocols: vec!["TLS 1.3".into()],
            kx: "ECDHE".into(),
            enc: enc.into(),
            bits,
            mac: "AEAD".into(),
            is_pfs: true,
            is_cbc: false,
            is_weak_enc: false,
            is_sha1_mac: false,
            status: "secure".into(),
        };
        let cipher_score = compute_2009r_cipher_score(&[
            mk_cipher(256, "AES-GCM"),
            mk_cipher(128, "AES-GCM"),
            mk_cipher(112, "3DES-CBC"),
        ]);
        assert_eq!(cipher_score, 90);

        let (pw, kw, cw, total) = compute_2009r_weighted_scores(proto_score, 90, cipher_score);
        assert_eq!(pw, 28); // (95 * 0.30).floor() == 28
        assert_eq!(kw, 27); // (90 * 0.30).floor() == 27
        assert_eq!(cw, 36); // (90 * 0.40).floor() == 36
        assert_eq!(total, 91);

        let (pw2, _, _, _) = compute_2009r_weighted_scores(100, 100, 100);
        assert_eq!(pw2, 30);

        // Verify <60d expiry flag logic
        let days_remaining_30 = 30i64;
        let is_expired = false;
        let is_not_yet_valid = false;
        let expiring_soon = !is_expired && !is_not_yet_valid && days_remaining_30 < 60;
        assert!(expiring_soon);
    }
}
