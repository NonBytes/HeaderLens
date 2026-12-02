use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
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
    pub protocols: Vec<String>,
    pub kx: String,
    pub enc: String,
    pub mac: String,
    pub is_pfs: bool,
    pub is_cbc: bool,
    pub is_weak_enc: bool,
    pub is_sha1_mac: bool,
    pub status: String, // "secure" | "warning" | "insecure"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsVulnItem {
    pub id: String,
    pub name: String,
    pub vulnerable: bool,
    pub severity: String, // "secure" | "warning" | "critical" | "info"
    pub summary: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertDetail {
    pub subject: String,
    pub common_name: String,
    pub issuer: String,
    pub issuer_org: String,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub validity_days: i64,
    pub exceeds_398_days: bool,
    pub is_expired: bool,
    pub is_not_yet_valid: bool,
    pub is_self_signed: bool,
    pub chain_complete: bool,
    pub chain_issue: String,
    pub key_algorithm: String,
    pub key_bits: usize,
    pub signature_algorithm: String,
    pub serial_hex: String,
    pub sha256_fingerprint: String,
    pub trusted: bool,
    pub trust_error: String,
    pub hostname_match: bool,
    pub san_match: bool,
    pub has_sct: bool,
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsChainEntry {
    pub index: usize,
    pub role: String,
    pub subject: String,
    pub issuer: String,
    pub valid_until: String,
    pub key_info: String,
    pub sig_alg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsScanResult {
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
    pub hsts: TlsHstsInfo,
    pub best_practices: Vec<TlsBestPracticeItem>,
    pub protocols: Vec<TlsProtocolItem>,
    pub cipher_checks: Vec<TlsCheckItem>,
    pub accepted_ciphers: Vec<TlsCipherSuiteItem>,
    pub vulnerabilities: Vec<TlsVulnItem>,
    pub certificate: Option<TlsCertDetail>,
    pub cert_chain: Vec<TlsChainEntry>,
    pub raw_summary: String,
    pub error: Option<String>,
}

#[derive(Debug)]
struct AcceptAnyCertVerifier;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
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

#[derive(Debug, Clone)]
struct ServerHelloInfo {
    version: u16,
    cipher_suite: u16,
    compression: u8,
    secure_renegotiation: bool,
    heartbeat_ext: bool,
}

#[derive(Debug, Clone)]
struct CipherMeta {
    name: &'static str,
    kx: &'static str,
    enc: &'static str,
    mac: &'static str,
    is_pfs: bool,
    is_cbc: bool,
    is_weak_enc: bool,
}

fn lookup_cipher_meta(id: u16) -> Option<CipherMeta> {
    let m = match id {
        // TLS 1.3 (RFC 8446)
        0x1301 => CipherMeta { name: "TLS_AES_128_GCM_SHA256", kx: "TLS 1.3 (Ephemeral)", enc: "AES-128-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0x1302 => CipherMeta { name: "TLS_AES_256_GCM_SHA384", kx: "TLS 1.3 (Ephemeral)", enc: "AES-256-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0x1303 => CipherMeta { name: "TLS_CHACHA20_POLY1305_SHA256", kx: "TLS 1.3 (Ephemeral)", enc: "CHACHA20-POLY1305", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0x1304 => CipherMeta { name: "TLS_AES_128_CCM_SHA256", kx: "TLS 1.3 (Ephemeral)", enc: "AES-128-CCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0x1305 => CipherMeta { name: "TLS_AES_128_CCM_8_SHA256", kx: "TLS 1.3 (Ephemeral)", enc: "AES-128-CCM-8", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: true },

        // ECDHE + AEAD
        0xc02b => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", kx: "ECDHE", enc: "AES-128-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xc02c => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", kx: "ECDHE", enc: "AES-256-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xc02f => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kx: "ECDHE", enc: "AES-128-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xc030 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", kx: "ECDHE", enc: "AES-256-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xcca8 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", kx: "ECDHE", enc: "CHACHA20-POLY1305", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xcca9 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", kx: "ECDHE", enc: "CHACHA20-POLY1305", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xc0ac => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", kx: "ECDHE", enc: "AES-128-CCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xc0ad => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", kx: "ECDHE", enc: "AES-256-CCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },

        // DHE + AEAD
        0x009e => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", kx: "DHE", enc: "AES-128-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0x009f => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", kx: "DHE", enc: "AES-256-GCM", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },
        0xccaa => CipherMeta { name: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", kx: "DHE", enc: "CHACHA20-POLY1305", mac: "AEAD", is_pfs: true, is_cbc: false, is_weak_enc: false },

        // ECDHE + CBC (SHA256/SHA384)
        0xc023 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", kx: "ECDHE", enc: "AES-128-CBC", mac: "SHA256", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc024 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", kx: "ECDHE", enc: "AES-256-CBC", mac: "SHA384", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc027 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", kx: "ECDHE", enc: "AES-128-CBC", mac: "SHA256", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc028 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", kx: "ECDHE", enc: "AES-256-CBC", mac: "SHA384", is_pfs: true, is_cbc: true, is_weak_enc: false },

        // ECDHE + CBC + SHA1
        0xc009 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", kx: "ECDHE", enc: "AES-128-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc00a => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", kx: "ECDHE", enc: "AES-256-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc013 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", kx: "ECDHE", enc: "AES-128-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0xc014 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", kx: "ECDHE", enc: "AES-256-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },

        // DHE + CBC
        0x0067 => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", kx: "DHE", enc: "AES-128-CBC", mac: "SHA256", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0x006b => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", kx: "DHE", enc: "AES-256-CBC", mac: "SHA256", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0x0033 => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", kx: "DHE", enc: "AES-128-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },
        0x0039 => CipherMeta { name: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", kx: "DHE", enc: "AES-256-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: false },

        // Static RSA + AEAD (No PFS)
        0x009c => CipherMeta { name: "TLS_RSA_WITH_AES_128_GCM_SHA256", kx: "RSA", enc: "AES-128-GCM", mac: "AEAD", is_pfs: false, is_cbc: false, is_weak_enc: false },
        0x009d => CipherMeta { name: "TLS_RSA_WITH_AES_256_GCM_SHA384", kx: "RSA", enc: "AES-256-GCM", mac: "AEAD", is_pfs: false, is_cbc: false, is_weak_enc: false },
        0xc09c => CipherMeta { name: "TLS_RSA_WITH_AES_128_CCM", kx: "RSA", enc: "AES-128-CCM", mac: "AEAD", is_pfs: false, is_cbc: false, is_weak_enc: false },
        0xc09d => CipherMeta { name: "TLS_RSA_WITH_AES_256_CCM", kx: "RSA", enc: "AES-256-CCM", mac: "AEAD", is_pfs: false, is_cbc: false, is_weak_enc: false },

        // Static RSA + CBC (No PFS + CBC)
        0x003c => CipherMeta { name: "TLS_RSA_WITH_AES_128_CBC_SHA256", kx: "RSA", enc: "AES-128-CBC", mac: "SHA256", is_pfs: false, is_cbc: true, is_weak_enc: false },
        0x003d => CipherMeta { name: "TLS_RSA_WITH_AES_256_CBC_SHA256", kx: "RSA", enc: "AES-256-CBC", mac: "SHA256", is_pfs: false, is_cbc: true, is_weak_enc: false },
        0x002f => CipherMeta { name: "TLS_RSA_WITH_AES_128_CBC_SHA", kx: "RSA", enc: "AES-128-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: false },
        0x0035 => CipherMeta { name: "TLS_RSA_WITH_AES_256_CBC_SHA", kx: "RSA", enc: "AES-256-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: false },
        0x0041 => CipherMeta { name: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", kx: "RSA", enc: "CAMELLIA-128-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: false },
        0x0084 => CipherMeta { name: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", kx: "RSA", enc: "CAMELLIA-256-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: false },

        // Weak 3DES (SWEET32 + CBC + SHA1)
        0x000a => CipherMeta { name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", kx: "RSA", enc: "3DES-EDE-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: true },
        0x0016 => CipherMeta { name: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", kx: "DHE", enc: "3DES-EDE-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: true },
        0xc012 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", kx: "ECDHE", enc: "3DES-EDE-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: true },
        0xc008 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", kx: "ECDHE", enc: "3DES-EDE-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: true },

        // Broken RC4
        0x0004 => CipherMeta { name: "TLS_RSA_WITH_RC4_128_MD5", kx: "RSA", enc: "RC4-128", mac: "MD5", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x0005 => CipherMeta { name: "TLS_RSA_WITH_RC4_128_SHA", kx: "RSA", enc: "RC4-128", mac: "SHA1", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0xc007 => CipherMeta { name: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", kx: "ECDHE", enc: "RC4-128", mac: "SHA1", is_pfs: true, is_cbc: false, is_weak_enc: true },
        0xc011 => CipherMeta { name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", kx: "ECDHE", enc: "RC4-128", mac: "SHA1", is_pfs: true, is_cbc: false, is_weak_enc: true },

        // Broken DES / EXPORT / NULL / ANON
        0x0009 => CipherMeta { name: "TLS_RSA_WITH_DES_CBC_SHA", kx: "RSA", enc: "DES-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: true },
        0x0015 => CipherMeta { name: "TLS_DHE_RSA_WITH_DES_CBC_SHA", kx: "DHE", enc: "DES-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: true },
        0x0003 => CipherMeta { name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", kx: "RSA-EXPORT", enc: "RC4-40", mac: "MD5", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x0008 => CipherMeta { name: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", kx: "RSA-EXPORT", enc: "DES40-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: true },
        0x0014 => CipherMeta { name: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", kx: "DHE-EXPORT", enc: "DES40-CBC", mac: "SHA1", is_pfs: true, is_cbc: true, is_weak_enc: true },
        0x0001 => CipherMeta { name: "TLS_RSA_WITH_NULL_MD5", kx: "RSA", enc: "NULL", mac: "MD5", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x0002 => CipherMeta { name: "TLS_RSA_WITH_NULL_SHA", kx: "RSA", enc: "NULL", mac: "SHA1", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x003b => CipherMeta { name: "TLS_RSA_WITH_NULL_SHA256", kx: "RSA", enc: "NULL", mac: "SHA256", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0xc015 => CipherMeta { name: "TLS_ECDH_anon_WITH_NULL_SHA", kx: "ANON", enc: "NULL", mac: "SHA1", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x0018 => CipherMeta { name: "TLS_DH_anon_WITH_RC4_128_MD5", kx: "ANON", enc: "RC4-128", mac: "MD5", is_pfs: false, is_cbc: false, is_weak_enc: true },
        0x0034 => CipherMeta { name: "TLS_DH_anon_WITH_AES_128_CBC_SHA", kx: "ANON", enc: "AES-128-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: true },
        0x003a => CipherMeta { name: "TLS_DH_anon_WITH_AES_256_CBC_SHA", kx: "ANON", enc: "AES-256-CBC", mac: "SHA1", is_pfs: false, is_cbc: true, is_weak_enc: true },
        _ => return None,
    };
    Some(m)
}

fn cipher_name(id: u16) -> String {
    lookup_cipher_meta(id)
        .map(|m| m.name.to_string())
        .unwrap_or_else(|| format!("0x{:04x}", id))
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
            protocols,
            kx: m.kx.to_string(),
            enc: m.enc.to_string(),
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
            protocols,
            kx: "Unknown".into(),
            enc: "Unknown".into(),
            mac: "Unknown".into(),
            is_pfs: false,
            is_cbc: false,
            is_weak_enc: false,
            is_sha1_mac: false,
            status: "info".into(),
        }
    }
}

fn parse_target_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty target".into());
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);

    let authority = without_scheme.split('/').next().unwrap_or(without_scheme).trim();
    if authority.is_empty() {
        return Err("Invalid hostname".into());
    }

    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ipv6, after)) = rest.split_once(']') {
            let port = if let Some(p_str) = after.strip_prefix(':') {
                p_str.parse::<u16>().map_err(|_| format!("Invalid port: {}", p_str))?
            } else {
                443
            };
            return Ok((ipv6.to_string(), port));
        }
    }

    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            let port = p_str.parse::<u16>().map_err(|_| format!("Invalid port: {}", p_str))?;
            return Ok((h.to_string(), port));
        }
    }

    Ok((authority.to_string(), 443))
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
    let mut extensions = Vec::new();

    // 0x0000: SNI (skip if raw IP literal)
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

    // 0x000a: supported_groups (x25519, secp256r1, secp384r1, ffdhe2048, ffdhe3072)
    let groups: [u16; 5] = [0x001d, 0x0017, 0x0018, 0x0100, 0x0101];
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    extensions.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        extensions.extend_from_slice(&g.to_be_bytes());
    }

    // 0x000b: ec_point_formats (uncompressed)
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 0x000d: signature_algorithms
    if client_version >= 0x0303 {
        let sigs: [u16; 10] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0203,
        ];
        extensions.extend_from_slice(&0x000du16.to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2 + 2) as u16).to_be_bytes());
        extensions.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for s in sigs {
            extensions.extend_from_slice(&s.to_be_bytes());
        }
    }

    // 0xff01: renegotiation_info (empty)
    extensions.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // 0x000f: heartbeat (peer_allowed_to_send = 1)
    if include_heartbeat {
        extensions.extend_from_slice(&[0x00, 0x0f, 0x00, 0x01, 0x01]);
    }

    if tls13_only {
        // 0x002b: supported_versions -> [TLS 1.3 (0x0304)]
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // 0x0033: key_share -> X25519 (0x001d) 32-byte basepoint (9)
        let mut pubkey = [0u8; 32];
        pubkey[0] = 9;
        let entry_len: u16 = 2 + 2 + 32;
        extensions.extend_from_slice(&0x0033u16.to_be_bytes());
        extensions.extend_from_slice(&(entry_len + 2).to_be_bytes());
        extensions.extend_from_slice(&entry_len.to_be_bytes());
        extensions.extend_from_slice(&0x001du16.to_be_bytes());
        extensions.extend_from_slice(&32u16.to_be_bytes());
        extensions.extend_from_slice(&pubkey);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&client_version.to_be_bytes());

    let random: [u8; 32] = [
        0x5a, 0x17, 0x9c, 0x42, 0x11, 0x8e, 0x30, 0xd4,
        0x71, 0x2b, 0x6f, 0xa8, 0x09, 0xc3, 0x55, 0xee,
        0x18, 0x4b, 0x91, 0x02, 0xdf, 0x64, 0x3a, 0x77,
        0x80, 0xbc, 0x29, 0x4d, 0xf1, 0x06, 0x53, 0xa9,
    ];
    body.extend_from_slice(&random);

    if tls13_only {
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
    handshake.push(0x01); // ClientHello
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

async fn send_client_hello_probe(addr: SocketAddr, packet: Vec<u8>) -> Option<ServerHelloInfo> {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&packet).await.ok()?;

        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok()?;
        let content_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if content_type != 0x16 || rec_len < 42 || rec_len > 16384 {
            return None;
        }

        let mut payload = vec![0u8; rec_len];
        stream.read_exact(&mut payload).await.ok()?;

        if payload[0] != 0x02 {
            return None;
        }
        let mut negotiated_ver = u16::from_be_bytes([payload[4], payload[5]]);
        let sid_len = *payload.get(38)? as usize;
        let idx = 39 + sid_len;
        if payload.len() < idx + 3 {
            return None;
        }
        let cipher_suite = u16::from_be_bytes([payload[idx], payload[idx + 1]]);
        let compression = payload[idx + 2];

        let mut secure_renegotiation = false;
        let mut heartbeat_ext = false;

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
                let ext_data = &payload[cur..cur + ext_len];
                if ext_type == 0x002b && ext_data.len() == 2 {
                    negotiated_ver = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                } else if ext_type == 0xff01 {
                    secure_renegotiation = true;
                } else if ext_type == 0x000f {
                    heartbeat_ext = true;
                }
                cur += ext_len;
            }
        }

        Some(ServerHelloInfo {
            version: negotiated_ver,
            cipher_suite,
            compression,
            secure_renegotiation,
            heartbeat_ext,
        })
    };

    timeout(Duration::from_millis(3200), fut).await.ok().flatten()
}

/// Enumerate every accepted cipher suite for a given TLS protocol version by iteratively peeling
/// each selected cipher from the ClientHello candidate list.
async fn peel_accepted_ciphers(
    addr: SocketAddr,
    host: &str,
    record_ver: u16,
    client_ver: u16,
    expected_ver: u16,
    tls13_only: bool,
    candidates: &[u16],
) -> Vec<u16> {
    let mut remaining: Vec<u16> = candidates.to_vec();
    let mut accepted: Vec<u16> = Vec::new();

    for _ in 0..28 {
        if remaining.is_empty() {
            break;
        }
        let pkt = build_client_hello(host, record_ver, client_ver, &remaining, false, tls13_only, false);
        match send_client_hello_probe(addr, pkt).await {
            Some(sh) if sh.version == expected_ver => {
                if accepted.contains(&sh.cipher_suite) {
                    break;
                }
                accepted.push(sh.cipher_suite);
                remaining.retain(|&c| c != sh.cipher_suite);
            }
            _ => break,
        }
    }

    accepted
}

/// Probe Diffie-Hellman (DHE) key exchange and extract the prime modulus `dh_p` bit length
/// from the TLS `ServerKeyExchange` (0x0c) message (RFC 5246 §7.4.3).
async fn probe_dhe_prime_bits(addr: SocketAddr, host: &str) -> Option<(String, usize)> {
    // Offer DHE ciphers WITHOUT supported_groups FFDHE extension so legacy 512/1024-bit DH servers reveal their default prime
    let dhe_ciphers: [u16; 10] = [
        0x009e, 0x009f, 0xccaa, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016, 0x0015, 0x0014,
    ];

    let mut extensions = Vec::new();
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
    let sigs: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0201, 0x0203];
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
    hs.extend_from_slice(&[((blen >> 16) & 0xff) as u8, ((blen >> 8) & 0xff) as u8, (blen & 0xff) as u8]);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&0x0301u16.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);

    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&rec).await.ok()?;

        let mut hs_buf: Vec<u8> = Vec::new();
        let mut selected_cipher: Option<u16> = None;

        // Read up to 6 TLS records until ServerKeyExchange (0x0c) or ServerHelloDone (0x0e)
        for _ in 0..6 {
            let mut hdr = [0u8; 5];
            if stream.read_exact(&mut hdr).await.is_err() {
                break;
            }
            if hdr[0] != 0x16 {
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

            // Walk concatenated handshake messages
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
                        selected_cipher = Some(u16::from_be_bytes([mbody[35 + sid_len], mbody[35 + sid_len + 1]]));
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
                        let cname = selected_cipher.map(cipher_name).unwrap_or_else(|| "TLS_DHE_*".into());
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

    timeout(Duration::from_millis(3800), fut).await.ok().flatten()
}

/// Probe SSLv2 (legacy 2-byte record header ClientHello) to ensure complete `< TLS 1.2` coverage.
async fn probe_sslv2(addr: SocketAddr) -> bool {
    let pkt: [u8; 33] = [
        0x80, 0x1f, // SSLv2 record length = 31
        0x01,       // CLIENT-HELLO
        0x00, 0x02, // SSL 2.0
        0x00, 0x06, // cipher_specs_length = 6 (2 x 3-byte cipher specs)
        0x00, 0x00, // session_id_length = 0
        0x00, 0x10, // challenge_length = 16
        0x01, 0x00, 0x80, // SSL_CK_RC4_128_WITH_MD5
        0x07, 0x00, 0xc0, // SSL_CK_DES_192_EDE3_CBC_WITH_MD5
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    ];
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&pkt).await.ok()?;
        let mut resp = [0u8; 5];
        stream.read_exact(&mut resp).await.ok()?;
        // SSLv2 ServerHello has MSB set in length header and msg_type == 0x04 at byte 2 (or 3 for 3-byte hdr)
        Some((resp[0] & 0x80 != 0) && (resp[2] == 0x04 || resp[3] == 0x04))
    };
    timeout(Duration::from_millis(2400), fut).await.ok().flatten().unwrap_or(false)
}

/// Probe HTTPS endpoint for `Strict-Transport-Security` (HSTS) header even if the certificate is self-signed.
async fn probe_hsts_header(addr: SocketAddr, host: &str, port: u16) -> TlsHstsInfo {
    let host_authority = if host.contains(':') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    let url = if port == 443 {
        format!("https://{}/", host_authority)
    } else {
        format!("https://{}:{}/", host_authority, port)
    };

    let mut builder = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .user_agent("HeaderLens/0.3.1");

    if host.parse::<std::net::IpAddr>().is_err() {
        builder = builder.resolve(host, addr);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return TlsHstsInfo {
                checked: false,
                status_code: 0,
                present: false,
                value: String::new(),
                max_age: None,
                include_subdomains: false,
                preload: false,
                status: "info".into(),
                note: format!("Could not initialize HTTP client: {}", e),
            };
        }
    };

    match client.get(&url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if let Some(val_hdr) = resp.headers().get("strict-transport-security") {
                let raw_val = val_hdr.to_str().unwrap_or("").trim().to_string();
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
                        "HSTS max-age=0 explicitly disables Strict-Transport-Security protection.".to_string(),
                    ),
                    Some(secs) if secs < 31_536_000 => (
                        "warning".to_string(),
                        format!(
                            "HSTS enabled ({} days), but max-age is shorter than the recommended 1 year (31,536,000s).",
                            secs / 86400
                        ),
                    ),
                    Some(secs) => (
                        "secure".to_string(),
                        format!(
                            "HSTS enforced for {} days{}{}.",
                            secs / 86400,
                            if include_subdomains { " · includeSubDomains" } else { "" },
                            if preload { " · preload" } else { "" }
                        ),
                    ),
                    None => (
                        "warning".to_string(),
                        "Strict-Transport-Security header present but missing valid max-age directive.".to_string(),
                    ),
                };

                TlsHstsInfo {
                    checked: true,
                    status_code: code,
                    present: true,
                    value: raw_val,
                    max_age,
                    include_subdomains,
                    preload,
                    status,
                    note,
                }
            } else {
                let redir_hint = if (300..400).contains(&code) {
                    format!(" (HTTP {} redirect response did not include Strict-Transport-Security)", code)
                } else {
                    format!(" (HTTP {} response)", code)
                };
                TlsHstsInfo {
                    checked: true,
                    status_code: code,
                    present: false,
                    value: String::new(),
                    max_age: None,
                    include_subdomains: false,
                    preload: false,
                    status: "insecure".into(),
                    note: format!("Missing Strict-Transport-Security (HSTS) header{}.", redir_hint),
                }
            }
        }
        Err(_) => TlsHstsInfo {
            checked: false,
            status_code: 0,
            present: false,
            value: String::new(),
            max_age: None,
            include_subdomains: false,
            preload: false,
            status: "info".into(),
            note: "No HTTP response on this TLS port (non-HTTPS service or HTTP request rejected).".into(),
        },
    }
}

struct RustlsHandshakeInfo {
    trusted: bool,
    trust_error: String,
    protocol: String,
    cipher: String,
    alpn: String,
    certs_der: Vec<Vec<u8>>,
}

async fn run_rustls_inspection(addr: SocketAddr, host: &str) -> Result<RustlsHandshakeInfo, String> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {}", host))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut strict_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    strict_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let strict_connector = tokio_rustls::TlsConnector::from(Arc::new(strict_cfg));

    let strict_attempt = timeout(Duration::from_secs(6), async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        strict_connector
            .connect(server_name.clone(), tcp)
            .await
            .map_err(|e| e.to_string())
    })
    .await;

    match strict_attempt {
        Ok(Ok(tls_stream)) => {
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
            let certs_der = conn
                .peer_certificates()
                .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default();

            Ok(RustlsHandshakeInfo {
                trusted: true,
                trust_error: String::new(),
                protocol,
                cipher,
                alpn,
                certs_der,
            })
        }
        Ok(Err(strict_err)) => {
            let mut insecure_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifier))
                .with_no_client_auth();
            insecure_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let insecure_connector = tokio_rustls::TlsConnector::from(Arc::new(insecure_cfg));

            let fallback = timeout(Duration::from_secs(6), async {
                let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
                insecure_connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|_| "TLS handshake timed out".to_string())??;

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
            let certs_der = conn
                .peer_certificates()
                .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
                .unwrap_or_default();

            Ok(RustlsHandshakeInfo {
                trusted: false,
                trust_error: strict_err,
                protocol,
                cipher,
                alpn,
                certs_der,
            })
        }
        Err(_) => Err("TLS connection timed out".into()),
    }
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

fn extract_key_info(cert: &X509Certificate) -> (String, usize) {
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => ("RSA".into(), rsa.key_size()),
        Ok(PublicKey::EC(ec)) => ("ECDSA".into(), ec.key_size()),
        Ok(PublicKey::DSA(y)) => ("DSA".into(), y.len() * 8),
        _ => match alg_oid.as_str() {
            "1.3.101.112" => ("Ed25519".into(), 256),
            "1.3.101.113" => ("Ed448".into(), 448),
            "1.2.840.113549.1.1.1" => ("RSA".into(), spki.subject_public_key.data.len() * 8),
            "1.2.840.10045.2.1" => ("ECDSA".into(), 256),
            _ => (alg_oid, 0),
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

fn parse_certificate_chain(
    certs_der: &[Vec<u8>],
    host: &str,
    trusted: bool,
    trust_error: &str,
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

    // Evaluate Chain of Trust completeness
    let leaf_is_self_signed = parsed_certs[0].1.subject() == parsed_certs[0].1.issuer();
    let mut chain_complete = true;
    let mut chain_issue = String::new();

    if parsed_certs.len() == 1 && !leaf_is_self_signed {
        chain_complete = false;
        chain_issue = "Incomplete certificate chain — server sent only the leaf certificate without Intermediate CA(s).".into();
    } else if parsed_certs.len() > 1 {
        for i in 0..(parsed_certs.len() - 1) {
            if parsed_certs[i].1.issuer() != parsed_certs[i + 1].1.subject() {
                chain_complete = false;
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
        let (key_alg, key_bits) = extract_key_info(cert);
        let sig_alg = oid_to_sig_name(&cert.signature_algorithm.algorithm.to_id_string());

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
            valid_until: format_ts_utc(na_ts),
            key_info: if key_bits > 0 {
                format!("{} {}-bit", key_alg, key_bits)
            } else {
                key_alg.clone()
            },
            sig_alg: sig_alg.clone(),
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
                                    segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Strict SAN check against FQDN (RFC 6125 / CA/Browser Forum BR)
            let san_match = !sans.is_empty() && sans.iter().any(|p| hostname_matches_pattern(host, p));
            let hostname_match = if !sans.is_empty() {
                san_match
            } else {
                hostname_matches_pattern(host, &cn)
            };

            let has_sct = cert
                .extensions()
                .iter()
                .any(|ext| ext.oid.to_id_string() == "1.3.6.1.4.1.11129.2.4.2");

            let mut hasher = Sha256::new();
            hasher.update(der);
            let digest = hasher.finalize();
            let sha256_fp = digest
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>()
                .join(":");

            let days_remaining = (na_ts - now_ts) / 86400;
            let lifespan_secs = (na_ts - nb_ts).max(0);
            let validity_days = (lifespan_secs + 43200) / 86400;
            // CA/Browser Forum Ballot SC31 maximum validity is 398 days (allow up to 398d + 1h rounding margin)
            let exceeds_398_days = lifespan_secs > (398 * 86400 + 3600);
            let is_expired = na_ts <= now_ts;
            let is_not_yet_valid = nb_ts > now_ts;

            leaf_detail = Some(TlsCertDetail {
                subject: cert.subject().to_string(),
                common_name: cn,
                issuer: issuer_cn,
                issuer_org,
                not_before: format_ts_utc(nb_ts),
                not_after: format_ts_utc(na_ts),
                days_remaining,
                validity_days,
                exceeds_398_days,
                is_expired,
                is_not_yet_valid,
                is_self_signed: leaf_is_self_signed,
                chain_complete,
                chain_issue: chain_issue.clone(),
                key_algorithm: key_alg,
                key_bits,
                signature_algorithm: sig_alg,
                serial_hex: cert.raw_serial_as_string().to_uppercase(),
                sha256_fingerprint: sha256_fp,
                trusted,
                trust_error: trust_error.to_string(),
                hostname_match,
                san_match,
                has_sct,
                sans,
            });
        }
    }

    (leaf_detail, chain)
}

async fn resolve_reachable_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    let resolved: Vec<SocketAddr> = match timeout(Duration::from_secs(5), lookup_host((host, port))).await {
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
    // Retry only timed-out connections once; explicit refusals are reported immediately.
    for attempt in 0..2 {
        let mut retry = Vec::new();
        for candidate in &pending {
            match timeout(connect_timeout, TcpStream::connect(*candidate)).await {
                Ok(Ok(_stream)) => return Ok(*candidate),
                Ok(Err(error)) => failures.push(format!("{}: {}", candidate, error)),
                Err(_) if attempt == 0 => retry.push(*candidate),
                Err(_) => failures.push(format!(
                    "{}: TCP connection timed out after two attempts ({} seconds each)",
                    candidate, connect_timeout.as_secs()
                )),
            }
        }
        if retry.is_empty() { break; }
        pending = retry;
    }
    Err(format!("Could not establish TCP connection: {}", failures.join("; ")))
}

pub async fn scan_tls(raw_target: &str) -> TlsScanResult {
    let (host, port) = match parse_target_host_port(raw_target) {
        Ok(hp) => hp,
        Err(e) => return error_tls_result(raw_target, "", 443, e),
    };

    let addr: SocketAddr = match resolve_reachable_addr(&host, port).await {
        Ok(a) => a,
        Err(e) => return error_tls_result(raw_target, &host, port, e),
    };

    let ip_str = addr.ip().to_string();

    let tls13_catalog: &[u16] = &[0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
    let tls12_catalog: &[u16] = &[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc0ac, 0xc0ad,
        0x009e, 0x009f, 0xccaa,
        0xc023, 0xc024, 0xc027, 0xc028,
        0xc009, 0xc00a, 0xc013, 0xc014,
        0x0067, 0x006b, 0x0033, 0x0039,
        0x009c, 0x009d, 0xc09c, 0xc09d,
        0x003c, 0x003d, 0x002f, 0x0035, 0x0041, 0x0084,
        0x000a, 0x0016, 0xc012, 0xc008,
        0x0004, 0x0005, 0xc007, 0xc011,
        0x0009, 0x0015, 0x0003, 0x0008, 0x0014,
        0x0001, 0x0002, 0x003b, 0xc015, 0x0018, 0x0034, 0x003a,
    ];
    let legacy_catalog: &[u16] = &[
        0xc009, 0xc00a, 0xc013, 0xc014,
        0x0033, 0x0039, 0x002f, 0x0035, 0x0041, 0x0084,
        0x000a, 0x0016, 0xc012, 0xc008,
        0x0004, 0x0005, 0xc007, 0xc011,
        0x0009, 0x0015, 0x0003, 0x0008, 0x0014,
        0x0001, 0x0002, 0xc015, 0x0018, 0x0034, 0x003a,
    ];

    // Run protocol probes, cipher enumeration, DHE prime inspection, CRIME, SSLv2, HSTS, and X.509 concurrently
    let p_tls12_meta = send_client_hello_probe(
        addr,
        build_client_hello(&host, 0x0301, 0x0303, tls12_catalog, false, false, true),
    );
    let p_crime = send_client_hello_probe(
        addr,
        build_client_hello(&host, 0x0301, 0x0303, tls12_catalog, true, false, false),
    );
    let p_enum_tls13 = peel_accepted_ciphers(addr, &host, 0x0301, 0x0303, 0x0304, true, tls13_catalog);
    let p_enum_tls12 = peel_accepted_ciphers(addr, &host, 0x0301, 0x0303, 0x0303, false, tls12_catalog);
    let p_enum_tls11 = peel_accepted_ciphers(addr, &host, 0x0301, 0x0302, 0x0302, false, legacy_catalog);
    let p_enum_tls10 = peel_accepted_ciphers(addr, &host, 0x0301, 0x0301, 0x0301, false, legacy_catalog);
    let p_enum_sslv3 = peel_accepted_ciphers(addr, &host, 0x0300, 0x0300, 0x0300, false, legacy_catalog);
    let p_sslv2 = probe_sslv2(addr);
    let p_dhe = probe_dhe_prime_bits(addr, &host);
    let p_hsts = probe_hsts_header(addr, &host, port);
    let p_rustls = run_rustls_inspection(addr, &host);

    let (
        r_tls12_meta,
        r_crime,
        ciphers_tls13,
        ciphers_tls12,
        ciphers_tls11,
        ciphers_tls10,
        ciphers_sslv3,
        sslv2_ok,
        dhe_info,
        hsts_info,
        r_rustls,
    ) = tokio::join!(
        p_tls12_meta,
        p_crime,
        p_enum_tls13,
        p_enum_tls12,
        p_enum_tls11,
        p_enum_tls10,
        p_enum_sslv3,
        p_sslv2,
        p_dhe,
        p_hsts,
        p_rustls,
    );

    let rustls_ok = r_rustls.ok();

    let tls13_ok = !ciphers_tls13.is_empty()
        || rustls_ok.as_ref().map(|r| r.protocol == "TLS 1.3").unwrap_or(false);
    let tls12_ok = !ciphers_tls12.is_empty()
        || rustls_ok.as_ref().map(|r| r.protocol == "TLS 1.2").unwrap_or(false);
    let tls11_ok = !ciphers_tls11.is_empty();
    let tls10_ok = !ciphers_tls10.is_empty();
    let sslv3_ok = !ciphers_sslv3.is_empty();

    if !tls13_ok && !tls12_ok && !tls11_ok && !tls10_ok && !sslv3_ok && !sslv2_ok && rustls_ok.is_none() {
        return error_tls_result(
            raw_target,
            &host,
            port,
            format!("Failed to establish any SSL/TLS handshake with {}:{} ({})", host, port, ip_str),
        );
    }

    // Merge all accepted cipher suites with the list of protocol versions that accept each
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
            if tls13_ok { Some("TLS 1.3".into()) }
            else if tls12_ok { Some("TLS 1.2".into()) }
            else if tls11_ok { Some("TLS 1.1".into()) }
            else if tls10_ok { Some("TLS 1.0".into()) }
            else if sslv3_ok { Some("SSLv3".into()) }
            else { None }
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

    let mut protocols = vec![
        TlsProtocolItem {
            protocol: "TLS 1.3".into(),
            supported: tls13_ok,
            cipher: ciphers_tls13
                .first()
                .copied()
                .map(cipher_name)
                .unwrap_or_else(|| if tls13_ok { negotiated_cipher.clone() } else { String::new() }),
            status: if tls13_ok { "secure".into() } else { "warning".into() },
            note: if tls13_ok {
                format!("Offered ({} cipher suite{}) — modern AEAD + mandatory PFS (RFC 8446).", ciphers_tls13.len().max(1), if ciphers_tls13.len() == 1 { "" } else { "s" })
            } else {
                "Not offered — enable TLS 1.3 for faster 1-RTT handshakes and stronger cryptography.".into()
            },
        },
        TlsProtocolItem {
            protocol: "TLS 1.2".into(),
            supported: tls12_ok,
            cipher: ciphers_tls12.first().copied().map(cipher_name).unwrap_or_default(),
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
            cipher: ciphers_tls11.first().copied().map(cipher_name).unwrap_or_default(),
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
            cipher: ciphers_tls10.first().copied().map(cipher_name).unwrap_or_default(),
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
            cipher: ciphers_sslv3.first().copied().map(cipher_name).unwrap_or_default(),
            status: if sslv3_ok { "insecure".into() } else { "secure".into() },
            note: if sslv3_ok {
                "CRITICAL: Obsolete SSL 3.0 enabled — vulnerable to POODLE (CVE-2014-3566).".into()
            } else {
                "Not offered — protected against POODLE.".into()
            },
        },
    ];

    if sslv2_ok {
        protocols.push(TlsProtocolItem {
            protocol: "SSLv2".into(),
            supported: true,
            cipher: "SSLv2 Legacy Cipher".into(),
            status: "insecure".into(),
            note: "CRITICAL: Ancient SSL 2.0 enabled — vulnerable to DROWN (CVE-2016-0800).".into(),
        });
    }

    // Categorize cipher suite findings across all enumerated ciphers
    let weak_enc_names: Vec<String> = accepted_ciphers.iter().filter(|c| c.is_weak_enc).map(|c| c.name.clone()).collect();
    let cbc_names: Vec<String> = accepted_ciphers.iter().filter(|c| c.is_cbc).map(|c| c.name.clone()).collect();
    let sha1_mac_names: Vec<String> = accepted_ciphers.iter().filter(|c| c.is_sha1_mac).map(|c| c.name.clone()).collect();
    let static_rsa_names: Vec<String> = accepted_ciphers.iter().filter(|c| c.kx.starts_with("RSA")).map(|c| c.name.clone()).collect();

    let rc4_accepted = accepted_ciphers.iter().any(|c| c.enc.contains("RC4"));
    let des3_accepted = accepted_ciphers.iter().any(|c| c.enc.contains("3DES"));
    let null_export_accepted = accepted_ciphers.iter().any(|c| c.enc == "NULL" || c.kx.contains("EXPORT") || c.kx == "ANON" || c.enc.starts_with("DES-") || c.enc.starts_with("DES40"));

    let has_fs = negotiated_protocol == "TLS 1.3"
        || negotiated_cipher.contains("ECDHE")
        || negotiated_cipher.contains("DHE");
    let has_aead = negotiated_cipher.contains("GCM")
        || negotiated_cipher.contains("CHACHA20")
        || negotiated_cipher.contains("CCM");

    let dhe_bits = dhe_info.as_ref().map(|(_, b)| *b);
    let dhe_weak = dhe_bits.map(|b| b > 0 && b < 2048).unwrap_or(false);

    let crime_vulnerable = r_crime.as_ref().map(|s| s.compression != 0).unwrap_or(false);
    let secure_renego = tls13_ok
        || r_tls12_meta
            .as_ref()
            .map(|s| s.secure_renegotiation)
            .unwrap_or(false);
    let heartbeat_offered = r_tls12_meta.as_ref().map(|s| s.heartbeat_ext).unwrap_or(false);

    let dhe_display = match &dhe_info {
        Some((cname, bits)) if *bits < 2048 => format!("INSECURE — {}-bit DH Prime ({})", bits, cname),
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

    let (cert_detail, cert_chain) = if let Some(ref info) = rustls_ok {
        parse_certificate_chain(&info.certs_der, &host, info.trusted, &info.trust_error)
    } else {
        (None, Vec::new())
    };

    // Build the 12-Point Security Best Practice / VA Compliance Checklist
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
    let cert_san_mismatch = cert_detail
        .as_ref()
        .map(|c| !c.san_match)
        .unwrap_or(true);

    let best_practices = vec![
        // 1. HSTS
        TlsBestPracticeItem {
            id: "BP-01-HSTS".into(),
            title: "HSTS Header (Strict-Transport-Security)".into(),
            passed: hsts_ok,
            severity: if !hsts_info.checked {
                "info".into()
            } else if hsts_ok {
                if hsts_info.max_age.unwrap_or(0) >= 31_536_000 { "secure".into() } else { "warning".into() }
            } else {
                "warning".into()
            },
            finding: if !hsts_info.checked {
                "Not applicable (no HTTP response on port)".into()
            } else if hsts_ok {
                format!("Present ({})", hsts_info.value)
            } else {
                "Missing HSTS Header — Server ไม่มีการใช้งาน Strict-Transport-Security".into()
            },
            evidence: if hsts_info.present { vec![hsts_info.value.clone()] } else { vec![format!("HTTP {}", hsts_info.status_code)] },
            description: "Server ไม่มีการใช้งาน HSTS header (HTTP Strict Transport Security) ซึ่งเป็น header ที่บังคับให้ client ติดต่อสื่อสารกับ server ผ่านทาง HTTPS protocol เท่านั้น".into(),
            remediation: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload".into(),
        },
        // 2. Deprecated TLS < 1.2
        TlsBestPracticeItem {
            id: "BP-02-LEGACY-TLS".into(),
            title: "Minimum Protocol Version (TLS >= 1.2)".into(),
            passed: deprecated_protos.is_empty(),
            severity: if sslv2_ok || sslv3_ok {
                "critical".into()
            } else if !deprecated_protos.is_empty() {
                "warning".into()
            } else {
                "secure".into()
            },
            finding: if deprecated_protos.is_empty() {
                "Compliant — Only TLS 1.2 / TLS 1.3 supported".into()
            } else {
                format!("Deprecated Protocols Enabled: {}", deprecated_protos.join(", "))
            },
            evidence: deprecated_protos.clone(),
            description: "Server ยังคงสนับสนุน protocol ต่ำกว่า TLS 1.2 ทั้งนี้ TLSv1.0 ถูกประกาศให้เลิกใช้งานโดย PCI-DSS ตั้งแต่เดือนมิถุนายน 2018 และ TLSv1.1 ถูกเลิกใช้ใน web browser ส่วนใหญ่ตั้งแต่ปี 2020 (RFC 8996)".into(),
            remediation: "Disable SSLv2, SSLv3, TLSv1.0, and TLSv1.1; allow only TLSv1.2 and TLSv1.3.".into(),
        },
        // 3. Weak Cipher Suites
        TlsBestPracticeItem {
            id: "BP-03-WEAK-CIPHER".into(),
            title: "Weak Encryption Cipher Suites".into(),
            passed: weak_enc_names.is_empty(),
            severity: if null_export_accepted || rc4_accepted {
                "critical".into()
            } else if !weak_enc_names.is_empty() {
                "warning".into()
            } else {
                "secure".into()
            },
            finding: if weak_enc_names.is_empty() {
                "Compliant — No weak encryption algorithms (RC4/3DES/DES/NULL/Export)".into()
            } else {
                format!("Weak Cipher Suite(s) Supported ({}): {}", weak_enc_names.len(), weak_enc_names.join(", "))
            },
            evidence: weak_enc_names.clone(),
            description: "Server มีการสนับสนุน algorithm ที่ไม่มีความแข็งแรง (เช่น NULL, EXPORT, Anonymous DH, DES, 3DES, RC4)".into(),
            remediation: "Disable weak ciphers (!aNULL !eNULL !EXPORT !DES !3DES !RC4 !MD5); restrict to AES-GCM and ChaCha20-Poly1305.".into(),
        },
        // 4. CBC Mode
        TlsBestPracticeItem {
            id: "BP-04-CBC-MODE".into(),
            title: "Insecure Block Cipher Mode (CBC)".into(),
            passed: cbc_names.is_empty(),
            severity: if cbc_names.is_empty() { "secure".into() } else { "warning".into() },
            finding: if cbc_names.is_empty() {
                "Compliant — CBC block cipher suites disabled (AEAD only)".into()
            } else {
                format!("CBC Cipher Suite(s) Supported ({})", cbc_names.len())
            },
            evidence: cbc_names.clone(),
            description: "Server มีการสนับสนุน block cipher mode of operation ที่ไม่ปลอดภัย คือ CBC ซึ่งเสี่ยงต่อการโจมตีแบบ Padding Oracle (เช่น LUCKY13, POODLE, Zombie POODLE)".into(),
            remediation: "Prefer or enforce AEAD cipher suites (AES-128-GCM, AES-256-GCM, CHACHA20-POLY1305) and disable *_CBC_* suites.".into(),
        },
        // 5. SHA1 MAC
        TlsBestPracticeItem {
            id: "BP-05-SHA1-MAC".into(),
            title: "Weak MAC Algorithm (HMAC-SHA1 / MD5)".into(),
            passed: sha1_mac_names.is_empty(),
            severity: if sha1_mac_names.is_empty() { "secure".into() } else { "warning".into() },
            finding: if sha1_mac_names.is_empty() {
                "Compliant — No SHA-1 / MD5 MAC cipher suites supported".into()
            } else {
                format!("SHA-1 / MD5 MAC Suite(s) Supported ({})", sha1_mac_names.len())
            },
            evidence: sha1_mac_names.clone(),
            description: "Server มีการสนับสนุน Message Authentication Code (MAC) algorithm ที่ไม่ปลอดภัย คือ SHA1 (หรือ MD5) ในชุด Cipher Suite (*_SHA / *_MD5)".into(),
            remediation: "Disable legacy *_SHA and *_MD5 MAC cipher suites; use AEAD cipher suites instead.".into(),
        },
        // 6. DHE < 2048-bit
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
            description: "Server มีการใช้งาน Diffie-Hellman key exchange algorithm ที่ใช้งานจำนวนเฉพาะ (DH prime) ที่มีขนาดน้อยกว่า 2048-bits ซึ่งเสี่ยงต่อ Logjam (CVE-2015-4000)".into(),
            remediation: "Generate dhparam >= 2048-bit (or 3072-bit) or disable DHE in favor of ECDHE (X25519 / secp256r1).".into(),
        },
        // 7. Self-Signed or Untrusted CA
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
            description: "Server มีการใช้งาน Self-Signed certificate หรือ certificate ที่ถูกรับรองโดย Certificate Authority (CA) ที่ไม่น่าเชื่อถือ".into(),
            remediation: "Install a certificate issued by a publicly trusted Certificate Authority (or enterprise Root CA properly deployed).".into(),
        },
        // 8. Complete Chain of Trust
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
            description: "Server มีการติดตั้ง certificate ไม่ครบตาม Chain of Trust (เช่น ไม่ได้แนบ Intermediate CA มาพร้อมกับ Leaf certificate)".into(),
            remediation: "Configure the server with the full certificate bundle (fullchain.pem = leaf + intermediate CA certificates).".into(),
        },
        // 9. Validity <= 398 days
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
            description: "Server มีการใช้งาน certificate ที่มีกำหนดระยะเวลาหมดอายุยาวนานเกิน 398 วัน ซึ่งไม่เป็นไปตามข้อกำหนดของ Apple/Mozilla/Chrome (CA/B Forum Ballot SC31)".into(),
            remediation: "Reissue the TLS certificate with a validity period of 398 days or less (recommended 90 days with automated renewal).".into(),
        },
        // 10. Non-PFS Key Exchange (Static RSA)
        TlsBestPracticeItem {
            id: "BP-10-PFS-RSA".into(),
            title: "Perfect Forward Secrecy (No Static RSA KX)".into(),
            passed: static_rsa_names.is_empty() && has_fs,
            severity: if !has_fs {
                "critical".into()
            } else if !static_rsa_names.is_empty() {
                "warning".into()
            } else {
                "secure".into()
            },
            finding: if static_rsa_names.is_empty() && has_fs {
                "Compliant — Static RSA key exchange disabled (PFS enforced)".into()
            } else {
                format!("Static RSA Key Exchange Supported ({} suite{})", static_rsa_names.len(), if static_rsa_names.len() == 1 { "" } else { "s" })
            },
            evidence: static_rsa_names.clone(),
            description: "Server มีการสนับสนุน Key Exchange Algorithm ที่ไม่รองรับ Perfect Forward Secrecy (PFS) คือ RSA (TLS_RSA_WITH_*) หาก Private Key รั่วไหล ผู้โจมตีจะถอดรหัสทราฟฟิกย้อนหลังได้".into(),
            remediation: "Disable static kRSA cipher suites (TLS_RSA_WITH_*); allow only ECDHE (and TLS 1.3 ephemeral key shares).".into(),
        },
        // 11. Certificate Not Expired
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
            description: "Server มีการใช้งาน certificate ที่หมดอายุแล้ว (หรือยังไม่ถึงวันเริ่มใช้งาน)".into(),
            remediation: "Renew the expired X.509 certificate immediately and automate renewal prior to expiration.".into(),
        },
        // 12. SAN matches FQDN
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
            description: "Server มีการใช้งาน certificate ที่มี subjectAltName (SAN) ไม่ตรงกับ Fully Qualified Domain Name (FQDN) ของเครื่อง server".into(),
            remediation: "Issue a certificate whose X.509 subjectAltName (SAN) extension includes the exact server FQDN.".into(),
        },
    ];

    let vulnerabilities = vec![
        TlsVulnItem {
            id: "POODLE".into(),
            name: "POODLE (SSLv3, CVE-2014-3566)".into(),
            vulnerable: sslv3_ok,
            severity: if sslv3_ok { "critical".into() } else { "secure".into() },
            summary: if sslv3_ok { "VULNERABLE — SSLv3 accepted".into() } else { "Not Vulnerable (SSLv3 disabled)".into() },
            description: "Padding Oracle On Downgraded Legacy Encryption allows plaintext recovery when SSL 3.0 CBC ciphers are enabled.".into(),
        },
        TlsVulnItem {
            id: "DROWN".into(),
            name: "DROWN (SSLv2, CVE-2016-0800)".into(),
            vulnerable: sslv2_ok,
            severity: if sslv2_ok { "critical".into() } else { "secure".into() },
            summary: if sslv2_ok { "VULNERABLE — SSLv2 accepted".into() } else { "Not Vulnerable (SSLv2 disabled)".into() },
            description: "Decrypting RSA with Obsolete and Weakened eNcryption exploits servers supporting SSLv2.".into(),
        },
        TlsVulnItem {
            id: "LOGJAM".into(),
            name: "Logjam (Weak DHE < 2048-bit, CVE-2015-4000)".into(),
            vulnerable: dhe_weak,
            severity: if dhe_weak { "critical".into() } else { "secure".into() },
            summary: if dhe_weak {
                format!("VULNERABLE — {}-bit DH prime (< 2048-bit)", dhe_bits.unwrap_or(0))
            } else if let Some(b) = dhe_bits {
                format!("Not Vulnerable ({}-bit DH prime)", b)
            } else {
                "Not Vulnerable (DHE disabled)".into()
            },
            description: "Weak Diffie-Hellman primes (< 2048 bits) allow precomputation attacks to downgrade and break DHE key exchange.".into(),
        },
        TlsVulnItem {
            id: "CRIME".into(),
            name: "CRIME (TLS Compression, CVE-2012-4929)".into(),
            vulnerable: crime_vulnerable,
            severity: if crime_vulnerable { "critical".into() } else { "secure".into() },
            summary: if crime_vulnerable { "VULNERABLE — TLS DEFLATE compression enabled".into() } else { "Not Vulnerable (TLS compression disabled)".into() },
            description: "Compression Ratio Info-leak Made Easy leaks secret session cookies via compressed TLS record sizes.".into(),
        },
        TlsVulnItem {
            id: "RC4".into(),
            name: "RC4 Stream Cipher (CVE-2013-2566 / RFC 7465)".into(),
            vulnerable: rc4_accepted,
            severity: if rc4_accepted { "critical".into() } else { "secure".into() },
            summary: if rc4_accepted { "VULNERABLE — RC4 cipher accepted".into() } else { "Not Vulnerable (RC4 rejected)".into() },
            description: "RC4 has severe statistical biases allowing plaintext recovery in TLS streams and is prohibited by RFC 7465.".into(),
        },
        TlsVulnItem {
            id: "SWEET32".into(),
            name: "SWEET32 (64-bit 3DES Block Cipher, CVE-2016-2183)".into(),
            vulnerable: des3_accepted,
            severity: if des3_accepted { "warning".into() } else { "secure".into() },
            summary: if des3_accepted { "VULNERABLE — 3DES cipher accepted".into() } else { "Not Vulnerable (3DES rejected)".into() },
            description: "64-bit block ciphers such as 3DES are susceptible to birthday collision attacks over long-lived TLS connections.".into(),
        },
        TlsVulnItem {
            id: "NULL_EXPORT".into(),
            name: "NULL / Anonymous / EXPORT / DES Ciphers (FREAK)".into(),
            vulnerable: null_export_accepted,
            severity: if null_export_accepted { "critical".into() } else { "secure".into() },
            summary: if null_export_accepted { "VULNERABLE — Weak/NULL/Export cipher accepted".into() } else { "Not Vulnerable (Rejected)".into() },
            description: "Unauthenticated, unencrypted NULL, single-DES, or 40/56-bit export-grade ciphers allow trivial interception or key factoring.".into(),
        },
        TlsVulnItem {
            id: "RENEGO".into(),
            name: "Secure Renegotiation (RFC 5746)".into(),
            vulnerable: !secure_renego,
            severity: if secure_renego { "secure".into() } else { "warning".into() },
            summary: if secure_renego { "Supported (Protected against CVE-2009-3555)".into() } else { "Extension not echoed".into() },
            description: "RFC 5746 binds renegotiation handshakes cryptographically to prevent prefix-injection MITM attacks.".into(),
        },
        TlsVulnItem {
            id: "HEARTBEAT".into(),
            name: "TLS Heartbeat Extension (RFC 6520)".into(),
            vulnerable: heartbeat_offered,
            severity: if heartbeat_offered { "info".into() } else { "secure".into() },
            summary: if heartbeat_offered { "Heartbeat extension advertised".into() } else { "Not advertised (Heartbleed surface absent)".into() },
            description: "Checks whether the server enables RFC 6520 TLS Heartbeat (historically associated with Heartbleed CVE-2014-0160).".into(),
        },
    ];

    let cert_untrusted = cert_detail
        .as_ref()
        .map(|c| !c.trusted || !c.san_match || c.is_expired || c.is_not_yet_valid)
        .unwrap_or(true);

    // Calculate overall TLS score (0–100) and letter grade (SSL Labs / testssl aligned)
    let mut score: i32 = 100;
    if !tls13_ok { score -= 8; }
    if tls10_ok && tls11_ok {
        score -= 15;
    } else if tls10_ok || tls11_ok {
        score -= 10;
    }
    if sslv2_ok || sslv3_ok { score -= 45; }
    if rc4_accepted { score -= 40; }
    if des3_accepted { score -= 8; }
    if null_export_accepted { score -= 60; }
    if crime_vulnerable { score -= 40; }
    if dhe_weak { score -= 35; }
    if !has_fs { score -= 20; }
    if !static_rsa_names.is_empty() { score -= 3; }
    if !cbc_names.is_empty() { score -= 2; }
    if !sha1_mac_names.is_empty() { score -= 2; }
    if hsts_info.checked && !hsts_ok { score -= 3; }

    let mut weak_cert_crypto = false;
    if cert_untrusted {
        score = score.min(25) - 10;
    } else if let Some(ref c) = cert_detail {
        if !c.chain_complete { score -= 10; }
        if c.exceeds_398_days { score -= 8; }
        if c.days_remaining < 14 { score -= 12; }
        else if c.days_remaining < 30 { score -= 4; }
        if c.key_algorithm == "RSA" && c.key_bits > 0 && c.key_bits < 2048 {
            score -= 45;
            weak_cert_crypto = true;
        }
        if c.signature_algorithm.contains("SHA1") || c.signature_algorithm.contains("MD5") {
            score -= 45;
            weak_cert_crypto = true;
        }
    }

    let final_score = score.clamp(0, 100) as u8;
    let cap_at_b = tls10_ok || tls11_ok || des3_accepted || !has_fs || cert_chain_incomplete;
    let grade = if cert_untrusted || weak_cert_crypto || sslv2_ok || sslv3_ok || null_export_accepted || rc4_accepted || crime_vulnerable || dhe_weak {
        "F".to_string()
    } else if cap_at_b {
        if final_score >= 65 {
            "B".to_string()
        } else if final_score >= 50 {
            "C".to_string()
        } else {
            "D".to_string()
        }
    } else if final_score >= 95 && tls13_ok && hsts_ok {
        "A+".to_string()
    } else if final_score >= 85 {
        "A".to_string()
    } else if final_score >= 70 {
        "B".to_string()
    } else if final_score >= 50 {
        "C".to_string()
    } else if final_score >= 35 {
        "D".to_string()
    } else {
        "F".to_string()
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
        &hsts_info,
        &best_practices,
        &protocols,
        &accepted_ciphers,
        &vulnerabilities,
        &cert_detail,
        &cert_chain,
    );

    TlsScanResult {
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
        hsts: hsts_info,
        best_practices,
        protocols,
        cipher_checks,
        accepted_ciphers,
        vulnerabilities,
        certificate: cert_detail,
        cert_chain,
        raw_summary,
        error: None,
    }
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
    hsts: &TlsHstsInfo,
    best_practices: &[TlsBestPracticeItem],
    protocols: &[TlsProtocolItem],
    accepted_ciphers: &[TlsCipherSuiteItem],
    vulns: &[TlsVulnItem],
    cert: &Option<TlsCertDetail>,
    chain: &[TlsChainEntry],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("TARGET: {}:{} ({})\n", host, port, ip));
    out.push_str(&format!("SCORE: {}/100 (Grade {})\n", score, grade));
    out.push_str(&format!("NEGOTIATED: {} / {} (ALPN: {})\n\n", neg_proto, neg_cipher, alpn));

    out.push_str("[BEST PRACTICE & VA CHECKLIST (12 CHECKS)]\n");
    for bp in best_practices {
        out.push_str(&format!(
            "{}: [{}] {}\n",
            bp.title,
            if bp.passed { "PASS" } else { "FAIL" },
            bp.finding
        ));
    }

    out.push_str("\n[HSTS HEADER]\n");
    if hsts.present {
        out.push_str(&format!("Strict-Transport-Security: {}\n", hsts.value));
    } else {
        out.push_str(&format!("Strict-Transport-Security: MISSING ({})\n", hsts.note));
    }

    out.push_str("\n[PROTOCOLS]\n");
    for p in protocols {
        let proto_tag = if p.supported && matches!(p.protocol.as_str(), "SSLv2" | "SSLv3" | "TLS 1.0" | "TLS 1.1") {
            " [WEAK PROTOCOL]"
        } else {
            ""
        };
        out.push_str(&format!(
            "{}: {}{}{}\n",
            p.protocol,
            if p.supported { "offered" } else { "not offered" },
            if p.cipher.is_empty() { String::new() } else { format!(" ({})", p.cipher) },
            proto_tag
        ));
    }

    out.push_str(&format!("\n[ACCEPTED CIPHER SUITES ({})]\n", accepted_ciphers.len()));
    for c in accepted_ciphers {
        let mut tags = Vec::new();
        if c.is_weak_enc { tags.push("WEAK CIPHER".to_string()); }
        if !c.is_pfs { tags.push("WEAK KX (No PFS)".to_string()); }
        if c.is_cbc { tags.push("WEAK ALG (CBC)".to_string()); }
        if c.is_sha1_mac { tags.push(format!("WEAK ALG ({} MAC)", c.mac)); }
        let tag_str = if tags.is_empty() {
            "[STRONG]".to_string()
        } else {
            format!("[{}]", tags.join(", "))
        };
        out.push_str(&format!(
            "{} ({}): {} KX={} | Enc={} | MAC={} | Protocols={}\n",
            c.name,
            c.id_hex,
            tag_str,
            c.kx,
            c.enc,
            c.mac,
            c.protocols.join(",")
        ));
    }

    if let Some(c) = cert {
        out.push_str("\n[LEAF CERTIFICATE]\n");
        out.push_str(&format!("Subject CN: {}\n", c.common_name));
        out.push_str(&format!("Issuer: {}{}\n", c.issuer, if c.issuer_org.is_empty() { String::new() } else { format!(" ({})", c.issuer_org) }));
        out.push_str(&format!("Self-Signed: {}\n", c.is_self_signed));
        out.push_str(&format!("Chain Complete: {}{}\n", c.chain_complete, if c.chain_issue.is_empty() { String::new() } else { format!(" ({})", c.chain_issue) }));
        out.push_str(&format!("Validity: {} -> {} (Lifespan: {} days, Remaining: {} days)\n", c.not_before, c.not_after, c.validity_days, c.days_remaining));
        out.push_str(&format!("Exceeds 398 Days Limit: {}\n", c.exceeds_398_days));
        out.push_str(&format!("Public Key: {} {}-bit\n", c.key_algorithm, c.key_bits));
        out.push_str(&format!("Signature Algorithm: {}\n", c.signature_algorithm));
        out.push_str(&format!("Trust Validation: {}\n", if c.trusted { "TRUSTED (WebPKI)" } else { &c.trust_error }));
        out.push_str(&format!("SAN Match ({}): {}\n", host, c.san_match));
        out.push_str(&format!("Certificate Transparency (SCT): {}\n", if c.has_sct { "present" } else { "absent" }));
        out.push_str(&format!("Serial: {}\n", c.serial_hex));
        out.push_str(&format!("SHA-256 Fingerprint: {}\n", c.sha256_fingerprint));
        if !c.sans.is_empty() {
            out.push_str(&format!("SANs ({}): {}\n", c.sans.len(), c.sans.join(", ")));
        }
    }

    if !chain.is_empty() {
        out.push_str("\n[CERTIFICATE CHAIN]\n");
        for entry in chain {
            out.push_str(&format!(
                "[{}] {} | Subject: {} | Issuer: {} | Key: {} | Valid until: {}\n",
                entry.index, entry.role, entry.subject, entry.issuer, entry.key_info, entry.valid_until
            ));
        }
    }

    out.push_str("\n[VULNERABILITY CHECKS]\n");
    for v in vulns {
        out.push_str(&format!("{}: {}\n", v.name, v.summary));
    }

    out
}

pub fn generate_tls_markdown_report(res: &TlsScanResult) -> String {
    let mut md = String::new();
    md.push_str("# HeaderLens — TLS / SSL Security & Best Practice Report\n\n");
    md.push_str(&format!("**Target:** `{}:{}` (`{}`)\n", res.host, res.port, res.ip_address));
    md.push_str(&format!("**Score:** {}/100 (Grade **{}**)\n", res.score, res.grade));
    md.push_str(&format!("**Negotiated:** `{}` · `{}` · ALPN `{}`\n\n", res.negotiated_protocol, res.negotiated_cipher, res.alpn));

    md.push_str("## Security Best Practice & VA Checklist (12 Checks)\n\n");
    for bp in &res.best_practices {
        let icon = if bp.passed { "PASS" } else { "FAIL" };
        md.push_str(&format!("- **[{}] {}:** {}\n", icon, bp.title, bp.finding));
        if !bp.passed && !bp.evidence.is_empty() {
            md.push_str(&format!("  - Evidence: `{}`\n", bp.evidence.join("`, `")));
        }
    }

    md.push_str("\n## HSTS (HTTP Strict Transport Security)\n\n");
    if res.hsts.present {
        md.push_str(&format!("- **Strict-Transport-Security:** `{}` ({})\n", res.hsts.value, res.hsts.note));
    } else {
        md.push_str(&format!("- **Strict-Transport-Security:** Missing — {}\n", res.hsts.note));
    }

    md.push_str("\n## Protocol Support\n\n");
    for p in &res.protocols {
        md.push_str(&format!(
            "- **{}:** {} {}\n",
            p.protocol,
            if p.supported { "Offered" } else { "Not offered" },
            if p.cipher.is_empty() { String::new() } else { format!("(`{}`)", p.cipher) }
        ));
    }

    md.push_str(&format!("\n## Accepted Cipher Suites ({})\n\n", res.accepted_ciphers.len()));
    for c in &res.accepted_ciphers {
        let mut tags = Vec::new();
        if c.is_weak_enc { tags.push("WEAK CIPHER".to_string()); }
        if !c.is_pfs { tags.push("WEAK KX: No PFS".to_string()); }
        if c.is_cbc { tags.push("WEAK ALG: CBC".to_string()); }
        if c.is_sha1_mac { tags.push(format!("WEAK ALG: {} MAC", c.mac)); }
        let badge = if tags.is_empty() {
            "**[STRONG]**".to_string()
        } else {
            format!("**[{}]**", tags.join(" | "))
        };
        md.push_str(&format!(
            "- {} `{}` (`{}`) — KX: **{}**, Enc: **{}**, MAC: **{}** [{}]\n",
            badge,
            c.name,
            c.id_hex,
            c.kx,
            c.enc,
            c.mac,
            c.protocols.join(", ")
        ));
    }

    if let Some(ref c) = res.certificate {
        md.push_str("\n## Leaf Certificate\n\n");
        md.push_str(&format!("- **Common Name:** `{}`\n", c.common_name));
        md.push_str(&format!("- **Issuer:** {} ({})\n", c.issuer, c.issuer_org));
        md.push_str(&format!("- **Self-Signed:** {}\n", if c.is_self_signed { "Yes" } else { "No" }));
        md.push_str(&format!("- **Chain Complete:** {}\n", if c.chain_complete { "Yes" } else { "No" }));
        md.push_str(&format!("- **Validity:** `{}` → `{}` (Lifespan: **{} days**, Remaining: **{} days**)\n", c.not_before, c.not_after, c.validity_days, c.days_remaining));
        md.push_str(&format!("- **Exceeds 398 Days:** {}\n", if c.exceeds_398_days { "Yes" } else { "No" }));
        md.push_str(&format!("- **Public Key:** {} {}-bit\n", c.key_algorithm, c.key_bits));
        md.push_str(&format!("- **Signature Algorithm:** `{}`\n", c.signature_algorithm));
        md.push_str(&format!("- **Trusted (WebPKI):** {}\n", if c.trusted { "Yes" } else { "No" }));
        md.push_str(&format!("- **SAN Matches FQDN:** {}\n", if c.san_match { "Yes" } else { "No" }));
        md.push_str(&format!("- **SHA-256 Fingerprint:** `{}`\n", c.sha256_fingerprint));
        if !c.sans.is_empty() {
            md.push_str(&format!("- **SANs ({}):** {}\n", c.sans.len(), c.sans.iter().map(|s| format!("`{}`", s)).collect::<Vec<_>>().join(", ")));
        }
    }

    md.push_str("\n## Vulnerability Checks\n\n");
    for v in &res.vulnerabilities {
        md.push_str(&format!("- **{}:** {}\n", v.name, v.summary));
    }

    md
}

fn error_tls_result(raw: &str, host: &str, port: u16, msg: String) -> TlsScanResult {
    TlsScanResult {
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
        hsts: TlsHstsInfo {
            checked: false,
            status_code: 0,
            present: false,
            value: String::new(),
            max_age: None,
            include_subdomains: false,
            preload: false,
            status: "info".into(),
            note: String::new(),
        },
        best_practices: Vec::new(),
        protocols: Vec::new(),
        cipher_checks: Vec::new(),
        accepted_ciphers: Vec::new(),
        vulnerabilities: Vec::new(),
        certificate: None,
        cert_chain: Vec::new(),
        raw_summary: String::new(),
        error: Some(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_connect_reachable_addr_falls_back_to_next_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        let refused = "127.0.0.1:0".parse().unwrap();
        assert_eq!(connect_reachable_addr(&[refused, reachable], Duration::from_secs(1)).await.unwrap(), reachable);
    }

    #[tokio::test]
    async fn test_connect_reachable_addr_reports_actual_failure() {
        let refused = "127.0.0.1:0".parse().unwrap();
        let error = connect_reachable_addr(&[refused], Duration::from_secs(1)).await.unwrap_err();
        assert!(error.contains("127.0.0.1:0"));
        assert!(!error.contains("timed out"));
    }

    #[test]
    fn test_host_port_parsing() {
        assert_eq!(parse_target_host_port("google.com").unwrap(), ("google.com".into(), 443));
        assert_eq!(parse_target_host_port("https://example.com:8443/path").unwrap(), ("example.com".into(), 8443));
        assert_eq!(parse_target_host_port("[::1]:9443").unwrap(), ("::1".into(), 9443));
    }

    #[tokio::test]
    #[ignore = "live network check"]
    async fn test_live_12_checks_google_and_github() {
        let g = scan_tls("google.com").await;
        println!("{}", g.raw_summary);
        assert!(g.error.is_none(), "Google error: {:?}", g.error);
        assert_eq!(g.best_practices.len(), 12);
        assert!(!g.accepted_ciphers.is_empty());
        assert_eq!(g.grade, "B");

        let gh = scan_tls("github.com").await;
        println!("{}", gh.raw_summary);
        assert!(gh.error.is_none(), "GitHub error: {:?}", gh.error);
        assert_eq!(gh.best_practices.len(), 12);
        assert!(gh.hsts.present);
        assert_eq!(gh.grade, "A+");
    }
}
