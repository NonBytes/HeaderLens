use crate::scanner::ScanResult;
use crate::tls_scanner::TlsScanResult;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HistoryResult {
    Http(ScanResult),
    Tls(Box<TlsScanResult>),
    Testssl(crate::testssl_import::ImportedTestssl),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub url: String,
    pub timestamp: String,
    pub result: HistoryResult,
}

fn history_path() -> PathBuf {
    let base = data_dir().unwrap_or_else(|| PathBuf::from("."));
    let mut path = base.join("headerlens");
    fs::create_dir_all(&path).ok();
    path.push("history.json");

    if !path.exists() {
        let legacy = base.join("hsc-gui").join("history.json");
        if legacy.exists() {
            let _ = fs::copy(&legacy, &path);
        }
    }
    path
}

fn data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("Library/Application Support"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA").ok().map(PathBuf::from)
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var("XDG_DATA_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(".local/share"))
            })
    }
}

pub fn load_history() -> Vec<HistoryEntry> {
    let path = history_path();
    if !path.exists() {
        return Vec::new();
    }
    let content = fs::read_to_string(&path).unwrap_or_default();
    serde_json::from_str(&content).unwrap_or_default()
}

pub fn save_entry(entry: HistoryEntry) -> Result<(), String> {
    let mut history = load_history();
    history.insert(0, entry);
    if history.len() > 500 {
        history.truncate(500);
    }
    let path = history_path();
    let json = serde_json::to_string_pretty(&history).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())
}

pub fn delete_entry(id: &str) -> Result<(), String> {
    let mut history = load_history();
    history.retain(|e| e.id != id);
    let path = history_path();
    let json = serde_json::to_string_pretty(&history).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())
}

pub fn clear_history() -> Result<(), String> {
    let path = history_path();
    fs::write(&path, "[]").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_http_and_tls_history_round_trip_together() {
        let http = serde_json::json!({
            "id": "legacy", "url": "https://example.com", "timestamp": "2026-12-01T00:00:00Z",
            "result": crate::scanner::scan_file("HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\n")
        });
        let tls = serde_json::json!({
            "id": "tls", "url": "example.com", "timestamp": "2026-12-01T00:00:01Z",
            "result": {
                "target": "example.com", "host": "example.com", "port": 443,
                "ip_address": "127.0.0.1", "score": 95, "grade": "A",
                "negotiated_protocol": "TLS 1.3", "negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                "alpn": "h2", "dhe_bits": null,
                "hsts": {"checked": true, "status_code": 200, "present": true,
                    "value": "max-age=31536000", "max_age": 31536000,
                    "include_subdomains": false, "preload": false, "status": "secure", "note": ""},
                "best_practices": [], "protocols": [], "cipher_checks": [],
                "accepted_ciphers": [], "vulnerabilities": [], "certificate": null,
                "cert_chain": [], "raw_summary": "TLS audit", "error": null
            }
        });
        let imported = serde_json::json!({
            "id": "imported", "url": "example.com:443", "timestamp": "2026-12-02T00:00:00Z",
            "result": {"source": "testssl.sh", "format": "json", "target": "example.com:443",
                "ip": "192.0.2.1", "port": "443", "version": "3.2", "findings": [
                    {"id": "TLS1_3", "category": "protocols", "severity": "OK", "finding": "offered",
                    "cve": "", "cwe": "", "hint": ""}
                ]}
        });
        let original = serde_json::json!([tls, http, imported]);
        let entries: Vec<HistoryEntry> = serde_json::from_value(original.clone()).unwrap();
        assert!(matches!(entries[0].result, HistoryResult::Tls(_)));
        assert!(matches!(entries[1].result, HistoryResult::Http(_)));
        assert!(matches!(entries[2].result, HistoryResult::Testssl(_)));
        assert_eq!(serde_json::to_value(entries).unwrap(), original);
    }
}
