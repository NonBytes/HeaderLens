use reqwest::{Client, ClientBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOptions {
    pub url: String,
    pub follow_redirects: bool,
    pub custom_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Warning {
    pub header: String,
    pub message: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieWarning {
    pub name: String,
    pub missing_flags: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportInfo {
    pub label: String,
    pub value: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsInfo {
    pub header: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub url: String,
    pub final_url: String,
    pub status_code: u16,
    pub http_version: String,
    #[serde(default)]
    pub followed_redirects: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_chain: Vec<String>,
    pub transport_security: Vec<TransportInfo>,
    pub cors: Vec<CorsInfo>,
    pub cookie_warnings: Vec<CookieWarning>,
    pub present_headers: Vec<HeaderEntry>,
    pub missing_headers: Vec<HeaderEntry>,
    pub warnings: Vec<Warning>,
    pub all_headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<String>,
    pub error: Option<String>,
}

const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "strict-transport-security",
        "HSTS enforces secure (HTTP over SSL/TLS) connections to the server.",
    ),
    (
        "content-security-policy",
        "CSP prevents cross-site scripting (XSS), clickjacking and other code injection attacks.",
    ),
    (
        "x-frame-options",
        "Protects against clickjacking attacks. (Obsolete if CSP frame-ancestors is used)",
    ),
    (
        "x-content-type-options",
        "Prevents MIME-sniffing. Should be set to 'nosniff'.",
    ),
    (
        "referrer-policy",
        "Controls how much referrer information should be included with requests.",
    ),
    (
        "permissions-policy",
        "Allows site to control which features and APIs can be used in the browser.",
    ),
    (
        "cache-control",
        "Specifies caching policies. Should prevent sensitive data from being cached.",
    ),
    (
        "cross-origin-opener-policy",
        "Controls which documents can share a window with the document.",
    ),
    (
        "cross-origin-embedder-policy",
        "Prevents a document from loading cross-origin resources without explicit permission.",
    ),
    (
        "cross-origin-resource-policy",
        "Controls which origins are allowed to fetch the resource.",
    ),
    (
        "x-xss-protection",
        "Legacy header to enable XSS filtering in browsers. (Mostly obsolete)",
    ),
];

const INFO_HEADERS: &[(&str, &str)] = &[
    ("server", "Reveals the server software and version."),
    (
        "x-powered-by",
        "Reveals the application framework (e.g., PHP, Express).",
    ),
    ("x-aspnet-version", "Reveals ASP.NET version."),
    (
        "x-generator",
        "Reveals the CMS or static site generator used.",
    ),
    (
        "x-runtime",
        "Reveals execution time, often found in Ruby on Rails.",
    ),
    ("via", "Reveals proxy server details."),
    (
        "x-cache",
        "Reveals caching technology (e.g., Varnish, Squid).",
    ),
    (
        "cf-ray",
        "Cloudflare trace ID (reveals usage of Cloudflare).",
    ),
    (
        "server-timing",
        "Reveals backend processing times and server metrics.",
    ),
];

/// IPv4-first DNS resolver for the HTTP scanner.
///
/// The TLS scanner already resolves IPv4 before IPv6 (`resolve_reachable_addr`). Without the same
/// ordering here, a combined audit can describe one endpoint twice: the HTTP section follows the
/// resolver default (often AAAA first, e.g. Cloudflare IPv6) while the TLS section is pinned to an
/// IPv4 edge. Headers, cookies and edge-specific quirks then disagree between the two halves of the
/// report. This resolver only reorders addresses - the request host, SNI and Host header are
/// untouched, so cross-scheme redirects keep working.
#[derive(Debug, Clone, Copy)]
struct Ipv4FirstResolver;

impl reqwest::dns::Resolve for Ipv4FirstResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str().to_owned();
            let resolved = tokio::net::lookup_host((host.as_str(), 0u16))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let ordered = ipv4_first(resolved.collect());
            if ordered.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("no address for {host}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(ordered.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Stable IPv4-first reordering, kept separate so it can be unit tested without DNS.
fn ipv4_first(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let mut ordered: Vec<std::net::SocketAddr> =
        addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    ordered.extend(addrs.iter().copied().filter(|a| a.is_ipv6()));
    ordered
}

/// User-Agent sent on every HTTP request HeaderLens makes.
///
/// This is not cosmetic: some CDNs change the response when a request carries no User-Agent at
/// all. Cloudflare, for example, drops `SameSite=None; Partitioned` from `__cf_bm` for a
/// UA-less request, which made the HTTP header section report a different cookie (and a false
/// "missing SameSite" warning) than the TLS section and than testssl.sh, which both send one.
pub(crate) const USER_AGENT: &str = concat!("HeaderLens/", env!("CARGO_PKG_VERSION"));

/// Format an error together with its full `source()` chain so `reqwest`
/// errors include the underlying TLS/DNS/connect root cause instead of just
/// `"error sending request for url (...)"`.
fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        let msg = src.to_string();
        if !msg.is_empty() && parts.last().map(|p| p != &msg).unwrap_or(true) {
            parts.push(msg);
        }
        current = src.source();
    }
    parts.join(": ")
}

fn is_tls_or_cert_error(msg_lower: &str) -> bool {
    [
        "certificate",
        "ssl",
        "tls",
        "pkix",
        "mismatch",
        "expired",
        "unknownissuer",
        "unknown issuer",
        "self-signed",
        "self signed",
        "invalid peer",
        "not valid for name",
        "rustls",
    ]
    .iter()
    .any(|kw| msg_lower.contains(kw))
}

/// Build a client builder that uses the IPv4-first resolver and identifies itself.
fn ipv4_first_builder() -> ClientBuilder {
    Client::builder()
        .dns_resolver(std::sync::Arc::new(Ipv4FirstResolver))
        .user_agent(USER_AGENT)
}

pub async fn scan_url(opts: ScanOptions) -> ScanResult {
    let initial_url = if opts.url.starts_with("http://") || opts.url.starts_with("https://") {
        opts.url.clone()
    } else {
        format!("http://{}", opts.url)
    };

    let alt_discovery_url = if initial_url.starts_with("https://") {
        Some((
            initial_url.replace("https://", "http://"),
            "Plain HTTP Upgrade",
        ))
    } else if initial_url.starts_with("http://") {
        Some((
            initial_url.replace("http://", "https://"),
            "HTTPS Availability",
        ))
    } else {
        None
    };

    let is_loopback = initial_url.starts_with("http://127.0.0.1")
        || initial_url.starts_with("https://127.0.0.1")
        || initial_url.starts_with("http://localhost")
        || initial_url.starts_with("https://localhost");

    let build_client = |accept_invalid_certs: bool,
                        log: &std::sync::Arc<std::sync::Mutex<Vec<String>>>|
     -> Result<Client, reqwest::Error> {
        let mut builder = ipv4_first_builder()
            .timeout(Duration::from_secs(10))
            .redirect(build_redirect_policy(
                opts.follow_redirects,
                std::sync::Arc::clone(log),
            ));
        if is_loopback {
            builder = builder.no_proxy();
        }
        if accept_invalid_certs {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder.build()
    };

    let build_request = |client: &Client| -> reqwest::RequestBuilder {
        let mut req = client.get(&initial_url);
        for header in &opts.custom_headers {
            if let Some((k, v)) = header.split_once(':') {
                req = req.header(k.trim(), v.trim());
            }
        }
        req
    };

    let redirect_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let client = match build_client(false, &redirect_log) {
        Ok(c) => c,
        Err(e) => return error_result(&opts.url, format!("Failed to build client: {}", e)),
    };

    let mut cert_error = None;
    let response = match build_request(&client).send().await {
        Ok(resp) => resp,
        Err(e) => {
            let full_err = format_error_chain(&e);
            let err_msg = full_err.to_lowercase();
            if is_tls_or_cert_error(&err_msg) {
                cert_error = Some(full_err);
                if let Ok(mut guard) = redirect_log.lock() {
                    guard.clear();
                }
                let insecure_client = match build_client(true, &redirect_log) {
                    Ok(c) => c,
                    Err(e2) => {
                        return error_result(&opts.url, format!("Failed to build client: {}", e2))
                    }
                };
                match build_request(&insecure_client).send().await {
                    Ok(resp) => resp,
                    Err(e2) => return error_result(&opts.url, format_error_chain(&e2)),
                }
            } else {
                return error_result(&opts.url, full_err);
            }
        }
    };

    let final_url = response.url().clone().to_string();
    let peer_ip = response.remote_addr().map(|a| a.ip().to_string());
    let status = response.status();
    let status_code = status.as_u16();
    let http_version = format!("{:?}", response.version());
    let headers = response.headers().clone();
    let initial_is_https = initial_url.starts_with("https://");

    let mut redirect_chain = redirect_log.lock().map(|g| g.clone()).unwrap_or_default();
    if opts.follow_redirects {
        if !redirect_chain.is_empty() {
            redirect_chain.push(format!("{} {}", status_code, final_url));
        }
    } else if status.is_redirection() {
        let location = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if location.is_empty() {
            redirect_chain.push(format!("{} {} (not followed)", status_code, final_url));
        } else {
            redirect_chain.push(format!(
                "{} {} -> {} (not followed)",
                status_code, final_url, location
            ));
        }
    }

    let mut alt_discovery_status: Option<(String, String, String)> = None;
    if let Some((disco_url, label)) = alt_discovery_url {
        let mut dc_builder = ipv4_first_builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none());
        if is_loopback {
            dc_builder = dc_builder.no_proxy();
        }
        if let Ok(dc) = dc_builder.build() {
            match dc.get(&disco_url).send().await {
                Ok(resp) => {
                    if label == "Plain HTTP Upgrade" {
                        if resp.status().is_redirection() {
                            if let Some(loc) = resp.headers().get("location") {
                                if loc.to_str().unwrap_or("").starts_with("https://") {
                                    alt_discovery_status = Some((
                                        label.into(),
                                        "SUCCESSFUL (Redirected to HTTPS)".into(),
                                        "secure".into(),
                                    ));
                                } else {
                                    alt_discovery_status = Some((
                                        label.into(),
                                        "INSECURE (Redirects but not to HTTPS)".into(),
                                        "warning".into(),
                                    ));
                                }
                            } else {
                                alt_discovery_status = Some((
                                    label.into(),
                                    "INSECURE (Redirects but missing location header)".into(),
                                    "warning".into(),
                                ));
                            }
                        } else if resp.status().is_success() {
                            alt_discovery_status = Some((
                                label.into(),
                                "INSECURE (HTTP accessible, does not redirect)".into(),
                                "insecure".into(),
                            ));
                        } else {
                            alt_discovery_status = Some((
                                label.into(),
                                format!("UNKNOWN (HTTP status {})", resp.status().as_u16()),
                                "info".into(),
                            ));
                        }
                    } else if resp.status().is_success() || resp.status().is_redirection() {
                        alt_discovery_status = Some((
                            label.into(),
                            "AVAILABLE (Connection Successful)".into(),
                            "secure".into(),
                        ));
                    } else {
                        alt_discovery_status = Some((
                            label.into(),
                            format!("UNKNOWN (HTTPS status {})", resp.status().as_u16()),
                            "info".into(),
                        ));
                    }
                }
                Err(e) => {
                    if label == "Plain HTTP Upgrade" {
                        alt_discovery_status = Some((
                            label.into(),
                            "SECURE (HTTP Connection Refused/Closed)".into(),
                            "secure".into(),
                        ));
                    } else {
                        let err_msg = format_error_chain(&e).to_lowercase();
                        if is_tls_or_cert_error(&err_msg) {
                            alt_discovery_status = Some((
                                label.into(),
                                "NOT SECURE (Invalid Certificate)".into(),
                                "insecure".into(),
                            ));
                        } else {
                            alt_discovery_status = Some((
                                label.into(),
                                "UNAVAILABLE (Connection Refused/Closed)".into(),
                                "info".into(),
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut transport_security = Vec::new();
    let final_is_https = final_url.starts_with("https://");

    if final_is_https {
        if let Some(ref err) = cert_error {
            transport_security.push(TransportInfo {
                label: "Connection Status".into(),
                value: "NOT SECURE (Invalid Certificate)".into(),
                status: "insecure".into(),
            });
            transport_security.push(TransportInfo {
                label: "Certificate Error".into(),
                value: err.clone(),
                status: "insecure".into(),
            });
        } else {
            transport_security.push(TransportInfo {
                label: "Connection Status".into(),
                value: "SECURE (HTTPS)".into(),
                status: "secure".into(),
            });
            if !initial_is_https {
                transport_security.push(TransportInfo {
                    label: "Redirection".into(),
                    value: "SUCCESSFUL (HTTP -> HTTPS)".into(),
                    status: "secure".into(),
                });
            }
        }
    } else {
        transport_security.push(TransportInfo {
            label: "Connection Status".into(),
            value: "INSECURE (HTTP)".into(),
            status: "insecure".into(),
        });
    }

    if let Some((label, value, status)) = alt_discovery_status {
        transport_security.push(TransportInfo {
            label: label.to_string(),
            value: value.to_string(),
            status: status.to_string(),
        });
    }

    let (present_headers, missing_headers, mut warnings) = analyze_security_headers(&headers);

    if !opts.follow_redirects && status.is_redirection() {
        let location = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("(none)");
        transport_security.push(TransportInfo {
            label: "Redirect Scope".into(),
            value: format!(
                "HTTP {} not followed (target: {}); headers reflect redirect response only",
                status_code, location
            ),
            status: "info".into(),
        });
        warnings.push(Warning {
            header: "redirect-scope".into(),
            message: format!(
                "Response is HTTP {} (redirects not followed; target: {}). Missing headers reflect the redirect response, not the destination.",
                status_code, location
            ),
            severity: "info".into(),
        });
    } else if opts.follow_redirects && !redirect_chain.is_empty() {
        transport_security.push(TransportInfo {
            label: "Redirect Scope".into(),
            value: format!(
                "Followed {} -> {} ({})",
                initial_url, final_url, status_code
            ),
            status: "info".into(),
        });
    }

    if !final_is_https && cert_error.is_none() {
        warnings.push(Warning {
            header: "transport-security".into(),
            message: "CRITICAL: Connection is not encrypted.".into(),
            severity: "critical".into(),
        });
    }
    if cert_error.is_some() {
        warnings.push(Warning {
            header: "transport-security".into(),
            message: "CRITICAL: SSL/TLS certificate validation failed.".into(),
            severity: "critical".into(),
        });
    }

    let cors = analyze_cors(&headers, &mut warnings);
    let cookie_warnings = analyze_cookies(&headers);
    analyze_info_leaks(&headers, &mut warnings);

    let mut all_headers: HashMap<String, String> = HashMap::new();
    for (key, value) in headers.iter() {
        let v = value.to_str().unwrap_or("Non-ASCII").to_string();
        all_headers
            .entry(key.to_string())
            .and_modify(|e| {
                e.push_str(", ");
                e.push_str(&v);
            })
            .or_insert(v);
    }

    ScanResult {
        url: opts.url,
        final_url,
        status_code,
        http_version,
        followed_redirects: opts.follow_redirects,
        redirect_chain,
        transport_security,
        cors,
        cookie_warnings,
        present_headers,
        missing_headers,
        warnings,
        all_headers,
        peer_ip,
        error: None,
    }
}

pub fn scan_file(content: &str) -> ScanResult {
    let mut headers = reqwest::header::HeaderMap::new();
    let mut status_code: u16 = 200;
    let mut http_version = "HTTP/1.1".to_string();

    let mut lines = content.lines();
    if let Some(first_line) = lines.next() {
        let trimmed = first_line.trim();
        if trimmed.to_uppercase().starts_with("HTTP/") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                http_version = parts[0].to_string();
                if let Ok(code) = parts[1].parse::<u16>() {
                    status_code = code;
                }
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.trim().to_lowercase().as_bytes()),
                reqwest::header::HeaderValue::from_str(v.trim()),
            ) {
                headers.append(name, val);
            }
        }
    }

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if let (Ok(name), Ok(val)) = (
                reqwest::header::HeaderName::from_bytes(k.trim().to_lowercase().as_bytes()),
                reqwest::header::HeaderValue::from_str(v.trim()),
            ) {
                headers.append(name, val);
            }
        }
    }

    let (present_headers, missing_headers, mut warnings) = analyze_security_headers(&headers);
    let cors = analyze_cors(&headers, &mut warnings);
    let cookie_warnings = analyze_cookies(&headers);
    analyze_info_leaks(&headers, &mut warnings);

    let mut all_headers: HashMap<String, String> = HashMap::new();
    for (key, value) in headers.iter() {
        let v = value.to_str().unwrap_or("Non-ASCII").to_string();
        all_headers
            .entry(key.to_string())
            .and_modify(|e| {
                e.push_str(", ");
                e.push_str(&v);
            })
            .or_insert(v);
    }

    ScanResult {
        url: "(file)".into(),
        final_url: "(file)".into(),
        status_code,
        http_version,
        followed_redirects: false,
        redirect_chain: Vec::new(),
        transport_security: vec![TransportInfo {
            label: "Source".into(),
            value: "Local File".into(),
            status: "info".into(),
        }],
        cors,
        cookie_warnings,
        present_headers,
        missing_headers,
        warnings,
        all_headers,
        peer_ip: None,
        error: None,
    }
}

fn analyze_security_headers(
    headers: &reqwest::header::HeaderMap,
) -> (Vec<HeaderEntry>, Vec<HeaderEntry>, Vec<Warning>) {
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut warnings = Vec::new();

    for &(header, desc) in SECURITY_HEADERS {
        let all_values: Vec<&str> = headers
            .get_all(header)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();

        if all_values.is_empty() {
            missing.push(HeaderEntry {
                name: header.into(),
                value: String::new(),
                description: desc.into(),
            });
        } else {
            let combined = all_values.join(", ");
            let val_str = combined.to_lowercase();
            present.push(HeaderEntry {
                name: header.into(),
                value: combined.clone(),
                description: desc.into(),
            });

            if header == "x-content-type-options" && val_str != "nosniff" {
                warnings.push(Warning {
                    header: header.into(),
                    message: format!("Value is not 'nosniff': {}", val_str),
                    severity: "warning".into(),
                });
            }
            if header == "content-security-policy" && !val_str.contains("frame-ancestors") {
                warnings.push(Warning { header: header.into(), message: "Missing 'frame-ancestors' directive. Set frame-ancestors 'none' or 'self' to prevent Clickjacking.".into(), severity: "warning".into() });
            }
            if header == "cache-control" {
                if !val_str.contains("no-store") && !val_str.contains("no-cache") {
                    warnings.push(Warning {
                        header: header.into(),
                        message: "Doesn't contain 'no-store' or 'no-cache'.".into(),
                        severity: "warning".into(),
                    });
                } else if !val_str.contains("no-store") {
                    warnings.push(Warning { header: header.into(), message: "Missing 'no-store'. Use no-store to prevent sensitive data from being written to cache.".into(), severity: "warning".into() });
                }
            }
            if header == "strict-transport-security" {
                if !val_str.contains("includesubdomains") {
                    warnings.push(Warning {
                        header: header.into(),
                        message: "Missing 'includeSubDomains'.".into(),
                        severity: "warning".into(),
                    });
                }
                if !val_str.contains("max-age") {
                    warnings.push(Warning {
                        header: header.into(),
                        message: "Missing 'max-age'.".into(),
                        severity: "warning".into(),
                    });
                }
            }
            if header == "x-frame-options" && val_str != "deny" && val_str != "sameorigin" {
                warnings.push(Warning { header: header.into(), message: format!("Value should be 'DENY' or 'SAMEORIGIN' to prevent Clickjacking, got: '{}'.", combined), severity: "warning".into() });
            }
            if header == "x-xss-protection" && val_str == "0" {
                warnings.push(Warning {
                    header: header.into(),
                    message: "XSS protection explicitly disabled.".into(),
                    severity: "warning".into(),
                });
            }
        }
    }

    (present, missing, warnings)
}

fn analyze_cors(
    headers: &reqwest::header::HeaderMap,
    warnings: &mut Vec<Warning>,
) -> Vec<CorsInfo> {
    let mut cors = Vec::new();
    let acao = headers.get("access-control-allow-origin");
    let acac = headers.get("access-control-allow-credentials");
    let vary = headers.get("vary");

    if let Some(origin) = acao {
        let origin_str = origin.to_str().unwrap_or("");
        cors.push(CorsInfo {
            header: "access-control-allow-origin".into(),
            value: origin_str.into(),
        });

        if origin_str == "*" {
            warnings.push(Warning {
                header: "access-control-allow-origin".into(),
                message: "Wildcard '*' origin is highly permissive.".into(),
                severity: "warning".into(),
            });
        } else if origin_str == "null" {
            warnings.push(Warning {
                header: "access-control-allow-origin".into(),
                message: "'null' origin is exploitable via sandboxed iframes.".into(),
                severity: "warning".into(),
            });
        } else {
            let vary_str = vary
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_lowercase();
            let has_vary_origin = vary_str.split(',').any(|v| v.trim() == "origin");
            if let Some(v) = vary {
                cors.push(CorsInfo {
                    header: "vary".into(),
                    value: v.to_str().unwrap_or("").into(),
                });
            }
            if !has_vary_origin {
                warnings.push(Warning {
                    header: "vary".into(),
                    message: "ACAO is specific origin but Vary doesn't include 'Origin'.".into(),
                    severity: "warning".into(),
                });
            }
        }

        if let Some(creds) = acac {
            let creds_str = creds.to_str().unwrap_or("");
            cors.push(CorsInfo {
                header: "access-control-allow-credentials".into(),
                value: creds_str.into(),
            });
            if origin_str == "*" && creds_str == "true" {
                warnings.push(Warning {
                    header: "cors-misconfiguration".into(),
                    message: "CRITICAL: ACAO '*' with ACAC 'true'.".into(),
                    severity: "critical".into(),
                });
            }
        }
    }

    cors
}

fn build_redirect_policy(
    follow_redirects: bool,
    chain: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> reqwest::redirect::Policy {
    if follow_redirects {
        reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                attempt.error("too many redirects")
            } else {
                let status = attempt.status().as_u16();
                let from_url = attempt.previous().last().map(|u| u.as_str()).unwrap_or("");
                let to_url = attempt.url().as_str();
                if let Ok(mut guard) = chain.lock() {
                    guard.push(format!("{} {} -> {}", status, from_url, to_url));
                }
                attempt.follow()
            }
        })
    } else {
        reqwest::redirect::Policy::none()
    }
}

fn analyze_cookies(headers: &reqwest::header::HeaderMap) -> Vec<CookieWarning> {
    let mut cookie_warnings = Vec::new();
    for cookie in headers.get_all("set-cookie") {
        let cookie_str = cookie.to_str().unwrap_or("");
        let mut parts = cookie_str.split(';');
        let name_part = parts.next().unwrap_or("").trim();
        let name = name_part
            .split('=')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown")
            .to_string();

        let mut has_httponly = false;
        let mut has_secure = false;
        let mut has_partitioned = false;
        let mut samesite: Option<String> = None;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (key, val) = match trimmed.split_once('=') {
                Some((k, v)) => (
                    k.trim().to_ascii_lowercase(),
                    Some(v.trim().to_ascii_lowercase()),
                ),
                None => (trimmed.to_ascii_lowercase(), None),
            };
            match key.as_str() {
                "httponly" => has_httponly = true,
                "secure" => has_secure = true,
                "partitioned" => has_partitioned = true,
                "samesite" => {
                    samesite = Some(val.unwrap_or_default());
                }
                _ => {}
            }
        }

        let mut missing: Vec<String> = Vec::new();
        if !has_httponly {
            missing.push("HttpOnly".into());
        }
        if !has_secure {
            missing.push("Secure".into());
        }

        match samesite.as_deref() {
            None => missing.push("SameSite".into()),
            Some("lax") | Some("strict") => {}
            Some("none") => {
                // SameSite=None with Partitioned (CHIPS) is an explicit cross-site partitioned cookie;
                // Secure is still enforced above. Unpartitioned SameSite=None remains flagged.
                if !has_partitioned {
                    missing.push("SameSite=Lax/Strict (got 'none')".into());
                }
            }
            Some(other) => {
                missing.push(format!("SameSite=Lax/Strict (got '{}')", other));
            }
        }

        if !missing.is_empty() {
            cookie_warnings.push(CookieWarning {
                name,
                missing_flags: missing.join(", "),
            });
        }
    }
    cookie_warnings
}

fn analyze_info_leaks(headers: &reqwest::header::HeaderMap, warnings: &mut Vec<Warning>) {
    for &(header, desc) in INFO_HEADERS {
        if let Some(value) = headers.get(header) {
            warnings.push(Warning {
                header: header.into(),
                message: format!(
                    "Information leak ({} = {}): {}",
                    header,
                    value.to_str().unwrap_or(""),
                    desc
                ),
                severity: "info".into(),
            });
        }
    }
}

fn error_result(url: &str, error: String) -> ScanResult {
    ScanResult {
        url: url.to_string(),
        final_url: String::new(),
        status_code: 0,
        http_version: String::new(),
        followed_redirects: false,
        redirect_chain: Vec::new(),
        transport_security: Vec::new(),
        cors: Vec::new(),
        cookie_warnings: Vec::new(),
        present_headers: Vec::new(),
        missing_headers: Vec::new(),
        warnings: Vec::new(),
        all_headers: HashMap::new(),
        peer_ip: None,
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_analyze_cookies_samesite_none_partitioned_multi_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static(
                "chips_id=abc; Path=/; Secure; HttpOnly; SameSite=None; Partitioned",
            ),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("cross_unpart=def; Path=/; Secure; HttpOnly; SameSite=None"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("secure_token=samesite_val; Path=/"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("part_no_secure=ghi; HttpOnly; SameSite=None; Partitioned"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("strict_ok=jkl; HttpOnly; Secure; SameSite=Strict"),
        );

        let warnings = analyze_cookies(&headers);
        assert_eq!(
            warnings.len(),
            3,
            "expected 3 cookie warnings, got: {:?}",
            warnings
        );

        assert_eq!(warnings[0].name, "cross_unpart");
        assert_eq!(
            warnings[0].missing_flags,
            "SameSite=Lax/Strict (got 'none')"
        );

        assert_eq!(warnings[1].name, "secure_token");
        assert_eq!(warnings[1].missing_flags, "HttpOnly, Secure, SameSite");

        assert_eq!(warnings[2].name, "part_no_secure");
        assert_eq!(warnings[2].missing_flags, "Secure");
    }

    #[test]
    fn test_scan_file_multi_cookie_samesite_none_partitioned() {
        let raw = "\
HTTP/2 200
Set-Cookie: a=1; Secure; HttpOnly; SameSite=None; Partitioned
Set-Cookie: b=2; Path=/
Set-Cookie: c=3; Secure; HttpOnly; SameSite=Lax
";
        let res = scan_file(raw);
        assert_eq!(res.cookie_warnings.len(), 1);
        assert_eq!(res.cookie_warnings[0].name, "b");
        assert_eq!(
            res.cookie_warnings[0].missing_flags,
            "HttpOnly, Secure, SameSite"
        );
        assert!(!res.followed_redirects);
        assert!(res.redirect_chain.is_empty());
    }

    #[test]
    fn test_scan_result_redirect_fields_serde_compat() {
        let legacy_json = r#"{
            "url": "https://example.com",
            "final_url": "https://example.com/",
            "status_code": 200,
            "http_version": "HTTP/2.0",
            "transport_security": [],
            "cors": [],
            "cookie_warnings": [],
            "present_headers": [],
            "missing_headers": [],
            "warnings": [],
            "all_headers": {},
            "error": null
        }"#;
        let parsed: ScanResult =
            serde_json::from_str(legacy_json).expect("legacy json should deserialize");
        assert!(!parsed.followed_redirects);
        assert!(parsed.redirect_chain.is_empty());

        let serialized = serde_json::to_string(&parsed).expect("should serialize");
        assert!(!serialized.contains("redirect_chain"));
        assert!(serialized.contains("followed_redirects"));
    }

    #[test]
    fn test_scan_result_peer_ip_serde_compat() {
        let legacy_json = r#"{
            "url": "https://example.com",
            "final_url": "https://example.com/",
            "status_code": 200,
            "http_version": "HTTP/2.0",
            "transport_security": [],
            "cors": [],
            "cookie_warnings": [],
            "present_headers": [],
            "missing_headers": [],
            "warnings": [],
            "all_headers": {},
            "error": null
        }"#;
        let mut parsed: ScanResult = serde_json::from_str(legacy_json)
            .expect("legacy json without peer_ip should deserialize");
        assert_eq!(parsed.peer_ip, None);

        let serialized_none =
            serde_json::to_string(&parsed).expect("should serialize without peer_ip");
        assert!(!serialized_none.contains("peer_ip"));

        parsed.peer_ip = Some("203.0.113.10".to_string());
        let serialized_some =
            serde_json::to_string(&parsed).expect("should serialize with peer_ip");
        assert!(serialized_some.contains("\"peer_ip\":\"203.0.113.10\""));

        let reparsed: ScanResult =
            serde_json::from_str(&serialized_some).expect("json with peer_ip should deserialize");
        assert_eq!(reparsed.peer_ip.as_deref(), Some("203.0.113.10"));
    }

    #[tokio::test]
    #[ignore = "live network check"]
    async fn test_live_user_agent_keeps_cdn_cookie_attributes() {
        // Regression guard for the User-Agent fix: Cloudflare only adds SameSite=None;
        // Partitioned to __cf_bm when the request identifies itself. Without a UA the header
        // section reports a weaker cookie than the TLS section and than other scanners.
        let res = scan_url(ScanOptions {
            url: "https://cloudflare.com".to_string(),
            follow_redirects: false,
            custom_headers: Vec::new(),
        })
        .await;
        let cookie = res
            .all_headers
            .get("set-cookie")
            .cloned()
            .unwrap_or_default();
        assert!(
            cookie.contains("__cf_bm"),
            "expected the Cloudflare bot cookie, got: {cookie}"
        );
        let lower = cookie.to_ascii_lowercase();
        assert!(
            lower.contains("samesite=none"),
            "cookie lost SameSite=None: {cookie}"
        );
        assert!(
            lower.contains("partitioned"),
            "cookie lost Partitioned: {cookie}"
        );
        assert!(
            res.cookie_warnings.iter().all(|w| w.name != "__cf_bm"),
            "no SameSite warning expected for __cf_bm, got {:?}",
            res.cookie_warnings
        );
    }

    #[tokio::test]
    async fn test_http_requests_send_an_identifying_user_agent() {
        // A UA-less request makes some CDNs (Cloudflare among them) drop SameSite/Partitioned
        // from their cookies, so the header section would disagree with the TLS section and with
        // other scanners. Every request must therefore carry the HeaderLens product token.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let seen = seen_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    seen.lock().await.push(req);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let _ = scan_url(ScanOptions {
            url: format!("http://{}/", addr),
            follow_redirects: false,
            custom_headers: Vec::new(),
        })
        .await;
        server.abort();

        let requests = seen.lock().await.clone();
        // The plain-HTTP discovery probe is a separate connection and may arrive as a TLS
        // ClientHello on this plaintext mock; only inspect the actual HTTP request lines.
        let http_requests: Vec<String> = requests
            .into_iter()
            .filter(|r| r.to_ascii_lowercase().starts_with("get "))
            .collect();
        assert!(
            !http_requests.is_empty(),
            "the mock server must have received an HTTP request"
        );
        for req in &http_requests {
            let lower = req.to_ascii_lowercase();
            let ua_line = lower
                .lines()
                .find(|l| l.starts_with("user-agent:"))
                .unwrap_or_else(|| panic!("no User-Agent header in request:\n{req}"));
            assert!(
                ua_line.contains("headerlens/"),
                "User-Agent must identify HeaderLens, got {ua_line:?}"
            );
            assert!(
                !ua_line.trim_end().ends_with('/'),
                "User-Agent must carry a version"
            );
        }
    }

    #[tokio::test]
    async fn test_redirect_scope_no_follow_vs_followed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /start ") {
                        let resp = format!(
                            "HTTP/1.1 301 Moved Permanently\r\nLocation: http://{}/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            addr
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.starts_with("GET /dest ") {
                        let resp = "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let start_url = format!("http://{}/start", addr);

        // 1. No-follow: should stop at 301, record unfollowed redirect scope, and warn about redirect scope.
        let no_follow = scan_url(ScanOptions {
            url: start_url.clone(),
            follow_redirects: false,
            custom_headers: vec![],
        })
        .await;
        assert_eq!(no_follow.status_code, 301);
        assert_eq!(no_follow.peer_ip.as_deref(), Some("127.0.0.1"));
        assert!(!no_follow.followed_redirects);
        assert_eq!(no_follow.final_url, start_url);
        assert_eq!(no_follow.redirect_chain.len(), 1);
        assert!(no_follow.redirect_chain[0].contains("301"));
        assert!(no_follow.redirect_chain[0].contains("(not followed)"));
        assert!(no_follow.redirect_chain[0].contains("/dest"));
        assert!(no_follow
            .warnings
            .iter()
            .any(|w| w.header == "redirect-scope"));

        // 2. Followed: should follow 301 -> 200 and inspect destination headers.
        let followed = scan_url(ScanOptions {
            url: start_url.clone(),
            follow_redirects: true,
            custom_headers: vec![],
        })
        .await;
        assert_eq!(followed.status_code, 200);
        assert_eq!(followed.peer_ip.as_deref(), Some("127.0.0.1"));
        assert!(followed.followed_redirects);
        assert_eq!(followed.final_url, format!("http://{}/dest", addr));
        assert_eq!(followed.redirect_chain.len(), 2);
        assert!(followed.redirect_chain[0].starts_with("301 "));
        assert!(followed.redirect_chain[1].starts_with("200 "));
        assert!(followed
            .present_headers
            .iter()
            .any(|h| h.name == "strict-transport-security"));
        assert!(followed
            .present_headers
            .iter()
            .any(|h| h.name == "x-content-type-options"));
        assert!(!followed
            .warnings
            .iter()
            .any(|w| w.header == "redirect-scope"));

        server.abort();
    }
}

#[cfg(test)]
mod ipv4_first_tests {
    use super::ipv4_first;

    #[test]
    fn ipv4_first_ordering_puts_every_v4_address_before_any_v6() {
        let addrs = vec![
            "[2606:4700::6810:85e5]:443".parse().unwrap(),
            "104.16.132.229:443".parse().unwrap(),
            "[2606:4700::6810:85e6]:443".parse().unwrap(),
            "104.16.133.229:443".parse().unwrap(),
        ];
        let ordered = ipv4_first(addrs);
        assert_eq!(ordered.len(), 4);
        assert!(ordered[0].is_ipv4(), "first address must be IPv4");
        assert!(ordered[1].is_ipv4(), "second address must be IPv4");
        assert!(ordered[2].is_ipv6(), "IPv6 addresses must follow");
        assert!(ordered[3].is_ipv6());
        // Order inside each family is preserved.
        assert_eq!(ordered[0].to_string(), "104.16.132.229:443");
        assert_eq!(ordered[1].to_string(), "104.16.133.229:443");

        // IPv6-only and empty inputs must not be dropped.
        assert_eq!(ipv4_first(vec!["[::1]:443".parse().unwrap()]).len(), 1);
        assert!(ipv4_first(Vec::new()).is_empty());
    }

    #[derive(Debug)]
    struct DummyErr {
        msg: &'static str,
        inner: Option<Box<DummyErr>>,
    }
    impl std::fmt::Display for DummyErr {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.msg)
        }
    }
    impl std::error::Error for DummyErr {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.inner
                .as_deref()
                .map(|e| e as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn format_error_chain_surfaces_nested_tls_root_cause() {
        let err = DummyErr {
            msg: "error sending request for url (https://example.invalid/)",
            inner: Some(Box::new(DummyErr {
                msg: "client error (Connect)",
                inner: Some(Box::new(DummyErr {
                    msg: "invalid peer certificate: UnknownIssuer",
                    inner: None,
                })),
            })),
        };
        let formatted = super::format_error_chain(&err);
        assert_eq!(
            formatted,
            "error sending request for url (https://example.invalid/): client error (Connect): invalid peer certificate: UnknownIssuer"
        );
        assert!(super::is_tls_or_cert_error(&formatted.to_lowercase()));
    }
}
