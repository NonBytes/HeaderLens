use crate::scanner::ScanResult;
use crate::tls_scanner::TlsScanResult;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Output format supported by `headerlens-cli`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Markdown,
    Html,
    Sarif,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "html" => Ok(Self::Html),
            "sarif" => Ok(Self::Sarif),
            other => Err(format!(
                "Invalid --format '{}'. Expected one of: json, markdown, html, sarif",
                other
            )),
        }
    }
}

/// Parsed command-line arguments for `headerlens-cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub target: String,
    pub tls: bool,
    pub starttls: Option<String>,
    pub pqc_mode: String,
    pub format: OutputFormat,
    pub min_score: Option<u8>,
    pub help: bool,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            target: String::new(),
            tls: false,
            starttls: None,
            pqc_mode: "auto".to_string(),
            format: OutputFormat::Json,
            min_score: None,
            help: false,
        }
    }
}

pub fn cli_usage() -> &'static str {
    "HeaderLens CLI — HTTP Security Headers & TLS/PQC Scanner\n\n\
USAGE:\n    \
headerlens-cli --target <target> [OPTIONS]\n\n\
OPTIONS:\n    \
--target <target>                  Target URL or host[:port] to scan (required)\n    \
--tls                              Run deep TLS/PQC/X.509 scan instead of HTTP-only scan\n    \
--starttls <proto>                 STARTTLS protocol (smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql)\n    \
--pqc-mode <mode>                  PQC probe mode: auto | pqc_only | classical_only (default: auto)\n    \
--format <fmt>                     Output format: json | markdown | html | sarif (default: json)\n    \
--min-score <0-100>                Fail with exit code 1 if score is below threshold\n    \
-h, --help                         Show this help message"
}

/// Parse CLI arguments from an iterator (excluding argv[0]).
pub fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut parsed = CliArgs::default();
    let mut iter = args.into_iter().map(|s| s.as_ref().to_string());

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                parsed.help = true;
                return Ok(parsed);
            }
            "--target" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--target requires a value".to_string())?;
                parsed.target = val;
            }
            "--tls" => {
                parsed.tls = true;
            }
            "--starttls" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--starttls requires a protocol value".to_string())?;
                parsed.starttls = Some(val);
                parsed.tls = true;
            }
            "--pqc-mode" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--pqc-mode requires a value".to_string())?;
                match val.as_str() {
                    "auto" | "pqc_only" | "classical_only" => parsed.pqc_mode = val,
                    _ => {
                        return Err(format!(
                            "Invalid --pqc-mode '{}'. Expected: auto, pqc_only, classical_only",
                            val
                        ))
                    }
                }
            }
            "--format" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--format requires a value".to_string())?;
                parsed.format = OutputFormat::parse(&val)?;
            }
            "--min-score" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--min-score requires a value (0-100)".to_string())?;
                let score: u8 = val
                    .parse()
                    .map_err(|_| format!("Invalid --min-score '{}': must be 0-100", val))?;
                if score > 100 {
                    return Err(format!("Invalid --min-score '{}': must be 0-100", score));
                }
                parsed.min_score = Some(score);
            }
            other => {
                return Err(format!("Unknown argument: {}", other));
            }
        }
    }

    if parsed.target.trim().is_empty() {
        return Err("Missing required --target <target>".to_string());
    }

    Ok(parsed)
}

/// Strictly escape text for safe HTML interpolation.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Compute a 0-100 score for an HTTP header scan when no TLS scan is present.
pub fn compute_http_score(http: &ScanResult) -> u8 {
    if http.error.is_some() {
        return 0;
    }
    let total = http.present_headers.len() + http.missing_headers.len();
    let mut score: i32 = if total > 0 {
        ((http.present_headers.len() * 100) / total) as i32
    } else {
        100
    };
    for w in &http.warnings {
        match w.severity.as_str() {
            "critical" => score -= 15,
            "warning" => score -= 5,
            _ => {}
        }
    }
    score -= (http.cookie_warnings.len() as i32) * 5;
    score.clamp(0, 100) as u8
}

fn score_to_grade(score: u8) -> &'static str {
    match score {
        95..=100 => "A+",
        85..=94 => "A",
        75..=84 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

fn status_badge_class(status: &str) -> &'static str {
    match status.to_ascii_lowercase().as_str() {
        "secure" | "pass" | "ok" | "good" => "badge-ok",
        "warning" | "warn" | "medium" => "badge-warn",
        "insecure" | "critical" | "fail" | "high" | "error" => "badge-bad",
        _ => "badge-info",
    }
}

fn render_kv_row(k: &str, v: &str) -> String {
    format!(
        "<tr><th>{}</th><td>{}</td></tr>\n",
        html_escape(k),
        html_escape(v)
    )
}

fn render_badge(label: &str, status: &str) -> String {
    format!(
        "<span class=\"badge {}\">{}</span>",
        status_badge_class(status),
        html_escape(label)
    )
}

/// Generate a self-contained, print-ready HTML report with zero external assets.
pub fn generate_html_report(http: Option<&ScanResult>, tls: Option<&TlsScanResult>) -> String {
    let target_label = tls
        .map(|t| t.target.as_str())
        .or_else(|| http.map(|h| h.url.as_str()))
        .unwrap_or("N/A");

    let (score, grade) = if let Some(t) = tls {
        (t.score, t.grade.clone())
    } else if let Some(h) = http {
        let s = compute_http_score(h);
        (s, score_to_grade(s).to_string())
    } else {
        (0, "N/A".to_string())
    };

    let grade_class = match grade.chars().next().unwrap_or('F') {
        'A' => "badge-ok",
        'B' | 'C' => "badge-warn",
        _ => "badge-bad",
    };

    let generated_at = chrono::Utc::now().to_rfc3339();

    let mut body = String::new();

    // Executive Summary
    body.push_str("<section class=\"card exec-card\">\n<div class=\"section-head\"><h2>Executive Summary</h2><span class=\"section-kicker\">Security Posture Overview</span></div>\n");
    body.push_str(&format!(
        "<div class=\"target-bar\"><span class=\"target-pill\">Target</span><span class=\"target-url mono\">{}</span></div>\n",
        html_escape(target_label)
    ));
    body.push_str("<div class=\"exec-hero\">\n");
    body.push_str(&format!(
        "<div class=\"score-crest\">\
            <div class=\"grade-orb {grade_class}\">{}</div>\
            <div class=\"score-meta\">\
                <div class=\"metric-label\">Security Score</div>\
                <div class=\"score-big\">{}<span class=\"score-denom\">/100</span></div>\
            </div>\
        </div>\n",
        html_escape(&grade),
        score,
        grade_class = grade_class
    ));
    body.push_str("<div class=\"kpi-strip\">\n");
    if let Some(t) = tls {
        body.push_str(&format!(
            "<div class=\"metric\"><div class=\"metric-label\">TLS Protocol</div><div class=\"metric-value\">{}</div></div>\n",
            html_escape(&t.negotiated_protocol)
        ));
        if let Some(kx) = &t.negotiated_kx_group {
            body.push_str(&format!(
                "<div class=\"metric\"><div class=\"metric-label\">Key Exchange</div><div class=\"metric-value mono\">{}</div></div>\n",
                html_escape(kx)
            ));
        }
        if !t.negotiated_cipher.is_empty() {
            body.push_str(&format!(
                "<div class=\"metric\"><div class=\"metric-label\">Negotiated Cipher</div><div class=\"metric-value mono kpi-sm\">{}</div></div>\n",
                html_escape(&t.negotiated_cipher)
            ));
        }
    } else if let Some(h) = http {
        body.push_str(&format!(
            "<div class=\"metric\"><div class=\"metric-label\">HTTP Status</div><div class=\"metric-value\">{} ({})</div></div>\n",
            h.status_code,
            html_escape(&h.http_version)
        ));
        if let Some(ip) = &h.peer_ip {
            body.push_str(&format!(
                "<div class=\"metric\"><div class=\"metric-label\">Peer IP</div><div class=\"metric-value mono\">{}</div></div>\n",
                html_escape(ip)
            ));
        }
    }
    body.push_str("</div>\n</div>\n");

    if let Some(t) = tls {
        if let Some(err) = &t.error {
            body.push_str(&format!(
                "<p class=\"alert-bad\"><strong>TLS Scan Error:</strong> {}</p>\n",
                html_escape(err)
            ));
        }
        if let Some(rating) = &t.rating {
            body.push_str("<table class=\"rating-table\"><thead><tr><th>Rating Component</th><th>Raw Score</th><th class=\"num\">Weighted</th></tr></thead><tbody>\n");
            for (label, raw, weighted) in [
                ("Protocol Support", rating.protocol_score, rating.protocol_weighted),
                ("Key Exchange", rating.key_exchange_score, rating.key_exchange_weighted),
                ("Cipher Strength", rating.cipher_strength_score, rating.cipher_strength_weighted),
            ] {
                let pct = raw.min(100);
                body.push_str(&format!(
                    "<tr><td>{}</td><td><div class=\"score-bar-wrap\"><div class=\"score-bar\"><span style=\"width:{}%\"></span></div><span class=\"score-num\">{}</span></div></td><td class=\"num\">{}</td></tr>\n",
                    label, pct, raw, weighted
                ));
            }
            body.push_str("</tbody></table>\n");
            if !rating.grade_cap_reason.is_empty() {
                body.push_str(&format!(
                    "<p class=\"muted cap-note\">Grade Cap Reason: {}</p>\n",
                    html_escape(&rating.grade_cap_reason)
                ));
            }
        }
    }
    if let Some(h) = http {
        if let Some(err) = &h.error {
            body.push_str(&format!(
                "<p class=\"alert-bad\"><strong>HTTP Scan Error:</strong> {}</p>\n",
                html_escape(err)
            ));
        }
    }
    body.push_str("</section>\n");

    if let Some(t) = tls {
        let uncertain = t
            .vulnerabilities
            .iter()
            .filter(|v| !matches!(v.status.as_str(), "vulnerable" | "not_vulnerable"))
            .count();
        body.push_str(&format!("<p class=\"muted\">Verdict coverage: {} potential/inconclusive/not-tested checks. Rating measures protocol/key/cipher policy; it does not establish that all vulnerability checks are safe.</p>", uncertain));
    }
    // HTTP Headers Section
    if let Some(h) = http {
        body.push_str("<section class=\"card\">\n<h2>HTTP Security Headers</h2>\n");
        body.push_str("<table class=\"kv-table\"><tbody>\n");
        body.push_str(&render_kv_row("URL", &h.url));
        body.push_str(&render_kv_row("Final URL", &h.final_url));
        body.push_str(&render_kv_row("Status Code", &h.status_code.to_string()));
        body.push_str(&render_kv_row("HTTP Version", &h.http_version));
        if let Some(ip) = &h.peer_ip {
            body.push_str(&render_kv_row("Peer IP", ip));
        }
        if h.followed_redirects || !h.redirect_chain.is_empty() {
            body.push_str(&render_kv_row(
                "Followed Redirects",
                if h.followed_redirects { "Yes" } else { "No" },
            ));
        }
        if !h.redirect_chain.is_empty() {
            body.push_str(&render_kv_row(
                "Redirect Chain",
                &h.redirect_chain.join(" -> "),
            ));
        }
        body.push_str("</tbody></table>\n");

        if !h.present_headers.is_empty() {
            body.push_str("<h3>Present Security Headers</h3>\n<table class=\"tbl-fixed tbl-present\"><thead><tr><th>Header</th><th>Value</th><th>Description</th></tr></thead><tbody>\n");
            for item in &h.present_headers {
                body.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    html_escape(&item.name),
                    html_escape(&item.value),
                    html_escape(&item.description)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.missing_headers.is_empty() {
            body.push_str("<h3>Missing Security Headers</h3>\n<table class=\"tbl-fixed tbl-missing\"><thead><tr><th>Header</th><th>Status</th><th>Recommendation</th></tr></thead><tbody>\n");
            for item in &h.missing_headers {
                body.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(&item.name),
                    render_badge("Missing", "warning"),
                    html_escape(&item.description)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.warnings.is_empty() {
            body.push_str("<h3>HTTP Warnings</h3>\n<table class=\"tbl-fixed tbl-warn\"><thead><tr><th>Severity</th><th>Header</th><th>Message</th></tr></thead><tbody>\n");
            for w in &h.warnings {
                body.push_str(&format!(
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    render_badge(&w.severity, &w.severity),
                    html_escape(&w.header),
                    html_escape(&w.message)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.cookie_warnings.is_empty() {
            body.push_str("<h3>Cookie Security Warnings</h3>\n<table class=\"tbl-fixed tbl-kv2\"><thead><tr><th>Cookie</th><th>Missing Flags</th></tr></thead><tbody>\n");
            for c in &h.cookie_warnings {
                body.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    html_escape(&c.name),
                    html_escape(&c.missing_flags)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.transport_security.is_empty() {
            body.push_str("<h3>Transport Security</h3>\n<table class=\"check-table\"><thead><tr><th>Check</th><th>Value</th><th>Status</th></tr></thead><tbody>\n");
            for ts in &h.transport_security {
                body.push_str(&format!(
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    html_escape(&ts.label),
                    html_escape(&ts.value),
                    render_badge(&ts.status, &ts.status)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.cors.is_empty() {
            body.push_str("<h3>CORS Headers</h3>\n<table class=\"tbl-fixed tbl-kv2\"><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>\n");
            for c in &h.cors {
                body.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>\n",
                    html_escape(&c.header),
                    html_escape(&c.value)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !h.all_headers.is_empty() {
            body.push_str("<h3>All Response Headers</h3>\n<table class=\"tbl-fixed tbl-kv2\"><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>\n");
            let mut keys: Vec<&String> = h.all_headers.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = h.all_headers.get(k) {
                    body.push_str(&format!(
                        "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>\n",
                        html_escape(k),
                        html_escape(v)
                    ));
                }
            }
            body.push_str("</tbody></table>\n");
        }
        body.push_str("</section>\n");
    }

    // TLS / PQC / X.509 / Vulnerabilities Sections
    if let Some(t) = tls {
        body.push_str(
            "<section class=\"card\">\n<h2>TLS &amp; Post-Quantum Cryptography (PQC)</h2>\n",
        );
        body.push_str("<table class=\"kv-table\"><tbody>\n");
        body.push_str(&render_kv_row("Target", &t.target));
        body.push_str(&render_kv_row(
            "Host / Port",
            &format!("{}:{}", t.host, t.port),
        ));
        body.push_str(&render_kv_row("IP Address", &t.ip_address));
        body.push_str(&render_kv_row(
            "Negotiated Protocol",
            &t.negotiated_protocol,
        ));
        body.push_str(&render_kv_row("Negotiated Cipher", &t.negotiated_cipher));
        body.push_str(&render_kv_row("ALPN", &t.alpn));
        if let Some(kx) = &t.negotiated_kx_group {
            body.push_str(&render_kv_row("Negotiated Key Exchange", kx));
        }
        if let Some(st) = &t.starttls_protocol {
            body.push_str(&render_kv_row("STARTTLS", st));
        }
        if let Some(bits) = t.dhe_bits {
            body.push_str(&render_kv_row("DHE Bits", &bits.to_string()));
        }
        body.push_str("</tbody></table>\n");

        if !t.protocols.is_empty() {
            body.push_str("<h3>TLS Protocols</h3>\n<table class=\"tbl-fixed tbl-proto\"><thead><tr><th>Protocol</th><th>Supported</th><th>Status</th><th>Cipher / Note</th></tr></thead><tbody>\n");
            for p in &t.protocols {
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} {}</td></tr>\n",
                    html_escape(&p.protocol),
                    if p.supported { "Yes" } else { "No" },
                    render_badge(&p.status, &p.status),
                    html_escape(&p.cipher),
                    html_escape(&p.note)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !t.fs_details.is_empty() {
            body.push_str("<h3>PQC &amp; Forward Secrecy Details</h3>\n<table class=\"tbl-fixed tbl-detail4\"><thead><tr><th>Check</th><th>Value</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n");
            for item in &t.fs_details {
                body.push_str(&format!(
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(&item.label),
                    html_escape(&item.value),
                    render_badge(&item.status, &item.status),
                    html_escape(&item.detail)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !t.cipher_checks.is_empty() {
            body.push_str("<h3>Cipher &amp; Configuration Checks</h3>\n<table class=\"tbl-fixed tbl-detail4\"><thead><tr><th>Check</th><th>Value</th><th>Status</th><th>Detail</th></tr></thead><tbody>\n");
            for item in &t.cipher_checks {
                body.push_str(&format!(
                    "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(&item.label),
                    html_escape(&item.value),
                    render_badge(&item.status, &item.status),
                    html_escape(&item.detail)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        if !t.accepted_ciphers.is_empty() {
            body.push_str("<h3>Accepted Cipher Suites</h3>\n<table class=\"tbl-fixed tbl-ciphers\"><thead><tr><th>ID</th><th>Cipher Suite</th><th>Protocols</th><th>KX / Enc</th><th>PFS</th><th>Status</th></tr></thead><tbody>\n");
            for c in &t.accepted_ciphers {
                body.push_str(&format!(
                    "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{} / {} ({} bits)</td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(&c.id_hex),
                    html_escape(&c.name),
                    html_escape(&c.protocols.join(", ")),
                    html_escape(&c.kx),
                    html_escape(&c.enc),
                    c.bits,
                    if c.is_pfs { "Yes" } else { "No" },
                    render_badge(&c.status, &c.status)
                ));
            }
            body.push_str("</tbody></table>\n");
        }

        for (heading, items) in [
            ("Cipher Categories", &t.cipher_categories),
            ("Server Defaults", &t.server_defaults),
            ("HTTP / HSTS Summary", &t.http_summary),
        ] {
            if !items.is_empty() {
                body.push_str(&format!(
                    "<h3>{}</h3>\n<table class=\"check-table\"><thead><tr><th>Check</th><th>Result</th><th>Status</th></tr></thead><tbody>\n",
                    html_escape(heading)
                ));
                for item in items {
                    let value_html = if item.detail.is_empty() {
                        format!("<span class=\"mono\">{}</span>", html_escape(&item.value))
                    } else {
                        format!(
                            "<span class=\"mono\">{}</span><div style=\"margin-top:4px;font-size:0.78rem;color:var(--muted)\">{}</div>",
                            html_escape(&item.value),
                            html_escape(&item.detail)
                        )
                    };
                    body.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                        html_escape(&item.label),
                        value_html,
                        render_badge(&item.status, &item.status)
                    ));
                }
                body.push_str("</tbody></table>\n");
            }
        }

        if !t.client_simulations.is_empty() {
            body.push_str("<h3>Client Model Predictions</h3>\n<table class=\"tbl-fixed tbl-sim\"><thead><tr><th>Client</th><th>Matched</th><th>Predicted Protocol</th><th>Predicted Cipher</th><th>Comparison</th></tr></thead><tbody>\n");
            for sim in &t.client_simulations {
                let matched_badge = if sim.model_matched {
                    render_badge("Modeled Match", "secure")
                } else {
                    render_badge("No Match", "warning")
                };
                let cipher_disp = if !sim.predicted_openssl_cipher.is_empty() {
                    &sim.predicted_openssl_cipher
                } else if !sim.predicted_cipher.is_empty() {
                    &sim.predicted_cipher
                } else {
                    "-"
                };
                let comp_disp = if !sim.comparison_reason.is_empty() {
                    format!("{} ({})", sim.comparison_status, sim.comparison_reason)
                } else if !sim.comparison_status.is_empty() {
                    sim.comparison_status.clone()
                } else {
                    "-".to_string()
                };
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    html_escape(&sim.client),
                    matched_badge,
                    html_escape(if sim.predicted_protocol.is_empty() { "-" } else { &sim.predicted_protocol }),
                    html_escape(cipher_disp),
                    html_escape(&comp_disp)
                ));
            }
            body.push_str("</tbody></table>\n");
        }
        body.push_str("</section>\n");

        // X.509 Certificate & Chain
        let certs: Vec<&crate::tls_scanner::TlsCertDetail> = if !t.certificates.is_empty() {
            t.certificates.iter().collect()
        } else {
            t.certificate.iter().collect()
        };
        let chains: Vec<&[crate::tls_scanner::TlsChainEntry]> = if !t.cert_chains.is_empty() {
            t.cert_chains.iter().map(|c| c.as_slice()).collect()
        } else if !t.cert_chain.is_empty() {
            vec![t.cert_chain.as_slice()]
        } else {
            Vec::new()
        };
        if !certs.is_empty() || !chains.is_empty() {
            body.push_str("<section class=\"card\">\n<h2>X.509 Certificate &amp; Chain</h2>\n");
            for (idx, cert) in certs.iter().enumerate() {
                if certs.len() > 1 {
                    body.push_str(&format!("<h3>Certificate #{}</h3>\n", idx + 1));
                }
                body.push_str("<table class=\"kv-table\"><tbody>\n");
                body.push_str(&render_kv_row("Common Name", &cert.common_name));
                body.push_str(&render_kv_row("Subject", &cert.subject));
                body.push_str(&render_kv_row("Issuer", &cert.issuer));
                body.push_str(&render_kv_row(
                    "Validity",
                    &format!(
                        "{} to {} ({} days remaining{})",
                        cert.not_before,
                        cert.not_after,
                        cert.days_remaining,
                        if cert.expiring_soon { ", expiring soon" } else { "" }
                    ),
                ));
                body.push_str(&render_kv_row(
                    "Key",
                    &format!("{} ({} bits)", cert.key_algorithm, cert.key_bits),
                ));
                body.push_str(&render_kv_row(
                    "Signature Algorithm",
                    &cert.signature_algorithm,
                ));
                body.push_str(&render_kv_row(
                    "SHA-256 Fingerprint",
                    &cert.sha256_fingerprint,
                ));
                body.push_str(&render_kv_row(
                    "Trust / Hostname Match",
                    &format!(
                        "Trusted: {}, Hostname Match: {}, Chain Complete: {}",
                        cert.trusted, cert.hostname_match, cert.chain_complete
                    ),
                ));
                if !cert.ocsp_status.is_empty() {
                    body.push_str(&render_kv_row(
                        "OCSP",
                        &format!("{} (stapling: {})", cert.ocsp_status, cert.ocsp_stapling),
                    ));
                }
                if let Some(crl) = &cert.crl_status {
                    body.push_str(&render_kv_row("CRL Status", crl));
                }
                if !cert.dns_caa.is_empty() {
                    body.push_str(&render_kv_row("DNS CAA", &cert.dns_caa.join(", ")));
                }
                if !cert.sans.is_empty() {
                    body.push_str(&render_kv_row("SANs", &cert.sans.join(", ")));
                }
                body.push_str("</tbody></table>\n");
            }
            for (idx, chain) in chains.iter().enumerate() {
                if chains.len() > 1 {
                    body.push_str(&format!("<h3>Certificate Chain #{}</h3>\n", idx + 1));
                } else {
                    body.push_str("<h3>Certificate Chain</h3>\n");
                }
                body.push_str("<table class=\"tbl-fixed tbl-chain\"><thead><tr><th>#</th><th>Role</th><th>Subject</th><th>Issuer</th><th>Key</th><th>Sig Alg</th><th>Valid Until</th></tr></thead><tbody>\n");
                for entry in *chain {
                    body.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                        entry.index,
                        html_escape(&entry.role),
                        html_escape(&entry.subject),
                        html_escape(&entry.issuer),
                        html_escape(&entry.key_info),
                        html_escape(&entry.sig_alg),
                        html_escape(&entry.valid_until)
                    ));
                }
                body.push_str("</tbody></table>\n");
            }
            body.push_str("</section>\n");
        }

        // Best Practices
        if !t.best_practices.is_empty() {
            body.push_str("<section class=\"card\">\n<h2>TLS Best Practices</h2>\n<table class=\"tbl-fixed tbl-bp\"><thead><tr><th>Title</th><th>Status</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>\n");
            for bp in &t.best_practices {
                let badge = if bp.passed {
                    render_badge("Pass", "secure")
                } else {
                    render_badge(&bp.severity, &bp.severity)
                };
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                    html_escape(&bp.title),
                    badge,
                    html_escape(&bp.finding),
                    html_escape(&bp.remediation)
                ));
            }
            body.push_str("</tbody></table>\n</section>\n");
        }

        // Vulnerabilities
        if !t.vulnerabilities.is_empty() {
            body.push_str("<section class=\"card\">\n<h2>TLS Vulnerabilities</h2>\n<table class=\"tbl-fixed tbl-vuln\"><thead><tr><th>Vulnerability</th><th>Status</th><th>CVE / CWE</th><th>Method</th><th>Summary &amp; Evidence</th></tr></thead><tbody>\n");
            for v in &t.vulnerabilities {
                let status_badge = match v.status.as_str() {
                    "vulnerable" => {
                        render_badge(&format!("Vulnerable ({})", v.severity), &v.severity)
                    }
                    "potentially_vulnerable" => render_badge("Potentially Vulnerable", "warning"),
                    "inconclusive" => render_badge("Inconclusive", "info"),
                    "not_tested" => render_badge("Not Tested", "info"),
                    "not_vulnerable" => render_badge("Not Vulnerable", "secure"),
                    _ => match v.vulnerable {
                        Some(true) => {
                            render_badge(&format!("Vulnerable ({})", v.severity), &v.severity)
                        }
                        Some(false) => render_badge("Not Vulnerable", "secure"),
                        None => render_badge("Inconclusive", "info"),
                    },
                };
                let cve_cwe = match (v.cve.is_empty(), v.cwe.is_empty()) {
                    (false, false) => format!("{} / {}", v.cve, v.cwe),
                    (false, true) => v.cve.clone(),
                    (true, false) => v.cwe.clone(),
                    (true, true) => "-".to_string(),
                };
                let method_disp = if v.method.is_empty() {
                    "-".to_string()
                } else {
                    v.method.clone()
                };
                let summary_and_evidence = if v.evidence.is_empty() {
                    html_escape(&v.summary)
                } else {
                    format!(
                        "{}<div class=\"mono\" style=\"margin-top:4px;font-size:0.78rem;color:var(--muted)\">Evidence: {}</div>",
                        html_escape(&v.summary),
                        html_escape(&v.evidence.join(" | "))
                    )
                };
                body.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>\n",
                    html_escape(&v.name),
                    status_badge,
                    html_escape(&cve_cwe),
                    html_escape(&method_disp),
                    summary_and_evidence
                ));
            }
            body.push_str("</tbody></table>\n</section>\n");
        }
    }

    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n<title>HeaderLens Security Report — {title}</title>\n<style>\n\
        :root {{ --bg: #f3f5f9; --card: #ffffff; --text: #0f172a; --muted: #64748b; --border: #e5e9f0; --accent: #c59b27; --navy: #0b1324; }}\n\
        * {{ box-sizing: border-box; }}\n\
        body {{ font-family: -apple-system, BlinkMacSystemFont, \"SF Pro Display\", \"Segoe UI\", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 32px 24px; line-height: 1.55; -webkit-font-smoothing: antialiased; }}\n\
        .container {{ max-width: 1100px; margin: 0 auto; }}\n\
        header.report-hero {{ background: linear-gradient(135deg, #0b1120 0%, #111c33 58%, #182746 100%); color: #f8fafc; border-radius: 16px; padding: 24px 28px; margin-bottom: 20px; border: 1px solid rgba(197, 155, 39, 0.35); box-shadow: 0 18px 36px -18px rgba(11, 17, 32, 0.55); display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }}\n\
        .hero-eyebrow {{ font-size: 0.7rem; font-weight: 700; letter-spacing: 0.16em; text-transform: uppercase; color: #e2c15a; margin-bottom: 4px; }}\n\
        h1 {{ margin: 0; font-size: 1.65rem; font-weight: 700; letter-spacing: -0.02em; color: #ffffff; }}\n\
        .hero-meta {{ font-size: 0.78rem; color: #cbd5e1; background: rgba(255, 255, 255, 0.08); border: 1px solid rgba(255, 255, 255, 0.14); padding: 6px 12px; border-radius: 9999px; font-variant-numeric: tabular-nums; }}\n\
        h2 {{ margin: 0 0 14px 0; font-size: 1.12rem; font-weight: 700; letter-spacing: -0.01em; color: var(--navy); border-left: 3px solid var(--accent); padding-left: 10px; }}\n\
        .section-head {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 16px; }}\n\
        .section-head h2 {{ margin: 0; }}\n\
        .section-kicker {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); font-weight: 600; }}\n\
        h3 {{ margin: 18px 0 8px 0; font-size: 0.92rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}\n\
        .muted {{ color: var(--muted); font-size: 0.85rem; }}\n\
        .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.86em; overflow-wrap: anywhere; word-break: break-word; }}\n\
        .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 22px 26px; margin-bottom: 18px; box-shadow: 0 10px 28px -16px rgba(15, 23, 42, 0.12), 0 1px 2px rgba(15, 23, 42, 0.04); break-inside: avoid; overflow-x: auto; }}\n\
        .exec-card {{ border-top: 3px solid var(--accent); }}\n\
        .target-bar {{ display: flex; align-items: center; gap: 12px; background: #f8fafc; border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; margin-bottom: 16px; }}\n\
        .target-pill {{ font-size: 0.68rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.12em; color: #927116; background: #fef9e7; border: 1px solid #f3e1a0; padding: 3px 9px; border-radius: 9999px; flex-shrink: 0; }}\n\
        .target-url {{ font-size: 0.94rem; font-weight: 600; color: var(--navy); }}\n\
        .exec-hero {{ display: flex; gap: 14px; align-items: stretch; margin-bottom: 16px; flex-wrap: wrap; }}\n\
        .score-crest {{ display: flex; align-items: center; gap: 14px; background: linear-gradient(145deg, #0f172a 0%, #1e293b 100%); color: #ffffff; border-radius: 12px; padding: 14px 20px; min-width: 215px; border: 1px solid rgba(197, 155, 39, 0.35); }}\n\
        .grade-orb {{ width: 50px; height: 50px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 1.25rem; font-weight: 800; letter-spacing: -0.02em; flex-shrink: 0; box-shadow: 0 0 0 3px rgba(255, 255, 255, 0.14); }}\n\
        .score-crest .metric-label {{ color: #cbd5e1; font-size: 0.68rem; letter-spacing: 0.1em; }}\n\
        .score-big {{ font-size: 1.65rem; font-weight: 800; letter-spacing: -0.02em; line-height: 1.15; font-variant-numeric: tabular-nums; }}\n\
        .score-denom {{ font-size: 0.85rem; font-weight: 500; color: #94a3b8; margin-left: 2px; }}\n\
        .kpi-strip {{ flex: 1; display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }}\n\
        .metric {{ background: linear-gradient(180deg, #ffffff 0%, #f8fafc 100%); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; display: flex; flex-direction: column; justify-content: center; }}\n\
        .metric-label {{ font-size: 0.7rem; font-weight: 700; text-transform: uppercase; color: var(--muted); letter-spacing: 0.08em; }}\n\
        .metric-value {{ font-size: 1.08rem; font-weight: 700; color: var(--navy); margin-top: 4px; }}\n\
        .kpi-sm {{ font-size: 0.82rem; line-height: 1.35; }}\n\
        .score-bar-wrap {{ display: flex; align-items: center; gap: 10px; }}\n\
        .score-bar {{ flex: 1; max-width: 180px; height: 7px; background: #e2e8f0; border-radius: 9999px; overflow: hidden; }}\n\
        .score-bar > span {{ display: block; height: 100%; background: linear-gradient(90deg, #0f766e, #10b981); border-radius: 9999px; }}\n\
        .score-num {{ font-weight: 600; font-variant-numeric: tabular-nums; min-width: 24px; }}\n\
        .num {{ text-align: right; font-variant-numeric: tabular-nums; }}\n\
        .cap-note {{ margin-top: 10px; }}\n\
        table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.875rem; font-variant-numeric: tabular-nums; }}\n\
        th, td {{ text-align: left; padding: 9px 12px; border-bottom: 1px solid var(--border); vertical-align: top; overflow-wrap: anywhere; word-break: break-word; }}\n\
        thead th {{ background: #f8fafc; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; color: var(--muted); }}\n\
        tbody tr:hover {{ background: #f8fafc; }}\n\
        .kv-table {{ table-layout: fixed; }}\n\
        .kv-table th {{ width: 220px; color: var(--muted); font-weight: 600; }}\n\
        .check-table {{ table-layout: fixed; }}\n\
        .check-table th:first-child, .check-table td:first-child {{ width: 24%; font-weight: 600; color: var(--navy); }}\n\
        .check-table th:last-child, .check-table td:last-child {{ width: 120px; text-align: right; }}\n\
        .tbl-fixed {{ table-layout: fixed; }}\n\
        .tbl-kv2 th:first-child, .tbl-kv2 td:first-child {{ width: 28%; font-weight: 600; }}\n\
        .tbl-present th:nth-child(1) {{ width: 22%; }} .tbl-present th:nth-child(2) {{ width: 42%; }}\n\
        .tbl-missing th:nth-child(1) {{ width: 24%; }} .tbl-missing th:nth-child(2) {{ width: 110px; }}\n\
        .tbl-warn th:nth-child(1) {{ width: 105px; }} .tbl-warn th:nth-child(2) {{ width: 22%; }}\n\
        .tbl-proto th:nth-child(1) {{ width: 16%; }} .tbl-proto th:nth-child(2) {{ width: 95px; }} .tbl-proto th:nth-child(3) {{ width: 115px; }}\n\
        .tbl-detail4 th:nth-child(1) {{ width: 22%; }} .tbl-detail4 th:nth-child(2) {{ width: 26%; }} .tbl-detail4 th:nth-child(3) {{ width: 115px; }}\n\
        .tbl-ciphers th:nth-child(1) {{ width: 76px; }} .tbl-ciphers th:nth-child(2) {{ width: 28%; }} .tbl-ciphers th:nth-child(3) {{ width: 16%; }} .tbl-ciphers th:nth-child(4) {{ width: 22%; }} .tbl-ciphers th:nth-child(5) {{ width: 60px; }} .tbl-ciphers th:nth-child(6) {{ width: 110px; }}\n\
        .tbl-sim th:nth-child(1) {{ width: 20%; }} .tbl-sim th:nth-child(2) {{ width: 135px; }} .tbl-sim th:nth-child(3) {{ width: 14%; }} .tbl-sim th:nth-child(4) {{ width: 26%; }}\n\
        .tbl-chain th:nth-child(1) {{ width: 40px; }} .tbl-chain th:nth-child(2) {{ width: 105px; }} .tbl-chain th:nth-child(3) {{ width: 22%; }} .tbl-chain th:nth-child(4) {{ width: 22%; }} .tbl-chain th:nth-child(5) {{ width: 12%; }} .tbl-chain th:nth-child(6) {{ width: 12%; }}\n\
        .tbl-bp th:nth-child(1) {{ width: 22%; }} .tbl-bp th:nth-child(2) {{ width: 105px; }} .tbl-bp th:nth-child(3) {{ width: 32%; }}\n\
        .tbl-vuln th:nth-child(1) {{ width: 18%; }} .tbl-vuln th:nth-child(2) {{ width: 145px; }} .tbl-vuln th:nth-child(3) {{ width: 14%; }} .tbl-vuln th:nth-child(4) {{ width: 13%; }}\n\
        .badge {{ display: inline-block; white-space: nowrap; padding: 3px 10px; border-radius: 9999px; font-size: 0.74rem; font-weight: 700; border: 1px solid transparent; }}\n\
        .badge-ok {{ background: #dcfce7; color: #166534; border-color: #bbf7d0; }}\n\
        .badge-warn {{ background: #fef9c3; color: #854d0e; border-color: #fde68a; }}\n\
        .badge-bad {{ background: #fee2e2; color: #991b1b; border-color: #fecaca; }}\n\
        .badge-info {{ background: #e0f2fe; color: #075985; border-color: #bae6fd; }}\n\
        .alert-bad {{ background: #fee2e2; color: #991b1b; padding: 10px 12px; border-radius: 8px; border: 1px solid #fecaca; }}\n\
        @media print {{\n\
            body {{ background: #ffffff; padding: 0; }}\n\
            header.report-hero {{ background: #0f172a; box-shadow: none; }}\n\
            .card {{ border: 1px solid #cbd5e1; box-shadow: none; break-inside: avoid; }}\n\
            table {{ page-break-inside: auto; }}\n\
            tr {{ page-break-inside: avoid; }}\n\
        }}\n\
        </style>\n</head>\n<body>\n<div class=\"container\">\n\
        <header class=\"report-hero\">\n<div><div class=\"hero-eyebrow\">HeaderLens Security Assessment</div><h1>Security Posture Report</h1></div>\n<div class=\"hero-meta\">Generated: {generated_at}</div>\n</header>\n\
        {body}\n</div>\n</body>\n</html>\n",
        title = html_escape(target_label),
        generated_at = html_escape(&generated_at),
        body = body
    )
}

fn severity_to_sarif_level(severity: &str) -> &'static str {
    match severity.to_ascii_lowercase().as_str() {
        "critical" | "high" | "insecure" | "error" => "error",
        "warning" | "warn" | "medium" => "warning",
        _ => "note",
    }
}

/// Generate a SARIF v2.1.0 JSON report from HTTP and/or TLS scan results.
pub fn generate_sarif_report(http: Option<&ScanResult>, tls: Option<&TlsScanResult>) -> String {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    if let Some(h) = http {
        let uri = if !h.final_url.is_empty() {
            h.final_url.clone()
        } else {
            h.url.clone()
        };

        for missing in &h.missing_headers {
            let rule_id = format!(
                "HL-HTTP-MISSING-{}",
                missing.name.to_ascii_uppercase().replace(' ', "-")
            );
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": format!("MissingSecurityHeader:{}", missing.name),
                    "shortDescription": { "text": format!("Missing security header: {}", missing.name) },
                    "fullDescription": { "text": missing.description },
                    "defaultConfiguration": { "level": "warning" }
                })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": { "text": format!("Missing HTTP security header '{}': {}", missing.name, missing.description) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }

        for w in &h.warnings {
            let rule_id = format!(
                "HL-HTTP-WARN-{}",
                w.header.to_ascii_uppercase().replace(' ', "-")
            );
            let level = severity_to_sarif_level(&w.severity);
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": format!("HttpHeaderWarning:{}", w.header),
                    "shortDescription": { "text": format!("HTTP header warning on {}", w.header) },
                    "defaultConfiguration": { "level": level }
                })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": format!("[{}] {}: {}", w.severity, w.header, w.message) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }

        for c in &h.cookie_warnings {
            let rule_id = "HL-HTTP-COOKIE-FLAGS".to_string();
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": "InsecureCookieFlags",
                    "shortDescription": { "text": "Cookie missing recommended security flags" },
                    "defaultConfiguration": { "level": "warning" }
                })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": "warning",
                "message": { "text": format!("Cookie '{}' is missing flags: {}", c.name, c.missing_flags) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }
    }

    if let Some(t) = tls {
        let uri = if !t.target.is_empty() {
            t.target.clone()
        } else {
            format!("{}:{}", t.host, t.port)
        };

        for bp in &t.best_practices {
            if bp.passed {
                continue;
            }
            let rule_id = format!("HL-TLS-BP-{}", bp.id.to_ascii_uppercase());
            let level = severity_to_sarif_level(&bp.severity);
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": bp.title,
                    "shortDescription": { "text": bp.title },
                    "fullDescription": { "text": bp.description },
                    "help": { "text": bp.remediation },
                    "defaultConfiguration": { "level": level }
                })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": format!("{}: {} (Remediation: {})", bp.title, bp.finding, bp.remediation) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }

        for v in &t.vulnerabilities {
            if v.vulnerable != Some(true) {
                continue;
            }
            let rule_id = format!("HL-TLS-VULN-{}", v.id.to_ascii_uppercase());
            let level = severity_to_sarif_level(&v.severity);
            let mut tags = Vec::new();
            if !v.cve.is_empty() {
                tags.push(v.cve.clone());
            }
            if !v.cwe.is_empty() {
                tags.push(v.cwe.clone());
            }
            rules.entry(rule_id.clone()).or_insert_with(|| {
                json!({
                    "id": rule_id,
                    "name": v.name,
                    "shortDescription": { "text": v.name },
                    "fullDescription": { "text": v.description },
                    "properties": {
                        "cve": v.cve,
                        "cwe": v.cwe,
                        "tags": tags
                    },
                    "defaultConfiguration": { "level": level }
                })
            });
            results.push(json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": format!("{} ({} {}): {}", v.name, v.cve, v.cwe, v.summary).trim().to_string() },
                "properties": {
                    "cve": v.cve,
                    "cwe": v.cwe
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }]
            }));
        }
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "properties": {"tls_schema_version": tls.map(|t| t.schema_version), "tls_verdicts": tls.map(|t| &t.vulnerabilities), "rating_scope": "protocol/key/cipher compatibility; unknown verdicts are not safe"},
            "tool": {
                "driver": {
                    "name": "HeaderLens",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/nonbytes/headerlens",
                    "rules": rules.into_values().collect::<Vec<Value>>()
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{HeaderEntry, Warning};
    use crate::tls_scanner::{TlsBestPracticeItem, TlsHstsInfo, TlsVulnItem};
    use std::collections::HashMap;

    fn sample_http() -> ScanResult {
        ScanResult {
            url: "https://example.com/<script>alert(1)</script>".to_string(),
            final_url: "https://example.com/".to_string(),
            peer_ip: None,
            status_code: 200,
            http_version: "HTTP/2".to_string(),
            followed_redirects: false,
            redirect_chain: Vec::new(),
            transport_security: vec![],
            cors: vec![],
            cookie_warnings: vec![],
            present_headers: vec![HeaderEntry {
                name: "x-content-type-options".to_string(),
                value: "nosniff".to_string(),
                description: "Prevents MIME sniffing".to_string(),
            }],
            missing_headers: vec![HeaderEntry {
                name: "content-security-policy".to_string(),
                value: String::new(),
                description: "Mitigates XSS & injection".to_string(),
            }],
            warnings: vec![Warning {
                header: "server".to_string(),
                message: "Server banner exposes <b>version</b>".to_string(),
                severity: "warning".to_string(),
            }],
            all_headers: HashMap::new(),
            error: None,
        }
    }

    fn sample_tls() -> TlsScanResult {
        TlsScanResult {
            schema_version: 2,
            session_id_probe: Default::default(),
            signature_probes: Vec::new(),
            cipher_inventory_probes: Vec::new(),
            target: "example.com:443".to_string(),
            host: "example.com".to_string(),
            port: 443,
            ip_address: "93.184.216.34".to_string(),
            score: 80,
            grade: "B".to_string(),
            negotiated_protocol: "TLS 1.3".to_string(),
            negotiated_cipher: "TLS_AES_256_GCM_SHA384".to_string(),
            alpn: "h2".to_string(),
            dhe_bits: None,
            negotiated_kx_group: Some("X25519MLKEM768".to_string()),
            starttls_protocol: None,
            hsts: TlsHstsInfo::default(),
            rating: None,
            best_practices: vec![TlsBestPracticeItem {
                id: "ocsp_stapling".to_string(),
                title: "OCSP Stapling".to_string(),
                passed: false,
                severity: "warning".to_string(),
                finding: "OCSP stapling not enabled".to_string(),
                evidence: vec![],
                description: "Stapling improves revocation privacy and latency".to_string(),
                remediation: "Enable ssl_stapling on server".to_string(),
            }],
            protocols: vec![],
            cipher_categories: vec![],
            cipher_checks: vec![],
            fs_details: vec![],
            server_defaults: vec![],
            http_summary: vec![],
            accepted_ciphers: vec![],
            vulnerabilities: vec![TlsVulnItem {
                id: "heartbleed".to_string(),
                name: "Heartbleed".to_string(),
                vulnerable: Some(true),
                status: "vulnerable".to_string(),
                severity: "critical".to_string(),
                summary: "TLS heartbeat memory disclosure".to_string(),
                description: "OpenSSL TLS heartbeat extension over-read".to_string(),
                cve: "CVE-2014-0160".to_string(),
                cwe: "CWE-126".to_string(),
                evidence: vec!["Heartbeat extension responded with over-read".to_string()],
                method: "active_probe".to_string(),
                scope: String::new(),
                probe_outcome: String::new(),
                probe_error: None,
            }],
            client_simulations: vec![],
            certificate: None,
            cert_chain: vec![],
            certificates: vec![],
            cert_chains: vec![],
            raw_summary: String::new(),
            error: None,
        }
    }

    #[test]
    fn html_escaping_is_strict() {
        let escaped = html_escape(r#"<script>alert("xss" & 'test')</script>"#);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;test&#x27;)&lt;/script&gt;"
        );

        let html = generate_html_report(Some(&sample_http()), Some(&sample_tls()));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("@media print"));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://cdn"));
    }

    #[test]
    fn sarif_report_is_valid_v210() {
        let sarif_str = generate_sarif_report(Some(&sample_http()), Some(&sample_tls()));
        let parsed: Value = serde_json::from_str(&sarif_str).expect("SARIF must be valid JSON");

        assert_eq!(parsed["version"], "2.1.0");
        assert!(parsed["$schema"].as_str().unwrap().contains("sarif-2.1.0"));
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "HeaderLens");

        let results = parsed["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);

        let vuln_res = results
            .iter()
            .find(|r| r["ruleId"] == "HL-TLS-VULN-HEARTBLEED")
            .expect("Expected Heartbleed vulnerability result");
        assert_eq!(vuln_res["level"], "error");
        assert_eq!(vuln_res["properties"]["cve"], "CVE-2014-0160");
        assert_eq!(vuln_res["properties"]["cwe"], "CWE-126");
    }

    #[test]
    fn unknown_verdict_export_keeps_null_and_coverage() {
        for status in ["potentially_vulnerable", "inconclusive", "not_tested"] {
            let mut report = sample_tls();
            let v = &mut report.vulnerabilities[0];
            v.status = status.into();
            v.vulnerable = None;
            v.severity = "info".into();
            v.summary = "Unverified probe".into();
            let json = serde_json::to_value(&report).unwrap();
            assert_eq!(json["schema_version"], 2);
            assert!(json["vulnerabilities"][0]["vulnerable"].is_null());
            let markdown = crate::tls_scanner::generate_tls_markdown_report(&report);
            assert!(markdown.contains(&format!("[{}] Unverified probe", status)));
            let html = generate_html_report(None, Some(&report));
            assert!(html.contains("1 potential/inconclusive/not-tested checks"));
            let sarif: Value =
                serde_json::from_str(&generate_sarif_report(None, Some(&report))).unwrap();
            assert_eq!(
                sarif["runs"][0]["properties"]["tls_verdicts"][0]["status"],
                status
            );
            assert!(sarif["runs"][0]["properties"]["tls_verdicts"][0]["vulnerable"].is_null());
            assert!(!sarif["runs"][0]["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["ruleId"] == "HL-TLS-VULN-HEARTBLEED"));
        }
    }

    #[test]
    fn cli_arg_parsing_works_and_validates() {
        let args = parse_cli_args([
            "--target",
            "https://example.com",
            "--tls",
            "--starttls",
            "smtp",
            "--pqc-mode",
            "pqc_only",
            "--format",
            "sarif",
            "--min-score",
            "85",
        ])
        .expect("Valid args should parse");

        assert_eq!(args.target, "https://example.com");
        assert!(args.tls);
        assert_eq!(args.starttls.as_deref(), Some("smtp"));
        assert_eq!(args.pqc_mode, "pqc_only");
        assert_eq!(args.format, OutputFormat::Sarif);
        assert_eq!(args.min_score, Some(85));
        assert!(!args.help);

        assert!(parse_cli_args(["--help"]).unwrap().help);
        assert!(parse_cli_args(["--tls"]).is_err());
        assert!(parse_cli_args(["--target", "example.com", "--min-score", "101"]).is_err());
        assert!(parse_cli_args(["--target", "example.com", "--pqc-mode", "bad"]).is_err());
        assert!(parse_cli_args(["--target", "example.com", "--format", "xml"]).is_err());
    }

    #[test]
    fn html_report_includes_extended_http_and_tls_fields() {
        let mut http = sample_http();
        http.peer_ip = Some("93.184.216.34".into());
        http.followed_redirects = true;
        http.redirect_chain = vec!["http://example.com".into(), "https://example.com/".into()];
        http.transport_security.push(crate::scanner::TransportInfo {
            label: "HTTPS".into(),
            value: "TLS 1.3".into(),
            status: "secure".into(),
        });
        http.cors.push(crate::scanner::CorsInfo {
            header: "access-control-allow-origin".into(),
            value: "https://example.com".into(),
        });

        let mut tls = sample_tls();
        tls.cipher_categories.push(crate::tls_scanner::TlsCheckItem {
            label: "AEAD Ciphers".into(),
            value: "Supported".into(),
            status: "secure".into(),
            detail: "AES-GCM and ChaCha20-Poly1305".into(),
        });
        tls.server_defaults.push(crate::tls_scanner::TlsCheckItem {
            label: "TLS Extensions".into(),
            value: "SNI, ALPN".into(),
            status: "info".into(),
            detail: String::new(),
        });
        tls.http_summary.push(crate::tls_scanner::TlsCheckItem {
            label: "HSTS".into(),
            value: "max-age=31536000".into(),
            status: "secure".into(),
            detail: String::new(),
        });
        tls.client_simulations
            .push(crate::tls_scanner::TlsClientSimItem {
                result_type: "model_prediction".into(),
                comparison_status: "not_comparable".into(),
                comparison_reason: "modeled only".into(),
                profile_version: "1".into(),
                offered_ciphers: vec![],
                offered_protocols: vec![],
                id: "chrome_latest".into(),
                client: "Chrome 130".into(),
                connected: false,
                model_matched: true,
                predicted_protocol: "TLSv1.3".into(),
                predicted_cipher: "TLS_AES_256_GCM_SHA384".into(),
                predicted_openssl_cipher: "TLS_AES_256_GCM_SHA384".into(),
                protocol: "TLSv1.3".into(),
                cipher: "TLS_AES_256_GCM_SHA384".into(),
                openssl_cipher: "TLS_AES_256_GCM_SHA384".into(),
                status: "secure".into(),
            });
        tls.vulnerabilities[0].method = "active_probe".into();
        tls.vulnerabilities[0].evidence = vec!["Server responded with heartbeat alert".into()];

        let html = generate_html_report(Some(&http), Some(&tls));
        assert!(html.contains("93.184.216.34"));
        assert!(html.contains("Redirect Chain"));
        assert!(html.contains("Transport Security"));
        assert!(html.contains("CORS Headers"));
        assert!(html.contains("Cipher Categories"));
        assert!(html.contains("Server Defaults"));
        assert!(html.contains("HTTP / HSTS Summary"));
        assert!(html.contains("Client Model Predictions"));
        assert!(html.contains("Chrome 130"));
        assert!(html.contains("active_probe"));
        assert!(html.contains("Server responded with heartbeat alert"));
    }
}
