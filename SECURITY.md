# Security Policy

## Supported Versions

Only the latest minor release series of **HeaderLens** actively receives security updates and dependency patches.

| Version | Supported          |
| ------- | ------------------ |
| 1.3.x   | :white_check_mark: |
| < 1.3.0 | :x:                |

**Supported platform:** macOS on Apple Silicon (arm64) only. Windows, Linux and macOS Intel builds are not produced.

---

## Security Architecture & Privacy Guarantees

HeaderLens is designed as a security auditing tool and treats untrusted network responses (HTTP headers, redirect chains, TLS handshakes, and X.509 certificates) as adversarial input:

- **100% Local Execution & Zero Telemetry:** HeaderLens runs entirely on your local machine. Network connections are opened **only** to the target hosts/URLs you explicitly scan. No URLs, custom request headers (`Authorization`, `Cookie`), certificates, or analytics are ever sent to third-party servers.
- **Pure-Rust Networking (No Shell Subprocesses):** Both the HTTP security header analyzer (`reqwest` + `rustls`) and the built-in `testssl`-style TLS/SSL & X.509 scanner (`tokio-rustls`, `webpki-roots`, `x509-parser`, and wire-level TLS probes) are implemented in memory-safe Rust. HeaderLens never spawns `bash`, `cmd.exe`, `openssl`, or external CLI processes, eliminating OS command-injection vectors on the supported platform (macOS arm64).
- **Adversarial Response Hardening:** Untrusted server banners, header values, CSP policies, and X.509 certificate strings (`Subject`, `Issuer`, `SANs`) are strictly HTML-escaped and tokenized in a single pass before rendering in the offline WebView UI, with zero external CDN scripts or runtime dependencies.
- **Local Scan History Control:** Scan history is stored locally inside your OS user application data directory and can be deleted individually or cleared at any time from the **History** tab.

---

## Reporting a Vulnerability

If you discover a security vulnerability in HeaderLens (for example: XSS via a crafted HTTP header or X.509 certificate field, SSRF/redirect handling bypass, memory exhaustion on malformed TLS records, or Tauri IPC privilege escalation), **please do not open a public GitHub issue**.

Instead, please report it privately through **GitHub Private Vulnerability Reporting**:

- **Report URL:** [https://github.com/NonBytes/HeaderLens/security/advisories/new](https://github.com/NonBytes/HeaderLens/security/advisories/new)

### What to Include
1. **Affected Version & OS** (e.g., `v1.3.7` on macOS 15 arm64)
2. **Component** (e.g., `scanner.rs`, `tls_scanner.rs`, `app.js` UI renderer, Tauri IPC)
3. **Reproduction Steps / Proof of Concept** (such as a raw `.headers` file, mock TLS server snippet, or crafted certificate)
4. **Potential Impact**

### Response Timeline
- **Initial Acknowledgment:** Within **72 hours**
- **Triage & Severity Assessment:** Within **7 days**
- **Remediation & Coordinated Disclosure:** A patch release will be prepared and published prior to public advisory disclosure, with full credit to the reporter (unless anonymity is requested).

---

## Responsible & Authorized Testing

HeaderLens performs active HTTP requests and TLS/SSL cipher & protocol handshake probes against specified targets. Only scan systems, domains, and endpoints that you own or have explicit permission to audit.
