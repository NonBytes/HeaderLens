<p align="center">
  <img src="assets/icon.png" width="96" alt="HeaderLens Icon" />
</p>

<h1 align="center">HeaderLens</h1>

<p align="center">
  A sleek, lightweight, cross-platform desktop application for analyzing, auditing, and comparing <strong>HTTP security headers</strong> and <strong>TLS / SSL configurations</strong>.<br />
  Built with <strong>Tauri v2</strong> &amp; pure <strong>Rust</strong> on the backend and a zero-dependency <strong>HTML5 / CSS3 / JavaScript</strong> frontend.
</p>

<p align="center">
  <img src="assets/screenshot.png" alt="HeaderLens scanning https://google.com" width="100%" />
</p>

---

## Features

- **Single & Dual-Protocol URL Scan (+ Optional Combined TLS/SSL Audit)** — Enter a full URL (e.g., `https://google.com`) for a single deep inspection, or enter a bare domain (e.g., `google.com`) to automatically scan and compare **Plain HTTP vs. Encrypted HTTPS** side-by-side. Check **Scan TLS / SSL** to run a full TLS & certificate audit in parallel on the same screen.
- **Native Cross-Platform TLS / SSL Scanner (`testssl` Engine)** — 100% pure-Rust TLS & X.509 auditor with full `testssl.sh` parity (zero `bash` or `openssl` dependencies — runs standalone on macOS, Windows, and Linux). Enumerates accepted cipher suites (including **SSLv2 cipher enumeration**), flags **`WEAK CIPHER`** and **`WEAK ALGORITHM`** (`CBC`, `HMAC-SHA1`, `Static RSA`, `DHE < 2048-bit`, `3DES`, `RC4`, `SSLv2/v3`, `TLS 1.0/1.1`), runs **35 client handshake simulations** (browsers, mobile, Java, Go, OpenSSL/LibreSSL, mail clients), supports **STARTTLS across 12 protocols** (`SMTP`, `IMAP`, `POP3`, `FTP`, `LDAP`, `MySQL`, `PostgreSQL`, `XMPP`, `NNTP`, `LMTP`, `IRC`, `Sieve`), extracts **TLS 1.2 & TLS 1.3 `NewSessionTicket` lifetimes** and **TLS 1.3 0-RTT (`early_data`)** replay surfaces, checks **HSTS**, **OCSP stapling**, **live OCSP revocation**, **CRL revocation checks** (DER/PEM), and **DNS `HTTPS` (`TYPE 65`) / ECH** records, evaluates `LUCKY13` with **`Encrypt-then-MAC` (`RFC 7366`)** mitigation awareness, validates X.509 chains (Self-Signed, Untrusted CA, Incomplete Chain, `> 398 days` validity, Expiry, strict `SAN` vs `FQDN`), and grades endpoints from `A+` to `F`.
- **Pure-Rust Post-Quantum Cryptography (PQC) Engine** — Performs real TLS 1.3 handshakes with pure-Rust `rustls` key-exchange groups (**`X25519MLKEM768`**, **`SecP256r1MLKEM768`**, **`SecP384r1MLKEM1024`**, and pure **`MLKEM768` / `MLKEM1024`**) selectable via the **KX Mode** UI (`Auto`, `PQC Only`, `Classical Only`). Probes hybrid KEMs (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`, `P256Kyber768Draft00`), standalone FIPS 203 **Pure ML-KEM** groups (`MLKEM512`, `MLKEM768`, `MLKEM1024`), **ML-DSA** (`mldsa44`, `mldsa65`, `mldsa87`) and all **12 FIPS 205 `SLH-DSA`** variants (`0x0911`–`0x091c`) signature algorithms, and **FN-DSA / FALCON** (`FALCON-512`, `FALCON-1024`) certificate OID detection across **1-RTT** full `KeyShare` and **HelloRetryRequest (HRR)** paths, including middlebox / large `ClientHello` tolerance detection, a **PQC Readiness Assessment**, and a dedicated **Post-Quantum Cryptography (PQC)** results section.
- **Interactive Block UI & Universal Inspector** — Every response header, directive, TLS check, cipher suite, X.509 attribute, cookie flag, warning, and missing header is rendered as color-coded block chips. Click any item to open an interactive breakdown with remediation guidance and one-click copy.
- **Raw HTTP Syntax View** — Toggle `All Response Headers` between structured Block Chips and a syntax-highlighted raw HTTP response viewer with status-code coloring and one-click copy.
- **Batch Domain & URL Scan** — Load target lists from `.txt` or `.csv` files (via file picker or drag-and-drop) or paste multiple targets. Bare domains automatically run dual `HTTP vs HTTPS` comparisons with live progress tracking and `Expand All` controls. Enable **Scan TLS / SSL** to include a TLS audit per target.
- **Offline File Import** — Analyze raw HTTP responses or import testssl.sh reports in JSON, CSV, HTML, LOG, and TXT, with grouped findings, original severity, inspection, export, and History.
- **4 Side-by-Side Comparison Modes** — Compare header postures with an aligned `VS` scoreboard and live per-side `HTTP | HTTPS` protocol switcher tabs:
  - **URL vs. URL** (independent custom headers, HTTP/HTTPS protocol tabs, and optional TLS / SSL comparison)
  - **URL vs. File / Raw**
  - **URL vs. Scan History**
  - **History vs. History**
- **Grouped Scan History** — Persistent local HTTP, TLS, Compare, and imported report history grouped by target URL with search filtering, multi-version timeline switching, and per-entry export.
- **Export Reports** — Export single, dual-protocol, batch, comparison, or historical reports to **JSON** or **Markdown**.
- **System-Aware Dark & Light Themes** — Automatically follows OS color scheme with instant manual theme override.

---

## Security Inspections

HeaderLens evaluates responses across five core areas:

1. **Transport Security** — HTTPS enforcement, TLS certificate validation, HTTP-to-HTTPS redirect verification, and `Strict-Transport-Security` (`max-age`, `includeSubDomains`, `preload`).
2. **Security Headers (11 Checks)** — `Strict-Transport-Security`, `Content-Security-Policy` (including directive-by-directive parsing and `frame-ancestors`), `X-Frame-Options` (`DENY` / `SAMEORIGIN`), `X-Content-Type-Options` (`nosniff`), `Referrer-Policy`, `Permissions-Policy`, `Cache-Control` (`no-store`), `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`, and `X-XSS-Protection`.
3. **CORS Configuration** — Detects wildcard `*` origins, exploitable `null` origins, missing `Vary: Origin`, and critical `Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true` misconfigurations.
4. **Cookie Hardening** — Audits `Set-Cookie` headers for missing `Secure`, `HttpOnly`, and `SameSite=Lax/Strict` attributes.
5. **Information Leaks** — Flags verbose server and infrastructure banners (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, `X-Runtime`, `Via`, `X-Cache`, `CF-Ray`, `Server-Timing`).
6. **TLS / SSL, STARTTLS, PQC & X.509 Best Practices** — Audits HSTS enforcement, OCSP stapling, live OCSP & CRL (DER/PEM) certificate revocation, DNS `HTTPS` (`TYPE 65`) & ECH records, TLS 1.2 & TLS 1.3 `NewSessionTicket` lifetimes, TLS 1.3 0-RTT (`early_data`) replay surface, deprecated protocols (`< TLS 1.2`) with SSLv2 cipher enumeration, full cipher suite enumeration, `CBC` block mode, `HMAC-SHA1 / MD5` MACs, `DHE < 2048-bit` prime modulus (`Logjam`), `POODLE`, `DROWN`, `CRIME`, `SWEET32`, `LUCKY13` (`Encrypt-then-MAC` / `RFC 7366` mitigation awareness), `RC4`, `RFC 5746` Secure Renegotiation, 35 client handshake simulations, STARTTLS upgrades (`SMTP`, `IMAP`, `POP3`, `FTP`, `LDAP`, `MySQL`, `PostgreSQL`, `XMPP`, `NNTP`, `LMTP`, `IRC`, `Sieve`), Post-Quantum hybrid (including `P256Kyber768Draft00`) & pure ML-KEM key exchange (`1-RTT`, `HRR`, middlebox tolerance, and `Auto` / `PQC Only` / `Classical Only` KX modes), ML-DSA & all 12 FIPS 205 `SLH-DSA` (`0x0911`–`0x091c`) signature probes, **FN-DSA / FALCON** (`FALCON-512`, `FALCON-1024`) certificate OID detection, and **PQC Readiness Assessment** in a dedicated **Post-Quantum Cryptography (PQC)** results section, Self-Signed / Untrusted CAs, Chain of Trust completeness, `> 398-day` certificate lifespans, non-PFS `Static RSA`, certificate expiration, and strict `SAN` vs `FQDN` verification.

---

## Tech Stack

- **Backend:** [Rust](https://www.rust-lang.org/), [Tauri v2](https://v2.tauri.app/), `reqwest` (`rustls-tls`), `tokio-rustls`, `rustls`, `ring`, `ml-kem`, `webpki-roots`, `x509-parser`, `tokio`, `serde` / `serde_json`
- **Frontend:** Vanilla HTML5, CSS3, and ES6+ JavaScript (100% offline, zero external runtime dependencies)
- **CI/CD:** GitHub Actions cross-platform release workflow producing `.dmg` (macOS arm64 & x64), `.deb` / `.AppImage` (Linux), and `.msi` / `.exe` (Windows)

---

## Getting Started

### Prerequisites

- **Rust** (stable toolchain via [rustup](https://rustup.rs/))
- **Platform dependencies for Tauri v2:** see the [Tauri Prerequisites Guide](https://v2.tauri.app/start/prerequisites/)

### Development & Build

1. Clone the repository:
   ```bash
   git clone https://github.com/NonBytes/HeaderLens.git
   cd HeaderLens
   ```

2. Install the Tauri CLI (if not already installed):
   ```bash
   cargo install tauri-cli --version "^2"
   ```

3. Run in development mode:
   ```bash
   cargo tauri dev
   ```

4. Build a production installer/bundle:
   ```bash
   cargo tauri build
   ```
   Output bundles are written to `src-tauri/target/release/bundle/`.

---

## Security Policy

See [SECURITY.md](SECURITY.md) for supported versions, security architecture guarantees, and private vulnerability reporting instructions.

### Import testssl.sh reports

In **File Import**, browse, drop, or paste a testssl.sh report. Auto detection supports flat JSON (`-oj`), structured JSON (`-oJ`), CSV (`-oC`), HTML (`-oH`), and console LOG/TXT output. Select **testssl.sh report** explicitly for a plain-text excerpt without a testssl banner.

Reports are processed offline and grouped by target and test category. Findings retain their source severity, CVE/CWE references, and hints; absent checks are not treated as passes. Console output without severity colors or labels is displayed as INFO. Imported findings can be exported to JSON/Markdown and reopened from History.

Output formats follow the [testssl.sh documentation](https://github.com/testssl/testssl.sh/blob/3.2/doc/testssl.1.md#file-output-options).
