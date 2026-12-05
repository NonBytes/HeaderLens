<p align="center">
  <img src="assets/icon.png" width="96" alt="HeaderLens Icon" />
</p>

<h1 align="center">HeaderLens</h1>

<p align="center">
  A lightweight macOS (Apple Silicon) desktop app &amp; CLI (v1.3.7) for auditing and comparing <strong>HTTP security headers</strong>, <strong>TLS/SSL</strong>, and <strong>Post-Quantum Cryptography (PQC)</strong>.<br />
  Built with <strong>Tauri v2</strong> &amp; pure <strong>Rust</strong> on the backend and a zero-dependency <strong>HTML5 / CSS3 / JavaScript</strong> frontend.
</p>

<p align="center">
  <img src="assets/screenshot-tls-audit.png" alt="HeaderLens auditing the TLS/SSL configuration of https://cloudflare.com" width="100%" />
</p>

---

## Highlights

- **HTTP Security Headers** — Single-URL or automatic dual `HTTP vs. HTTPS` scans across 11 security headers, CORS, `Set-Cookie` hardening, and server banner leaks, with interactive block chips, raw HTTP syntax view, and remediation guidance.
- **Native Pure-Rust TLS/SSL Scanner** — `testssl.sh`-parity auditor with zero `bash` or `openssl` dependencies, grading endpoints `A+` to `F`.
- **Pure-Rust PQC Engine** — Real TLS 1.3 handshakes and probes (`Auto`, `PQC Only`, `Classical Only` KX modes) with a dedicated **PQC Readiness Assessment**, including FIPS 204 / FIPS 205 signature verification of the certificate the server actually serves.
- **Batch, Compare, CLI & History** — Batch `.txt`/`.csv` scanning with STARTTLS &amp; KX mode selection, 4 side-by-side comparison modes (`URL vs. URL`, `URL vs. File / Raw`, `URL vs. History`, `History vs. History`) with Compare PQC Diff, offline `testssl.sh` / raw HTTP import, grouped scan history, `headerlens-cli` headless scanning, JSON/Markdown/HTML/SARIF export, and system-aware dark/light themes.

---

## Security & Protocol Capabilities

| Area | Coverage |
| :--- | :--- |
| **HTTP & Transport** | 11 security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control`, `COOP`, `COEP`, `CORP`, `X-XSS-Protection`), HTTP/3 (`Alt-Svc`), HTTP→HTTPS redirects, CORS misconfigurations (`*`, `null`, missing `Vary: Origin`), `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`), and verbose banner leaks. Resolution is IPv4-first and every request carries an identifying `User-Agent`, so the header section and the TLS section of a report describe the same endpoint. |
| **TLS/SSL & X.509** | Full protocol & cipher enumeration (including SSLv2), weak cipher/algorithm flags (`CBC`, `HMAC-SHA1/MD5`, `Static RSA`, `DHE < 2048-bit`, `3DES`, `RC4`, `< TLS 1.2`), 19 vulnerability checks (`Heartbleed`, `CCS`, `Ticketbleed`, `ROBOT`, `BEAST` plus the separate TLS 1.0 / SSLv3 CBC suite list, `FREAK`, `Logjam`, `POODLE`, `DROWN`, `CRIME`, `BREACH`, `SWEET32`, `LUCKY13` with `Encrypt-then-MAC` / `RFC 7366`, `RFC 5746` renegotiation, `WINSHOCK`, `RC4`), `NewSessionTicket` lifetimes & TLS 1.3 `0-RTT`, OCSP stapling, live OCSP & CRL (DER/PEM) revocation, DNS `HTTPS` (`TYPE 65`) / ECH, DANE (`TLSA`), MTA-STS/TLS-RPT, X.509 chain & `SAN`/`FQDN` validation (`> 398-day` lifespan), 35 client simulations, and STARTTLS across 12 protocols (`SMTP`, `IMAP`, `POP3`, `FTP`, `LDAP`, `MySQL`, `PostgreSQL`, `XMPP`, `NNTP`, `LMTP`, `IRC`, `Sieve`). |
| **Post-Quantum (PQC)** | `rustls` TLS 1.3 handshakes (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure `MLKEM768`/`MLKEM1024`), draft hybrid probes (`X25519Kyber768Draft00`, `P256Kyber768Draft00`), FIPS 203 `ML-KEM` (`512`/`768`/`1024`), FIPS 204 `ML-DSA` (`0x0904`–`0x0906`) and all 12 FIPS 205 `SLH-DSA` variants (`0x0911`–`0x091c`) offered individually in a TLS 1.3 `ClientHello`, with an accepted `CertificateVerify` **cryptographically verified** in-process (cross-validated against OpenSSL-generated signatures for every parameter set), `FN-DSA / FALCON` (`FALCON-512`/`1024`) certificate OID detection, 1-RTT & HRR paths, and middlebox / large `ClientHello` tolerance. |
| **Offline `testssl.sh` Import** | Auto-detects flat JSON (`-oj`), structured JSON (`-oJ`), CSV (`-oC`), HTML (`-oH`), and console LOG/TXT; retains source severity, CVE/CWE references, and hints for inspection, export, and History. |

---

## Quick Start

**Platform:** the published build targets **macOS on Apple Silicon (arm64)**. Windows, Linux and Intel macOS are not shipped, but the source still builds on them — see [Building for another platform](#building-for-another-platform).

**Prerequisites:** Stable [Rust](https://rustup.rs/), [Tauri v2 system dependencies](https://v2.tauri.app/start/prerequisites/), and Node.js (for frontend tests).

```bash
git clone https://github.com/NonBytes/HeaderLens.git
cd HeaderLens
cargo install tauri-cli --version "^2"

# Development & production build (bundles written to src-tauri/target/release/bundle/)
cargo tauri dev
cargo tauri build

# Lint and formatting gates
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings

# Run tests
cargo test --manifest-path src-tauri/Cargo.toml
for f in tests/*.test.cjs; do node "$f"; done
```

### Building for another platform

Nothing in the scanner, the PQC engine or the UI is macOS-specific — the release simply stopped producing Windows/Linux installers. If you want them, build them yourself: install the [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS, clone the repo, and run the matching command.

Tauri's bundlers do not cross-compile, so run the build on the target OS itself (or in a VM / on a CI runner of that OS) rather than from macOS.

| Host | Command | Output |
| :--- | :--- | :--- |
| macOS arm64 (what we publish) | `cargo tauri build --target aarch64-apple-darwin --bundles dmg` | `.dmg` |
| macOS Intel | `rustup target add x86_64-apple-darwin` then `cargo tauri build --target x86_64-apple-darwin --bundles dmg` | `.dmg` |
| Linux | `cargo tauri build --bundles deb,appimage` | `.deb`, `.AppImage` |
| Windows | `cargo tauri build --bundles msi,nsis` | `.msi`, `.exe` |

Bundles land in `src-tauri/target/<triple>/release/bundle/`. `bundle.targets` is `"all"`, so a plain `cargo tauri build` produces whatever the current host can package; the release workflow pins `--bundles dmg` to keep the published artifact macOS-only. The headless `headerlens-cli` is built from the same crate with `cargo build --release --bin headerlens-cli`.

---

## Tech Stack & Project Structure

- **Backend:** Rust, Tauri v2, `reqwest` (`rustls-tls`), `tokio-rustls`, `rustls`, `ring`, `ml-kem`, `ml-dsa`, `slh-dsa`, `webpki-roots`, `x509-parser`, `tokio`, `serde`
- **Frontend:** Vanilla HTML5, CSS3, ES6+ JavaScript (100% offline, zero external runtime dependencies)
- **CI/CD:** GitHub Actions producing a single macOS Apple Silicon (arm64) `.dmg` — Windows, Linux and Intel macOS installers are not published, but the source builds on them (see [Building for another platform](#building-for-another-platform))

```text
├── src/                  # Frontend UI (index.html, app.js, style.css, testssl-import.js)
├── src-tauri/src/        # Rust backend (scanner.rs, tls_scanner.rs, pqc_engine.rs, history.rs, testssl_import.rs, cli_report.rs, bin/headerlens-cli.rs, lib.rs)
├── tests/                # Node.js frontend & parser unit tests (*.test.cjs)
└── assets/               # App icons and screenshots
```

## Security Policy

See [SECURITY.md](SECURITY.md) for supported versions, security architecture guarantees, and private vulnerability reporting.

For a reference on every score ring, color badge, HTTP/TLS/PQC block, and export format, see the [Block & Color Guide](docs/GUIDE.md).
