# HeaderLens Block & Color Guide

This guide explains every color badge, score ring, UI block, and export format across HeaderLens's **HTTP Security Headers**, **TLS/SSL & PQC**, **Batch**, **File Import**, and **Compare** views.

---

## 1. Color & Severity Legend

HeaderLens uses consistent semantic colors across section borders, status chips, and badges:

| Color / Token | Meaning | HTTP Headers | TLS / SSL & PQC |
| :--- | :--- | :--- | :--- |
| **Green / Secure** | Hardened, compliant, or recommended state | Security header present & properly configured; secure `Set-Cookie` flags | TLS 1.2/1.3, AEAD + PFS (`STRONG`), passed best practice, trusted X.509 chain, 1-RTT PQC (`Quantum-Ready`) |
| **Amber / Warning** | Suboptimal setting, legacy compatibility, or potential risk | Non-critical header warning, missing `Set-Cookie` flag, `Diff` in Compare | TLS 1.0/1.1 offered, `CBC` / `HMAC-SHA1` / `3DES`, grade cap (`B`), cert `< 30d` or `> 398d`, `Classical Only` PQC |
| **Red / Critical & Insecure** | Missing critical control, weak crypto, or active vulnerability | Missing required security header, critical misconfiguration (e.g., CORS `*` + credentials) | `SSLv2`/`SSLv3`, `RC4`/`NULL`/`EXPORT`, `DHE < 2048-bit`, untrusted/expired cert, critical CVE (`DROWN`, `POODLE`, `CRIME`, `CCS`, `FREAK`, `LOGJAM`) |
| **Cyan / Info** | Informational telemetry or non-graded capability | Informational response metadata (HTTP version, status code) | Telemetry summary, `HRR-only` PQC, DNS `CAA`/`HTTPS`/`TLSA`, `ALPN`, `NewSessionTicket`, `0-RTT`, `OCSP`/`CRL` URLs |
| **Neutral / N/A** | Not applicable, not advertised, or baseline reference | Neutral status pill, omitted optional directive | Not applicable (e.g., HSTS on non-HTTP `STARTTLS`), no DNS record published, or baseline reference chip |

Two more accents appear in the layout but **never encode severity**, so do not read them as status:

- **Accent blue** — affordances and counts: section-header icons for structural groups (headers, transport, server defaults), `+N more` truncation chips, `N scans`, batch target counts.
- **Magenta** — the Cookie Security group icon only.

Mapping that follows from the legend: every chip whose value was judged uses its own verdict colour (`is-good` green, `is-risk`/`is-warn` amber, `is-danger` red, `is-info` cyan); pending or non-judged values use the neutral `is-rec` (dashed grey) or a plain chip. A coloured chip therefore always means "this value was evaluated", and a grey one means "no verdict".

### Score & Grade Rings (`A+` to `F`)

The circular **Score Ring** displays a `0–100` score alongside a letter grade badge (`score-good` green, `score-ok` amber, `score-bad` red):

- **HTTP Security Headers (`A`–`F`):** Calculated from the ratio of the 11 tracked security headers present minus `15` points per critical warning:
  - **A** (`90–100`): Excellent — headers are well hardened.
  - **B** (`70–89`): Good — a few improvements available.
  - **C** (`50–69`): Fair — several security gaps found.
  - **D** (`30–49`): Poor — significant exposure detected.
  - **F** (`0–29`): Critical — site is highly exposed.
- **TLS / SSL (`A+`–`F`):** Based on the **SSL Labs Server Rating Guide (2009r)** weighted score (`0–100`) plus protocol, HSTS, and vulnerability rules:
  - **A+** (`80–100`): Requires TLS 1.3 support, long-lived HSTS (`max-age >= 15552000`), `TLS_FALLBACK_SCSV` protection, and zero grade caps.
  - **A** (`80–100`): Strong modern TLS without A+ prerequisites (e.g., missing long HSTS).
  - **B** (`65–79` or capped): Good, or capped at `B` when TLS 1.0/1.1, `3DES`/`IDEA`, missing Forward Secrecy, incomplete chain, or `> 398`-day cert validity is detected.
  - **C** (`50–64`): Fair — weak configuration or multiple caps.
  - **D** (`35–49`): Poor — severe cryptographic weaknesses.
  - **F** (`0–34` or hard fail): Untrusted/weak-crypto cert (`RSA < 2048` or `SHA-1`/`MD5` signature), `SSLv2`/`SSLv3`, `RC4`/`NULL`/`EXPORT`, `CRIME`, `CCS Injection`, or `DHE < 2048-bit`.

### Inline Value Chips (what the pills mean)

Every row that has data renders it as **chips** — one pill per value (a header directive, a cipher suite, a curve, a signature scheme, an `AIA`/`CRL` URL, a `SAN` entry...). A chip only carries a colour when **that specific value** was judged:

- **Coloured chip** — the value itself was evaluated. `strict-transport-security` chips are graded by `max-age` (`is-good` at `>= 31536000`, `is-risk` below, `is-danger` at `0`), CSP chips by directive risk (`is-danger` for `http:`/`ws:` sources, `is-risk` for wildcards, `is-good` for `'none'`), cookie chips per missing flag.
- **Neutral (grey) chip** — a bare value from a list: cipher preference order, supported curves/groups, TLS 1.2/1.3 signature schemes, accepted suites, `SAN` entries, DNS records. These lists are not ranked, so every item is neutral and the row verdict lives in the row icon and its **summary chip**.
- **Summary chip** — when a value is a sentence followed by a list (`Server cipher order enforced — ECDHE-... ECDHE-...`), only the leading sentence takes the row colour; the enumerated values stay neutral.
- **Evidence chips on a failed best practice** — all evidence chips inherit that practice's severity, because the listed ciphers *are* the offending values (e.g. every suite in a `CBC`/`HMAC-SHA1` failure turns amber).
- **`+N more`** — the list was truncated at 6–8 chips; the full evidence is always available in the row's **Inspect** drawer and in the JSON export.

---

## 2. HTTP Header Blocks

- **Score Hero:** Displays the circular `0–100` score ring, letter grade (`A`–`F`), summary blurb, and metric pills for **Present**, **Missing**, **Warnings** (with critical count), and **HTTP Status / Version**.
- **Security Checks:** Grouped cards covering **Present Headers**, **Missing Headers**, **Warnings & Misconfigurations** (CORS `*`/`null`/missing `Vary: Origin`, `Set-Cookie` missing `Secure`/`HttpOnly`/`SameSite`, verbose server banners), and **HTTP → HTTPS Redirect** behavior. Clicking any row opens the **Inspect** drawer with directive breakdowns and remediation guidance.
- **All Response Headers (`Inspect`):** Complete table of raw HTTP response headers with inline summary chips. Includes a **Raw Data** toggle (syntax-highlighted raw HTTP response) and a **Copy** button, plus per-row **Inspect** popovers.
- **HTTP vs. HTTPS:** Dual-scan mode that probes both `http://` and `https://` for a target and renders side-by-side score badges, redirect chains, and header differences.
- **Batch Scan:** Accepts multi-line or `.txt`/`.csv` target lists (supporting dual HTTP+HTTPS or TLS/PQC modes) with live progress, per-target score/grade chips, and bulk export.
- **Compare:** Side-by-side diffing across four modes: **URL vs. URL**, **URL vs. File / Raw**, **URL vs. History**, and **History vs. History**, highlighting `Match` (green) and `Diff` (amber) per header, TLS field, and PQC capability.
- **File Import (`testssl.sh` & Raw HTTP):** Auto-detects and parses `testssl.sh` flat JSON (`-oj`), structured JSON (`-oJ`), CSV (`-oC`), HTML (`-oH`), and console LOG/TXT, as well as raw HTTP response dumps, preserving source severities, `CVE`/`CWE` references, and hints for inspection, export, and History.

---

## 3. TLS / SSL & PQC Blocks

- **Rating Breakdown (`2009r 30/30/40`):** Displays the three weighted SSL Labs 2009r sub-scores inside the TLS Score Hero and telemetry table:
  - **Protocol (30%)** + weighted contribution
  - **Key Exchange (30%)** + weighted contribution
  - **Cipher Strength (40%)** + weighted contribution
  - **Grade Cap chip** (amber) whenever a cap rule restricts the final grade (e.g., TLS 1.0/1.1 or `> 398`-day cert).
- **12 Best Practices (`Security Best Practices & VA Audit`):** 12-point compliance checklist (`BP-01-HSTS` through `BP-12-SAN-MATCH`) covering HSTS, legacy TLS, weak ciphers, CBC mode, SHA-1 MAC, `DHE < 2048-bit`, CA trust, chain completeness, `<= 398`-day cert validity, Forward Secrecy / Static RSA, cert expiration, and `SAN`/`FQDN` match. Rows show `PASS`/`FAIL`, `WEAK CIPHER` or `WEAK ALGORITHM` marks, and open full evidence & remediation on **Inspect**.
- **Protocols (`SSLv2`–`TLS 1.3`):** Individual `ClientHello` probes for `SSLv2`, `SSLv3`, `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, and `TLS 1.3`, showing `Offered` / `Not Offered`, negotiated cipher, and `WEAK PROTOCOL` flags on deprecated versions.
- **8 Standard Cipher Categories:** `testssl.sh`-parity 8-bucket summary:
  1. `cipherlist_NULL` (unencrypted)
  2. `cipherlist_aNULL` (anonymous DH/ECDH)
  3. `cipherlist_EXPORT` (40/56-bit export)
  4. `cipherlist_LOW` (DES, RC4, `<= 64-bit`)
  5. `cipherlist_3DES_IDEA` (64-bit block ciphers)
  6. `cipherlist_OBSOLETED` (legacy CBC / HMAC-SHA1)
  7. `cipherlist_STRONG_NOFS` (AEAD with Static RSA)
  8. `cipherlist_STRONG_FS` (modern AEAD + Forward Secrecy)
- **Post-Quantum Cryptography (PQC):** Dedicated section powered by real TLS 1.3 handshakes (`Auto`, `PQC Only`, `Classical Only` KX modes) and raw PQC probes:
  - **Negotiated KX:** Shows the active key-exchange group from the TLS 1.3 handshake (tagged `Post-Quantum Hybrid` when PQC is negotiated).
  - **Hybrid KEMs (`1-RTT` vs. `HRR`):** Probes `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`, and `P256Kyber768Draft00`, distinguishing single-round-trip (`1-RTT`) support from `HelloRetryRequest` (`HRR`) fallback.
  - **Pure ML-KEM:** Probes standalone FIPS 203 groups (`MLKEM512`, `MLKEM768`, `MLKEM1024`).
  - **PQC Signatures (`ML-DSA` / `SLH-DSA` / `FALCON`):** Each of the 15 PQ schemes (FIPS 204 `ML-DSA` `0x0904`–`0x0906` and all 12 FIPS 205 `SLH-DSA` variants `0x0911`–`0x091c`) is offered **alone** in a TLS 1.3 ClientHello: a completed handshake proves the server holds a certificate for that scheme, a `handshake_failure` proves it does not. An accepted scheme is then cryptographically verified in-process with the FIPS 204 `ML-DSA` / FIPS 205 `SLH-DSA` verifier, cross-validated against OpenSSL-generated signatures for all 15 parameter sets (tampering and scheme/parameter mismatches must fail — see `tests/fixtures/pq`). `FN-DSA / FALCON` (`FALCON-512`/`1024`) is still detected from X.509 certificate OIDs only.
  - **Middlebox Tolerance:** Flags transport timeouts or resets triggered by large (`> 1.4 KB`) PQC `ClientHello` packets.
  - **PQC Readiness:** Overall **PQC Readiness Assessment** — `Quantum-Ready (1-RTT ML-KEM)` (green), `Partial (HRR-only PQC)` (cyan/info), or `Classical Only (Harvest-Now-Decrypt-Later exposure)` (amber when TLS 1.3 is enabled).
- **Forward Secrecy & Curves:** Lists classical ECDHE/FFDHE named groups (`X25519`, `secp256r1`, `secp384r1`, `ffdhe2048`, etc.), TLS 1.2/1.3 signature algorithms, cipher preference order (server vs. client), and `TLS_FALLBACK_SCSV` (`RFC 7507`) downgrade protection.
- **Server Defaults & DNS:**
  - **OCSP / CRL:** OCSP stapling (`RFC 6066`), OCSP Must-Staple (`RFC 7633`), and live OCSP & CRL (DER/PEM) revocation checks.
  - **NewSessionTicket & `0-RTT`:** Session resumption ticket lifetimes (`RFC 5077` / `RFC 8446`) and TLS 1.3 `early_data` (`0-RTT`) replay surface.
  - **DNS Records:** `CAA` (`TYPE 257`, `RFC 8659`), `DANE / TLSA` (`TYPE 52`, `RFC 6698`), `HTTPS` (`TYPE 65`, `RFC 9460`) with `ALPN` hints and Encrypted Client Hello (`ECH`, `SvcParamKey 5`), plus `MTA-STS` (`RFC 8461`) & `TLS-RPT` (`RFC 8460`) for mail hosts.
  - **STARTTLS:** Plaintext-to-TLS upgrade support across 12 protocols (`SMTP`, `IMAP`, `POP3`, `FTP`, `LDAP`, `MySQL`, `PostgreSQL`, `XMPP`, `NNTP`, `LMTP`, `IRC`, `Sieve`).
- **HTTP & Application Metadata:** Captures `ALPN` negotiation, `HTTP/3 (Alt-Svc / QUIC)` advertisement (`RFC 7838` / `RFC 9114`), `BREACH` HTTP compression surface (`gzip`/`br`/`deflate`), HTTP status/redirects, clock skew, cookies, and server/application/proxy banners. The HTTP scanner resolves **IPv4 first** (same ordering as the TLS scanner) so the header section and the TLS section describe the same endpoint instead of splitting across IPv4/IPv6 edges, and every request carries an identifying `HeaderLens/<version>` `User-Agent` — some CDNs (Cloudflare's `__cf_bm`, for example) change cookie attributes for UA-less requests, which would make the header section disagree with the TLS section and with other scanners.
- **Accepted Cipher Suites:** Full enumeration of accepted suites with IANA & OpenSSL names, hex ID, key exchange (`KX`), encryption (`Enc` + bits), `MAC`, supported protocols, and `STRONG` / `WEAK ALG` / `WEAK CIPHER` badges.
- **19 Vulnerabilities (`CVE` / `CWE`):** Evaluates `HEARTBLEED`, `CCS`, `TICKETBLEED`, `ROBOT`, `SECURE_RENEGO`, `CLIENT_RENEGO`, `CRIME`, `BREACH`, `POODLE`, `FALLBACK_SCSV`, `SWEET32`, `FREAK`, `DROWN`, `LOGJAM`, `BEAST`, `BEAST_CBC_TLS1` (the TLS 1.0 / SSLv3 CBC suite list, reported separately as testssl.sh does), `LUCKY13` (noting `Encrypt-then-MAC` `RFC 7366` mitigation), `WINSHOCK`, and `RC4`, each with severity, `CVE`, and `CWE` chips. `ROBOT` is reported as `inconclusive` when static RSA suites exist, because the Bleichenbacher oracle probe is intentionally not run; `TICKETBLEED` runs testssl.sh's three-shot fake-session-ID replay against a real ticket, and `WINSHOCK` uses testssl.sh's Schannel/IIS 8.x cipher-curve-extension fingerprint.

  `CLIENT_RENEGO` is an active probe. The scanner completes a TLS 1.2 handshake, derives the traffic keys, and first sends an encrypted HTTP request as a **positive control** — a server that answers it proves the sealing (keys, nonce, sequence number and AAD) is correct. Only then does it send an encrypted second `ClientHello` as a client-initiated renegotiation request: a handshake reply means the server renegotiates mid-session (`vulnerable`), an alert or a closed connection means it refuses (`not_vulnerable`), and a failed control is reported as `inconclusive` rather than guessed. TLS 1.3-only targets are `not_tested` because RFC 8446 removed renegotiation.
- **35 Client Simulations:** Simulates handshakes for 35 real-world browsers, OS stacks, mobile clients, and CLI tools (e.g., Chrome, Firefox, Safari, Edge, Android, iOS, Java, OpenSSL, curl) showing negotiated protocol, cipher, and Forward Secrecy status.
- **X.509 Certificate & Chain (`PEM` Export):** Audits CA trust (WebPKI root store), chain completeness, `SAN` vs. `FQDN` match, default CN without SNI, `<= 398`-day max validity, expiration, key/signature strength, `KU`/`EKU`, `EV` OIDs, Certificate Transparency (`SCT`), `AIA`/`CRL` URIs, SHA-256/SHA-1 fingerprints, full `SAN` list, and one-click **View / Copy PEM** export.

---

## 4. Exports & CLI (`headerlens-cli`)

Both the desktop UI and the standalone `headerlens-cli` binary support the following report formats:

| Format | Extension / Flag | Description |
| :--- | :--- | :--- |
| **JSON** | `.json` / `--format json` | Full structured scan payload for automation, diffing, or archival. |
| **Markdown** | `.md` / `--format markdown` | Human-readable audit report with rating breakdown, tables, and findings. |
| **HTML** | `.html` / `--format html` | Self-contained, offline-viewable formatted report. |
| **SARIF** | `.sarif.json` / `--format sarif` | SARIF v2.1.0 output for GitHub Code Scanning and CI/CD security gates. |

**`headerlens-cli`:** Run `cargo run --manifest-path src-tauri/Cargo.toml --bin headerlens-cli -- --help` for CLI flags (`--tls`, `--starttls`, `--pqc-mode`, `--format`, `--min-score` threshold enforcement for CI pipelines).
