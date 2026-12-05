const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = readFileSync(join(__dirname, '../src/app.js'), 'utf8');
const sections = new Map();
const context = {
  esc: value => String(value ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;'),
  ICONS: {}, scoreGrade: () => 'A', tlsScoreBlurb: () => '',
  renderRawTlsSyntax: () => '',
  renderSection: (_color, _icon, title, rows) => {
    const html = Array.isArray(rows) ? rows.join('') : rows;
    sections.set(title, html);
    return html;
  },
};
vm.createContext(context);
vm.runInContext(source.slice(source.indexOf('function tlsStatusChipClass('), source.indexOf('function renderRawTlsSyntax(')), context);
vm.runInContext(source.slice(source.indexOf('const TLS_CHECK_PRACTICES ='), source.indexOf('function highlightHttpValueSyntax(')), context);
const checks = [
  ['Block Cipher Mode (CBC)', 'BP-04-CBC-MODE'],
  ['MAC Algorithm (HMAC-SHA1 / MD5)', 'BP-05-SHA1-MAC'],
  ['Weak Encryption Ciphers', 'BP-03-WEAK-CIPHER'],
  ['Forward Secrecy (PFS)', 'BP-10-PFS-RSA'],
  ['Diffie-Hellman (DHE) Prime Strength', 'BP-06-DHE-2048'],
];
for (const [passed, severity, cls] of [[true, 'secure', 'is-good'], [false, 'warning', 'is-risk'], [false, 'critical', 'is-danger']]) {
  for (const [label, id] of checks) {
    sections.clear();
    const bp = { id, passed, severity, finding: 'Canonical finding', evidence: ['TLS_TEST_CIPHER_A', 'TLS_TEST_CIPHER_B'], description: 'Description', remediation: 'Fix' };
    context.renderTlsResult({ host: 'example.com', port: 443, raw_summary: '', best_practices: [bp], cipher_checks: [{ label, value: 'Legacy different wording', status: 'secure', detail: '' }] });
    const audit = [...sections.entries()].find(([key]) => key.startsWith('Security Best Practices'))[1];
    const summary = [...sections.entries()].find(([key]) => key.startsWith('Cipher & Key'))[1];
    const expected = context.renderTlsPracticeChips(bp);
    assert(audit.includes(expected), `${id}: audit chips`);
    assert(summary.includes(expected), `${id}: summary chips`);
    assert(expected.includes(cls));
    assert(!summary.includes('Legacy different wording'));
    assert(summary.includes('data-inspect-kind="tls-bp"'));
    if (!passed) assert(summary.includes('Inspect (2)'));
  }
}
// Old history entries without best-practice data still show their original check.
context.renderTlsResult({ host: 'example.com', cipher_checks: [{ label: 'Block Cipher Mode (CBC)', value: 'Accepted (2 CBC suites)', status: 'warning', detail: 'TLS_TEST_CIPHER_A, TLS_TEST_CIPHER_B' }] });
assert([...sections.entries()].find(([key]) => key.startsWith('Cipher & Key'))[1].includes('TLS_TEST_CIPHER_B'));
const hostile = { id: 'BP-04-CBC-MODE', passed: false, severity: 'warning', finding: '<script>', evidence: ['<img>'] };
assert(!context.renderTlsPracticeChips(hostile).includes('<script>'));
assert(!context.renderTlsPracticeChips(hostile).includes('<img>'));
console.log('TLS presentation: shared findings, severity, evidence, inspectors, legacy history and escaping passed');
for (const [label, id] of [
  ['CA Trust & Self-Signed Check', 'BP-07-CA-TRUST'],
  ['Chain of Trust Completeness', 'BP-08-CERT-CHAIN'],
  ['SAN vs FQDN Verification', 'BP-12-SAN-MATCH'],
  ['Max Validity Period (<= 398 Days)', 'BP-09-MAX-398D'],
]) {
  for (const passed of [true, false]) {
    const bp = { id, passed, severity: 'warning', finding: `${label}: shared finding`, evidence: ['Evidence'], description: 'Description' };
    sections.clear();
    context.renderTlsResult({ host: 'example.com', best_practices: [bp], certificate: { sans: [], sha256_fingerprint: 'abc', key_algorithm: 'RSA', key_bits: 2048, signature_algorithm: 'SHA256', trusted: true, san_match: true, chain_complete: true, days_remaining: 90 } });
    const certSection = [...sections.entries()].find(([key]) => key.includes('X.509'));
    assert(certSection, 'certificate section exists');
    assert(certSection[1].includes(context.renderTlsPracticeChips(bp)), `${id}: certificate chips match audit`);
  }
}
console.log('Certificate trust, chain, SAN and lifespan presentation passed');
for (const id of ['BP-03-WEAK-CIPHER', 'BP-04-CBC-MODE', 'BP-05-SHA1-MAC', 'BP-10-PFS-RSA']) {
  const evidence = Array.from({ length: 7 }, (_, i) => `TLS_CIPHER_${i}`);
  const bp = { id, passed: false, severity: 'warning', finding: 'Redundant count (7)', evidence };
  const html = context.renderTlsPracticeChips(bp);
  assert(!html.includes('Redundant count'));
  assert(!html.includes('more'));
  for (const cipher of evidence) assert(html.includes(cipher));
  assert(context.renderTlsPracticeChips({ ...bp, evidence: [] }).includes('Redundant count'));
}
console.log('Cipher lists show all evidence without redundant summary chips');

// Verify full testssl.sh parity sections render with Block Chips, Inspector hooks, and HTML escaping
sections.clear();
const fullHtml = context.renderTlsResult({
  host: 'tls.example.com',
  port: 443,
  ip_address: '93.184.216.34',
  score: 93,
  grade: 'A+',
  negotiated_protocol: 'TLS 1.3',
  negotiated_cipher: 'TLS_AES_256_GCM_SHA384',
  negotiated_kx_group: 'X25519MLKEM768',
  alpn: 'h2',
  rating: {
    spec: 'SSL Labs Server Rating Guide (version 2009r)',
    protocol_score: 100,
    key_exchange_score: 90,
    cipher_strength_score: 90,
    protocol_weighted: 30,
    key_exchange_weighted: 27,
    cipher_strength_weighted: 36,
    final_score: 93,
    grade_cap: '',
    grade_cap_reason: '',
  },
  cipher_categories: [
    { label: 'Obsoleted CBC / SHA-1 Ciphers (cipherlist_OBSOLETED)', value: 'Offered (2 suites)', status: 'warning', detail: 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384' },
  ],
  fs_details: [
    { label: 'Post-Quantum Hybrid KEMs (FS_KEMs)', value: 'SecP256r1MLKEM768, X25519MLKEM768', status: 'secure', detail: 'PQ hybrid key exchange' },
    { label: 'TLS 1.2 Cipher Order Preference', value: 'Server cipher order enforced — ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-AES128-GCM-SHA256', status: 'secure', detail: '' },
  ],
  server_defaults: [
    { label: 'TLS Extensions Negotiated', value: 'server_name/#0, status_request/#5, extended_master_secret/#23', status: 'info', detail: '' },
  ],
  accepted_ciphers: [
    { id_hex: '0xc030', name: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', openssl_name: 'ECDHE-RSA-AES256-GCM-SHA384', protocols: ['TLS 1.2'], kx: 'ECDHE', enc: 'AES-256-GCM', bits: 256, mac: 'AEAD', is_pfs: true, is_cbc: false, is_weak_enc: false, is_sha1_mac: false, status: 'secure' },
  ],
  vulnerabilities: [
    { id: 'BREACH', name: 'BREACH', cve: 'CVE-2013-3587', cwe: 'CWE-310', vulnerable: true, severity: 'warning', summary: "Potentially vulnerable — 'gzip' HTTP compression", description: 'HTTP compression check' },
  ],
  http_summary: [
    { label: 'HTTP Status Code', value: "200 OK ('/app')", status: 'secure', detail: 'Redirected from /' },
  ],
  client_simulations: [
    { id: 'chrome_137', client: 'Chrome / Chromium 137 (Win 11)', protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', openssl_cipher: 'TLS_AES_256_GCM_SHA384', forward_secrecy: true, connected: true, status: 'secure', note: '' },
    { id: 'java_7u25', client: 'Java 7u25', protocol: '', cipher: '', openssl_cipher: '', forward_secrecy: false, connected: false, status: 'info', note: 'Rejected legacy TLS 1.0' },
  ],
  certificate: {
    subject: 'CN=tls.example.com',
    common_name: 'tls.example.com',
    common_name_wo_sni: '*.cdn.example.net',
    issuer: 'Example TLS RSA CA G1',
    issuer_org: 'Example CA Inc',
    not_before: '2026-11-30 00:00 UTC',
    not_after: '2027-05-30 23:59 UTC',
    days_remaining: 179,
    validity_days: 182,
    exceeds_398_days: false,
    is_expired: false,
    is_not_yet_valid: false,
    is_self_signed: false,
    chain_complete: true,
    chain_issue: '',
    signature_algorithm: 'SHA256withRSA',
    key_algorithm: 'RSA',
    key_bits: 2048,
    rsa_exponent: 65537,
    serial_hex: '01:23:45',
    sha1_fingerprint: 'AA:BB:CC',
    sha256_fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
    trusted: true,
    trust_error: '',
    hostname_match: true,
    san_match: true,
    wildcard_trust: false,
    is_ev: false,
    has_sct: true,
    sct_count: 3,
    ocsp_stapling: true,
    must_staple: false,
    key_usage: ['Digital Signature', 'Key Encipherment'],
    ext_key_usage: ['TLS Web Server Authentication'],
    crl_urls: ['http://cdp.example.com/test.crl'],
    ocsp_urls: ['http://status.example.com'],
    ca_issuers_urls: [],
    dns_caa: [],
    pem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
    sans: ['tls.example.com'],
  },
  cert_chain: [
    { index: 0, role: 'Leaf / Server', subject: 'tls.example.com', issuer: 'Example TLS RSA CA G1', issuer_org: 'Example CA Inc', is_self_signed: false, valid_from: '2026-11-30', valid_until: '2027-05-30', days_remaining: 179, key_info: 'RSA 2048-bit', sig_alg: 'SHA256withRSA', sha256_fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55', pem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----' },
  ],
});
assert(fullHtml.includes('Protocol 30%: 100 (30)'));
assert(fullHtml.includes('Key Exchange 30%: 90 (27)'));
assert(fullHtml.includes('Cipher Strength 40%: 90 (36)'));
assert([...sections.keys()].some(k => k.startsWith('Standard Cipher Categories')));
assert([...sections.keys()].some(k => k.startsWith('Post-Quantum Cryptography (PQC)')));
assert([...sections.keys()].some(k => k.startsWith('Forward Secrecy, Curves & Cipher Order')));
assert([...sections.keys()].some(k => k.startsWith('Server Defaults & TLS Extensions')));
assert([...sections.keys()].some(k => k.startsWith('HTTP & Application Metadata')));
assert([...sections.keys()].some(k => k.startsWith('Client Model Predictions')));
assert(fullHtml.includes('SecP256r1MLKEM768'));
assert(fullHtml.includes('Key Exchange'));
assert(fullHtml.includes('X25519MLKEM768'));
assert(fullHtml.includes('KX: X25519MLKEM768'));
assert(fullHtml.includes('ECDHE-RSA-AES256-GCM-SHA384'));
assert(fullHtml.includes('CVE-2013-3587'));
assert(fullHtml.includes('CWE-310'));
assert(fullHtml.includes('*.cdn.example.net'));
assert(fullHtml.includes('OCSP Stapling: offered'));
assert(fullHtml.includes('data-inspect-kind="tls-pem"'));
assert(fullHtml.includes('No modeled match') || fullHtml.includes('No modeled protocol/cipher intersection'));
console.log('Full testssl.sh parity sections (rating, categories, PQ KEMs, extensions, OCSP/CAA, PEM, CVE/CWE, client sims) passed');

// Verify TlsVulnItem status verdicts (potentially_vulnerable, inconclusive, not_tested, vulnerable, not_vulnerable) & evidence chips
sections.clear();
context.renderTlsResult({
  host: 'vuln.example.com',
  port: 443,
  vulnerabilities: [
    { id: 'ROBOT', name: 'ROBOT', cve: 'CVE-2017-13099', cwe: 'CWE-203', vulnerable: null, status: 'potentially_vulnerable', severity: 'info', summary: 'Static RSA cipher suites offered (oracle not probed)', evidence: ['TLS_RSA_WITH_AES_128_GCM_SHA256', '<img src=x>'], method: 'static_rsa_suite_check', description: 'Static RSA key exchange check' },
    { id: 'BEAST', name: 'BEAST', cve: 'CVE-2011-3389', cwe: 'CWE-326', vulnerable: null, status: 'potentially_vulnerable', severity: 'warning', summary: 'TLS 1.0 CBC suites offered', evidence: ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'], description: 'BEAST CBC check' },
    { id: 'LUCKY13', name: 'LUCKY13', cve: 'CVE-2013-0169', cwe: 'CWE-203', vulnerable: null, status: 'inconclusive', severity: 'info', summary: 'Timing oracle not probed', description: 'LUCKY13 check' },
    { id: 'HEARTBLEED', name: 'Heartbleed', cve: 'CVE-2014-0160', cwe: 'CWE-119', vulnerable: null, status: 'not_tested', severity: 'info', summary: 'Skipped', description: 'Heartbleed check' },
    { id: 'CCS', name: 'CCS Injection', cve: 'CVE-2014-0224', cwe: 'CWE-20', vulnerable: false, status: 'not_vulnerable', severity: 'secure', summary: 'Not vulnerable', description: 'CCS check' },
    { id: 'POODLE_SSL', name: 'POODLE (SSLv3)', cve: 'CVE-2014-3566', cwe: 'CWE-310', vulnerable: true, status: 'vulnerable', severity: 'critical', summary: 'Vulnerable to SSLv3 POODLE', description: 'POODLE check' },
  ],
});
assert.strictEqual(context.tlsVulnStatus({ vulnerable: null, status: 'potentially_vulnerable' }), 'potentially_vulnerable');
assert.strictEqual(context.tlsVulnStatus({ vulnerable: null, status: 'inconclusive' }), 'inconclusive');
assert.strictEqual(context.tlsVulnStatus({ vulnerable: null, status: 'not_tested' }), 'not_tested');
assert.strictEqual(context.tlsVulnStatus({ vulnerable: null }), 'inconclusive');
assert.strictEqual(context.tlsVulnStatus({ vulnerable: true }), 'vulnerable');
assert.strictEqual(context.tlsVulnStatus({ vulnerable: false }), 'not_vulnerable');
const vulnSection = [...sections.entries()].find(([key]) => key.startsWith('Cryptographic Vulnerability Checks'))[1];
assert(vulnSection.includes('Potentially Vulnerable'));
assert(vulnSection.includes('TLS_RSA_WITH_AES_128_GCM_SHA256'));
assert(vulnSection.includes('static_rsa_suite_check'));
assert(vulnSection.includes('TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'));
assert(!vulnSection.includes('<img src=x>'));
assert(vulnSection.includes('Inconclusive'));
assert(vulnSection.includes('Not Tested'));
assert(vulnSection.includes('Not Vulnerable'));
assert(vulnSection.includes('Vulnerable'));
assert(vulnSection.includes('is-weak-cipher'));
console.log('TlsVulnItem status verdicts and evidence chips passed');

// Verify dual certificates[] + cert_chains[] rendering and single-cert fallback
sections.clear();
const rsaCert = {
  subject: 'CN=dual.example.com', common_name: 'dual.example.com', issuer: 'Example RSA CA', issuer_org: 'Example CA',
  not_before: '2026-11-30 00:00 UTC', not_after: '2027-05-30 23:59 UTC', days_remaining: 179, validity_days: 182,
  exceeds_398_days: false, is_expired: false, is_not_yet_valid: false, is_self_signed: false, chain_complete: true,
  signature_algorithm: 'SHA256withRSA', key_algorithm: 'RSA', key_bits: 2048, sha256_fingerprint: '11:22:33:44:55:66:77:88:99:00',
  trusted: true, hostname_match: true, san_match: true, sans: ['dual.example.com'],
};
const ecdsaCert = {
  ...rsaCert, issuer: 'Example ECDSA CA', signature_algorithm: 'SHA256withECDSA', key_algorithm: 'ECDSA', key_bits: 256,
  sha256_fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33',
};
const rsaChain = [
  { index: 0, role: 'Leaf / Server', subject: 'dual.example.com', issuer: 'Example RSA CA', is_self_signed: false, valid_until: '2027-05-30', key_info: 'RSA 2048-bit', sig_alg: 'SHA256withRSA', sha256_fingerprint: '11:22:33:44:55:66:77:88:99:00' },
  { index: 1, role: 'Intermediate CA', subject: 'Example RSA CA', issuer: 'Example Root CA', is_self_signed: false, valid_until: '2030-01-01', key_info: 'RSA 4096-bit', sig_alg: 'SHA256withRSA', sha256_fingerprint: '99:88:77:66:55:44:33:22:11:00' },
];
const ecdsaChain = [
  { index: 0, role: 'Leaf / Server', subject: 'dual.example.com', issuer: 'Example ECDSA CA', is_self_signed: false, valid_until: '2027-05-30', key_info: 'ECDSA 256-bit', sig_alg: 'SHA256withECDSA', sha256_fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33' },
];
context.renderTlsResult({
  host: 'dual.example.com',
  port: 443,
  certificate: rsaCert,
  cert_chain: rsaChain,
  certificates: [rsaCert, ecdsaCert],
  cert_chains: [rsaChain, ecdsaChain],
});
assert(sections.has('Leaf Certificate #1 (RSA 2048-bit)'));
assert(sections.has('Leaf Certificate #2 (ECDSA 256-bit)'));
assert(sections.has('Certificate Chain #1 (RSA 2048-bit) (2)'));
assert(sections.has('Certificate Chain #2 (ECDSA 256-bit) (1)'));
assert(sections.get('Leaf Certificate #1 (RSA 2048-bit)').includes('11:22:33:44:55:66:77:88:99:00'));
assert(sections.get('Leaf Certificate #2 (ECDSA 256-bit)').includes('AA:BB:CC:DD:EE:FF:00:11:22:33'));
console.log('Dual certificates[] and cert_chains[] rendering passed');
assert.equal(context.tlsVulnStatus(null), 'inconclusive');
assert.equal(context.tlsVulnStatus({vulnerable:false,summary:'Potential surface, oracle not tested'}), 'potentially_vulnerable');
const priorRenderSection = context.renderSection;
const sectionColors = new Map();
const sectionActions = new Map();
context.renderSection = (color, icon, title, rows, ...rest) => {
  sectionColors.set(title,color);
  sectionActions.set(title,rest.join(''));
  return priorRenderSection(color,icon,title,rows,...rest);
};
const unknownOnly = context.renderTlsResult({host:'example.test',score:91,grade:'B',vulnerabilities:[{
 id:'UNKNOWN',name:'Unknown probe',status:'inconclusive',vulnerable:null,severity:'info',summary:'Probe failed',
 scope:'TLS 192.0.2.1:443',probe_outcome:'timeout',probe_error:'<untrusted error>',evidence:[],description:'Constrained probe'
}]});
assert(unknownOnly.includes('1 potential / inconclusive / not tested'));
assert.equal(sectionColors.get('Cryptographic Vulnerability Checks (1)'), 'cyan');
assert(unknownOnly.includes('Scope: TLS 192.0.2.1:443'));
assert(!unknownOnly.includes('<untrusted error>'));
assert(![...sections.entries()].find(([key])=>key==='Cryptographic Vulnerability Checks (1)')[1].includes('Not Vulnerable'));
const modelHtml = context.renderTlsResult({host:'example.test',client_simulations:[{
 id:'java_11',client:'Java 11 LTS',connected:true,protocol:'TLSv1.3',cipher:'TLS_AES_256_GCM_SHA384',
 profile_version:'headerlens-intersection-v1',comparison_status:'not_comparable',comparison_reason:'Groups and signature algorithms not modeled'
}]});
assert(modelHtml.includes('not_comparable'));assert(sectionActions.get('Client Model Predictions (1)').includes('MODELED MATCH'));
assert(!modelHtml.includes('Simulated ClientHello handshake'));
console.log('Unknown verdicts retain neutral coverage, escaped probe context and incomparable client model labels');
