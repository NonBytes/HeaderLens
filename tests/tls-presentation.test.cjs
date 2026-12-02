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
