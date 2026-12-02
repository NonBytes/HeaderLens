const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const source = fs.readFileSync(require('node:path').join(__dirname, '../src/app.js'), 'utf8');
const listeners = {}, nodes = {}, calls = [], history = [], downloads = [];
function node(id) {
  return nodes[id] ||= { value: '', checked: false, style: {}, classList: { remove() {} }, querySelector: () => node('fill'), addEventListener: (_event, fn) => listeners[id] = fn };
}
const ctx = {
  document: { getElementById: node }, console, batchResults: null,
  parseBatchTargets: value => value.split('\n'), showLoading() {}, showResults(_tab, html) { ctx.html = html; },
  esc: value => String(value ?? '').replaceAll('<', '&lt;'), ICONS: {}, setTimeout() {},
  calculateScore: () => 80, scoreToChipClass: () => 'is-good', scoreGrade: () => 'A',
  tlsStatusChipClass: status => status === 'insecure' ? 'is-danger' : 'is-good',
  renderSingleResult: () => 'HTTP detail', renderDualProtocolComparison: () => 'Dual HTTP detail',
  renderTlsResult: tls => `TLS detail ${tls.target}`, buildResultOverviewChips: () => '',
  saveTlsHistory: async tls => { if (!tls.error) history.push(tls); },
  downloadText: (text, name) => downloads.push({ text, name }),
  invoke: async (command, args) => {
    calls.push({ command, args });
    if (command === 'scan_tls') {
      if (args.target.includes('tls-fail')) throw Error('TLS failed');
      return { target: args.target, host: args.target, score: 95, grade: 'A' };
    }
    if (command === 'scan_url') {
      if (args.url.includes('http-fail')) throw Error('HTTP failed');
      return { url: args.url, status_code: 200, present_headers: [], missing_headers: [], warnings: [] };
    }
    if (command === 'export_tls_report') return 'TLS Markdown';
    if (command === 'export_report') return 'HTTP Markdown';
  },
};
vm.createContext(ctx);
vm.runInContext(source.slice(source.indexOf('function makeBatchFallbackError('), source.indexOf('// --- File Import ---')), ctx);
vm.runInContext(source.slice(source.indexOf('function renderBatchTlsBadge('), source.indexOf('// --- Universal Header & Check Inspector')), ctx);
(async () => {
  node('batch-urls').value = 'example.com\nhttp://explicit.test:80/path\nhttps://tls-fail.test\nhttp-fail.test';
  node('batch-include-tls').checked = true;
  await listeners['batch-scan-btn']();
  assert.equal(ctx.batchResults.length, 4);
  assert.equal(calls.filter(c => c.command === 'scan_tls').length, 4);
  assert.equal(history.length, 3);
  assert(calls.some(c => c.command === 'scan_tls' && c.args.target === 'https://explicit.test/path'));
  assert(ctx.batchResults[2].tls.error);
  assert(ctx.batchResults[3].http.error && ctx.batchResults[3].tls.score === 95);
  assert(ctx.html.includes('TLS / SSL: Error'));
  assert(ctx.html.includes('TLS detail http-fail.test'));
  assert(ctx.html.includes('3/4 TLS / SSL completed'));
  await listeners['export-batch-json-btn']();
  assert.equal(JSON.parse(downloads.at(-1).text)[0].tls.score, 95);
  await listeners['export-batch-md-btn']();
  assert(downloads.at(-1).text.includes('TLS Markdown'));
  assert(downloads.at(-1).text.includes('TLS failed'));
  calls.length = 0;
  node('batch-include-tls').checked = false;
  await listeners['batch-scan-btn']();
  assert(!calls.some(c => c.command === 'scan_tls'));
  assert(ctx.batchResults.every(item => !item.tls));
  console.log('Batch TLS: checkbox, single/dual targets, independent failures, history, rendering and exports passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
