const { invoke } = window.__TAURI__.core;

// Keep Select All inside the focused editor in the native webview.
// Leave selection rendering and caret movement to the browser.
document.addEventListener('keydown', (event) => {
  const editor = event.target;
  if (!(editor instanceof HTMLInputElement || editor instanceof HTMLTextAreaElement)) return;
  if (editor instanceof HTMLInputElement && !['text', 'search', 'url', 'email', 'tel', 'password'].includes(editor.type)) return;
  if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 'a') {
    event.preventDefault();
    editor.select();
  }
});

// --- Inline SVG icons (offline, no external assets) ---

const svgWrap = (paths) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${paths}</svg>`;

const ICONS = {
  sun: svgWrap('<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2.5 12h2M19.5 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'),
  moon: svgWrap('<path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z"/>'),
  shield: svgWrap('<path d="M12 3l7 2.8v5.4c0 4.6-3 7.7-7 9.3-4-1.6-7-4.7-7-9.3V5.8L12 3z"/><path d="m9.2 12 2 2 3.8-4"/>'),
  globe: svgWrap('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.3 3.9 5.2 3.9 8.5s-1.3 6.2-3.9 8.5c-2.6-2.3-3.9-5.2-3.9-8.5s1.3-6.2 3.9-8.5z"/>'),
  cookie: svgWrap('<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/><circle cx="9" cy="10" r="0.6" fill="currentColor"/><circle cx="14.5" cy="14.5" r="0.6" fill="currentColor"/><circle cx="9.5" cy="15.5" r="0.6" fill="currentColor"/>'),
  checkCircle: svgWrap('<circle cx="12" cy="12" r="8.5"/><path d="m8.5 12.2 2.4 2.4 4.6-4.8"/>'),
  xCircle: svgWrap('<circle cx="12" cy="12" r="8.5"/><path d="m9 9 6 6M15 9l-6 6"/>'),
  alert: svgWrap('<path d="M12 4 2.5 20h19L12 4z"/><path d="M12 10v4.5M12 17.3h.01"/>'),
  zap: svgWrap('<path d="M13 2.5 4.5 13.5H11l-1 8 8.5-11H12l1-8z"/>'),
  list: svgWrap('<path d="M8.5 6h12M8.5 12h12M8.5 18h12"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>'),
  check: svgWrap('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
  copy: svgWrap('<rect x="9" y="9" width="12" height="12" rx="2.5"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'),
  chevron: svgWrap('<path d="m9 6 6 6-6 6"/>'),
  trash: svgWrap('<path d="M4 7h16M9.5 7V5A1.5 1.5 0 0 1 11 3.5h2A1.5 1.5 0 0 1 14.5 5v2M6.5 7l.8 12a2 2 0 0 0 2 1.9h5.4a2 2 0 0 0 2-1.9l.8-12"/><path d="M10 11.5v5M14 11.5v5"/>'),
  inbox: svgWrap('<path d="M3 13.5 5.5 5h13L21 13.5V18a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4.5z"/><path d="M3 13.5h5.5a3.5 3.5 0 0 0 7 0H21"/>'),
  clock: svgWrap('<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>'),
  search: svgWrap('<circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/>'),
  activity: svgWrap('<path d="M3 12h4l3 8 4-16 3 8h4"/>'),
  code: svgWrap('<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>'),
  lock: svgWrap('<rect x="4.5" y="11" width="15" height="10" rx="2.5"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/><circle cx="12" cy="16" r="1.3"/>'),
  key: svgWrap('<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.7-8.7M16 6.5l2.5 2.5M18.5 4l2 2"/>'),
};

// --- Theme (two-state override synced with <meta name="color-scheme">) ---

const themeMeta = document.querySelector('meta[name="color-scheme"]');
const darkMql = window.matchMedia('(prefers-color-scheme: dark)');

function getStoredTheme() {
  try {
    const val = localStorage.getItem('headerlens-theme') || localStorage.getItem('hsc-theme');
    return val === 'light' || val === 'dark' ? val : null;
  } catch {
    return null;
  }
}

function getSystemTheme() {
  return darkMql.matches ? 'dark' : 'light';
}

function getRenderedTheme() {
  return getStoredTheme() || getSystemTheme();
}

function applyThemeFromStorage() {
  const stored = getStoredTheme();
  if (themeMeta) themeMeta.content = stored || 'light dark';
  if (stored) {
    document.documentElement.setAttribute('data-theme', stored);
  } else {
    document.documentElement.removeAttribute('data-theme');
  }
  updateThemeIcon(getRenderedTheme());
}

applyThemeFromStorage();

document.getElementById('theme-toggle').addEventListener('click', () => {
  const next = getRenderedTheme() === 'dark' ? 'light' : 'dark';
  try {
    localStorage.removeItem('hsc-theme');
    if (next === getSystemTheme()) {
      localStorage.removeItem('headerlens-theme');
    } else {
      localStorage.setItem('headerlens-theme', next);
    }
  } catch {}
  if (themeMeta) themeMeta.content = next === getSystemTheme() ? 'light dark' : next;
  if (next === getSystemTheme()) {
    document.documentElement.removeAttribute('data-theme');
  } else {
    document.documentElement.setAttribute('data-theme', next);
  }
  updateThemeIcon(next);
});

window.addEventListener('storage', (e) => {
  if (e.key === 'headerlens-theme' || e.key === 'hsc-theme') applyThemeFromStorage();
});

darkMql.addEventListener('change', () => {
  if (!getStoredTheme()) updateThemeIcon(getRenderedTheme());
});

function updateThemeIcon(theme) {
  document.getElementById('theme-icon').innerHTML = theme === 'dark' ? ICONS.moon : ICONS.sun;
}

let scanResult = null;
let scanDualResult = null;
let scanTlsResult = null;
let tlsResult = null;
let batchResults = null;
let fileResult = null;

// --- Tabs (ARIA tablist with roving tabindex + arrow-key navigation) ---

const tabs = Array.from(document.querySelectorAll('.tab'));

tabs.forEach(tab => {
  tab.addEventListener('click', () => activateTab(tab));
  tab.addEventListener('keydown', e => {
    const i = tabs.indexOf(tab);
    let next = null;
    if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next !== null) {
      e.preventDefault();
      tabs[next].focus();
      activateTab(tabs[next]);
    }
  });
});

function activateTab(tab) {
  tabs.forEach(t => {
    const active = t === tab;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.tabIndex = active ? 0 : -1;
  });
  const targetId = `tab-${tab.dataset.tab}`;
  document.querySelectorAll('.tab-content').forEach(tc => {
    const isTarget = tc.id === targetId;
    tc.classList.toggle('active', isTarget);
    tc.hidden = !isTarget;
  });
  tab.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
  if (tab.dataset.tab === 'history') loadHistory();
}

document.getElementById('toggle-headers-btn').addEventListener('click', () => {
  document.getElementById('custom-headers-section').classList.toggle('hidden');
});

// --- Single Scan ---

const scanIncludeTlsEl = document.getElementById('scan-include-tls');
if (scanIncludeTlsEl) {
  try {
    scanIncludeTlsEl.checked = localStorage.getItem('headerlens-scan-include-tls') === '1';
  } catch {}
  scanIncludeTlsEl.addEventListener('change', () => {
    try {
      localStorage.setItem('headerlens-scan-include-tls', scanIncludeTlsEl.checked ? '1' : '0');
    } catch {}
  });
}

function renderCombinedScanWithTls(headersHTML, tlsRes, headersTabLabel = 'HTTP Headers') {
  const tlsBody = tlsRes.error
    ? `<div class="error-message">${ICONS.alert}<span>${esc(tlsRes.error)}</span></div>`
    : renderTlsResult(tlsRes);

  return `
    <div class="scan-combined-bar">
      <span class="scan-combined-label">${ICONS.lock}<span>Combined HTTP Headers + TLS / SSL Security Audit</span></span>
      <div class="compare-proto-tabs" role="tablist" aria-label="Combined scan view">
        <button type="button" role="tab" class="compare-proto-tab scan-combined-tab" data-scan-view="all" aria-selected="true">All Results</button>
        <button type="button" role="tab" class="compare-proto-tab scan-combined-tab" data-scan-view="headers" aria-selected="false">${esc(headersTabLabel)}</button>
        <button type="button" role="tab" class="compare-proto-tab scan-combined-tab" data-scan-view="tls" aria-selected="false">TLS / SSL</button>
      </div>
    </div>
    <div id="scan-combined-headers-pane">${headersHTML}</div>
    <div id="scan-combined-tls-pane">
      <div class="scan-tls-divider">
        <span class="scan-tls-divider-title">${ICONS.lock}<span>TLS / SSL Security Audit — <span class="mono">${esc(tlsRes.host || tlsRes.target || '')}${tlsRes.port ? `:${tlsRes.port}` : ''}</span></span></span>
        ${tlsRes.error ? '<span class="weak-mark is-cipher">HANDSHAKE ERROR</span>' : `<span class="csp-mini-chip ${tlsRes.grade === 'F' ? 'is-danger' : tlsRes.score >= 85 ? 'is-good' : 'is-risk'}">TLS Score ${tlsRes.score}/100 · Grade ${esc(tlsRes.grade)}</span>`}
      </div>
      ${tlsBody}
    </div>`;
}

document.getElementById('scan-btn').addEventListener('click', scanSingle);
document.getElementById('url-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') scanSingle();
});

async function scanSingle() {
  const rawInput = document.getElementById('url-input').value.trim();
  if (!rawInput) return;
  const followRedirects = document.getElementById('follow-redirects').checked;
  const includeTls = Boolean(scanIncludeTlsEl && scanIncludeTlsEl.checked);
  const headersText = document.getElementById('custom-headers').value.trim();
  const customHeaders = headersText ? headersText.split('\n').filter(h => h.trim()) : [];

  const hasExplicitScheme = /^https?:\/\//i.test(rawInput);
  const loadingTextEl = document.getElementById('scan-loading-text');
  const resultsTitleEl = document.getElementById('scan-results-title');

  if (hasExplicitScheme) {
    scanDualResult = null;
    scanTlsResult = null;
    if (loadingTextEl) loadingTextEl.textContent = includeTls ? 'Scanning HTTP Headers & TLS/SSL…' : 'Scanning…';
    if (resultsTitleEl) resultsTitleEl.textContent = includeTls ? 'Results — HTTP Headers + TLS / SSL' : 'Results';
    showLoading('scan');
    try {
      const tlsTarget = rawInput.replace(/^http:\/\/([^/:]+):80(\/|$)/i, 'https://$1$2');
      const [result, tlsRes] = await Promise.all([
        invoke('scan_url', { url: rawInput, followRedirects, customHeaders }),
        includeTls ? invoke('scan_tls', { target: tlsTarget }) : Promise.resolve(null),
      ]);
      scanResult = result;
      scanTlsResult = tlsRes;
      if (result.error && (!tlsRes || tlsRes.error)) {
        showError('scan', tlsRes && tlsRes.error ? `${result.error}\nTLS/SSL: ${tlsRes.error}` : result.error);
        return;
      }
      const headersHTML = result.error
        ? `<div class="error-message">${ICONS.alert}<span>${esc(result.error)}</span></div>`
        : renderSingleResult(result);
      showResults('scan', tlsRes ? renderCombinedScanWithTls(headersHTML, tlsRes, 'HTTP Headers') : headersHTML);
      await saveTlsHistory(tlsRes);
      if (!result.error) {
        await invoke('save_to_history', { url: rawInput, result });
      }
    } catch (err) {
      scanTlsResult = null;
      showError('scan', err.toString());
    }
    return;
  }

  // Bare domain / host without http:// or https:// -> scan BOTH HTTP & HTTPS and split side-by-side (+ TLS if checked)
  const cleanTarget = rawInput.replace(/^:\/\/+/, '').replace(/^\/+/, '');
  if (!cleanTarget) return;
  const httpUrl = `http://${cleanTarget}`;
  const httpsUrl = `https://${cleanTarget}`;

  scanResult = null;
  scanTlsResult = null;
  if (loadingTextEl) loadingTextEl.textContent = includeTls ? 'Scanning HTTP, HTTPS & TLS/SSL…' : 'Scanning HTTP & HTTPS…';
  if (resultsTitleEl) resultsTitleEl.textContent = includeTls ? 'Results — HTTP vs HTTPS + TLS / SSL' : 'Results — HTTP vs HTTPS';
  showLoading('scan');

  try {
    const [httpRes, httpsRes, tlsRes] = await Promise.all([
      invoke('scan_url', { url: httpUrl, followRedirects, customHeaders }),
      invoke('scan_url', { url: httpsUrl, followRedirects, customHeaders }),
      includeTls ? invoke('scan_tls', { target: cleanTarget }) : Promise.resolve(null),
    ]);

    if (httpRes.error && httpsRes.error && (!tlsRes || tlsRes.error)) {
      scanDualResult = null;
      scanTlsResult = null;
      showError('scan', `HTTP (${httpUrl}): ${httpRes.error}\nHTTPS (${httpsUrl}): ${httpsRes.error}${tlsRes && tlsRes.error ? `\nTLS/SSL: ${tlsRes.error}` : ''}`);
      return;
    }

    scanDualResult = { target: cleanTarget, httpUrl, httpsUrl, http: httpRes, https: httpsRes };
    scanTlsResult = tlsRes;
    const dualHTML = renderDualProtocolComparison(scanDualResult);
    showResults('scan', tlsRes ? renderCombinedScanWithTls(dualHTML, tlsRes, 'HTTP vs HTTPS') : dualHTML);
    requestAnimationFrame(() => {
      alignPanelElements(document.getElementById('scan-split-http'), document.getElementById('scan-split-https'));
    });

    await saveTlsHistory(tlsRes);
    if (!httpRes.error) {
      try { await invoke('save_to_history', { url: httpUrl, result: httpRes }); } catch {}
    }
    if (!httpsRes.error) {
      try { await invoke('save_to_history', { url: httpsUrl, result: httpsRes }); } catch {}
    }
  } catch (err) {
    scanDualResult = null;
    scanTlsResult = null;
    showError('scan', err.toString());
  }
}

// --- TLS / SSL Native Scanner (testssl Engine) ---

document.getElementById('tls-scan-btn').addEventListener('click', scanTls);
document.getElementById('tls-input').addEventListener('keydown', e => {
  if (e.key === 'Enter') scanTls();
});

async function saveTlsHistory(result) {
  if (!result || result.error) return;
  try {
    await invoke('save_to_history', { url: result.target, result });
  } catch (err) { console.error('Failed to save TLS history:', err); }
}

async function scanTls() {
  const rawInput = document.getElementById('tls-input').value.trim();
  if (!rawInput) return;
  const starttlsMode = document.getElementById('tls-starttls')?.value || 'auto';
  const pqcMode = document.getElementById('tls-pqc-mode')?.value || 'auto';
  const titleEl = document.getElementById('tls-results-title');
  if (titleEl) titleEl.textContent = 'Results — TLS / SSL Audit';
  showLoading('tls');
  try {
    const result = await invoke('scan_tls', {
      target: rawInput,
      starttls: starttlsMode === 'auto' ? null : starttlsMode,
      pqcMode: pqcMode === 'auto' ? null : pqcMode,
    });
    tlsResult = result;
    if (result.error) {
      showError('tls', result.error);
      return;
    }
    if (titleEl) {
      const protoSuffix = result.starttls_protocol ? ` (${result.starttls_protocol.toUpperCase()} STARTTLS)` : '';
      titleEl.textContent = `Results — ${result.host}:${result.port}${protoSuffix}`;
    }
    showResults('tls', renderTlsResult(result));
    await saveTlsHistory(result);
  } catch (err) {
    tlsResult = null;
    showError('tls', err.toString());
  }
}

document.getElementById('export-tls-json-btn').addEventListener('click', async () => {
  if (!tlsResult) return;
  try {
    const report = await invoke('export_tls_report', { result: tlsResult, format: 'json' });
    await downloadText(report, `headerlens-tls-${tlsResult.host || 'report'}.json`, 'application/json');
  } catch (err) { console.error(err); }
});

document.getElementById('export-tls-md-btn').addEventListener('click', async () => {
  if (!tlsResult) return;
  try {
    const report = await invoke('export_tls_report', { result: tlsResult, format: 'markdown' });
    await downloadText(report, `headerlens-tls-${tlsResult.host || 'report'}.md`, 'text/markdown');
  } catch (err) { console.error(err); }
});

async function exportFormattedReport(format, http, tls, baseName) {
  if (!http && !tls) return;
  const isSarif = format === 'sarif';
  const command = isSarif ? 'export_sarif_report' : 'export_html_report';
  const ext = isSarif ? 'sarif.json' : 'html';
  const mime = isSarif ? 'application/sarif+json' : 'text/html';
  const report = await invoke(command, { http: http || null, tls: tls || null });
  await downloadText(report, `${baseName}.${ext}`, mime);
}

document.getElementById('export-tls-html-btn').addEventListener('click', async () => {
  if (!tlsResult) return;
  try {
    await exportFormattedReport('html', null, tlsResult, `headerlens-tls-${tlsResult.host || 'report'}`);
  } catch (err) { console.error(err); }
});

document.getElementById('export-tls-sarif-btn').addEventListener('click', async () => {
  if (!tlsResult) return;
  try {
    await exportFormattedReport('sarif', null, tlsResult, `headerlens-tls-${tlsResult.host || 'report'}`);
  } catch (err) { console.error(err); }
});

// --- Batch Scan (Target file import + Dual HTTP/HTTPS for bare domains + Block UI) ---

const BATCH_STARTTLS_SCHEME_RE = /^(smtp|imap|pop3|ftp|ldap|mysql|postgres|postgresql|xmpp|nntp|lmtp|irc|sieve):\/\//i;
const BATCH_ANY_SCHEME_RE = /^(https?|smtp|imap|pop3|ftp|ldap|mysql|postgres|postgresql|xmpp|nntp|lmtp|irc|sieve):\/\//i;

function parseBatchTargets(rawText) {
  if (!rawText) return [];
  const seen = new Set();
  const out = [];
  const lines = rawText.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    let line = lines[idx].trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    // Handle simple CSV lines (e.g., "example.com,prod" or "1,https://example.com")
    if (line.includes(',')) {
      const cols = line.split(',').map(c => c.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
      const candidate = cols.find(c => BATCH_ANY_SCHEME_RE.test(c) || /^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(\/.*)?$/i.test(c) || /^localhost(:\d+)?/i.test(c));
      if (candidate) line = candidate;
      else if (idx === 0 && /^(url|domain|host|target|site)s?$/i.test(cols[0])) continue;
      else line = cols[0] || '';
    } else if (idx === 0 && /^(url|domain|host|target|site)s?$/i.test(line)) {
      continue;
    }
    if (!line) continue;
    const hasScheme = BATCH_ANY_SCHEME_RE.test(line);
    const normKey = hasScheme ? line : line.replace(/^:\/\/+/, '').replace(/^\/+/, '').toLowerCase();
    if (!normKey || seen.has(normKey)) continue;
    seen.add(normKey);
    out.push(hasScheme ? line : line.replace(/^:\/\/+/, '').replace(/^\/+/, ''));
  }
  return out;
}

function updateBatchTargetCount() {
  const ta = document.getElementById('batch-urls');
  const badge = document.getElementById('batch-target-count');
  const clearBtn = document.getElementById('batch-clear-btn');
  if (!ta || !badge) return;
  const targets = parseBatchTargets(ta.value);
  const dualCount = targets.filter(t => !BATCH_ANY_SCHEME_RE.test(t)).length;
  badge.textContent = dualCount > 0
    ? `${targets.length} target${targets.length === 1 ? '' : 's'} (${dualCount} HTTP+HTTPS)`
    : `${targets.length} target${targets.length === 1 ? '' : 's'}`;
  if (clearBtn) clearBtn.classList.toggle('hidden', !ta.value.trim());
}

function mergeTargetsIntoBatchInput(fileContent) {
  const ta = document.getElementById('batch-urls');
  const existing = parseBatchTargets(ta.value);
  const incoming = parseBatchTargets(fileContent);
  const merged = parseBatchTargets([...existing, ...incoming].join('\n'));
  ta.value = merged.join('\n');
  updateBatchTargetCount();
}

document.getElementById('batch-urls').addEventListener('input', updateBatchTargetCount);

document.getElementById('batch-toggle-headers-btn').addEventListener('click', () => {
  document.getElementById('batch-custom-headers-section').classList.toggle('hidden');
});

document.getElementById('batch-clear-btn').addEventListener('click', () => {
  document.getElementById('batch-urls').value = '';
  updateBatchTargetCount();
});

document.getElementById('batch-load-file-btn').addEventListener('click', async () => {
  try {
    const selected = await window.__TAURI__.dialog.open({
      multiple: false,
      filters: [{ name: 'Target Lists', extensions: ['txt', 'csv', 'list', 'domains', 'log', '*'] }],
    });
    if (selected) {
      const content = await invoke('read_file', { path: selected });
      mergeTargetsIntoBatchInput(content);
    }
  } catch (err) { console.error(err); }
});

function makeBatchFallbackError(url, err) {
  return {
    url,
    error: err.toString(),
    final_url: '',
    status_code: 0,
    http_version: '',
    transport_security: [],
    cors: [],
    cookie_warnings: [],
    present_headers: [],
    missing_headers: [],
    warnings: [],
    all_headers: {},
  };
}

document.getElementById('batch-scan-btn').addEventListener('click', async () => {
  const targets = parseBatchTargets(document.getElementById('batch-urls').value);
  if (!targets.length) return;
  const includeTls = document.getElementById('batch-include-tls').checked;
  const batchPqcModeVal = document.getElementById('batch-pqc-mode')?.value || 'auto';
  const pqcMode = batchPqcModeVal === 'auto' ? null : batchPqcModeVal;
  const followRedirects = document.getElementById('batch-follow-redirects').checked;
  const headersText = document.getElementById('batch-custom-headers').value.trim();
  const customHeaders = headersText ? headersText.split('\n').filter(h => h.trim()) : [];

  showLoading('batch');
  const progressText = document.getElementById('batch-progress-text');
  const progressBar = document.getElementById('batch-progress-bar');
  const progressFill = progressBar.querySelector('.progress-fill');
  progressBar.classList.remove('hidden');
  progressFill.style.width = '0%';

  const entries = [];
  for (let i = 0; i < targets.length; i++) {
    const target = targets[i];
    const isStarttls = BATCH_STARTTLS_SCHEME_RE.test(target);
    const hasScheme = /^https?:\/\//i.test(target);
    progressFill.style.width = `${(i / targets.length) * 100}%`;

    if (isStarttls) {
      progressText.textContent = `Scanning ${i + 1} / ${targets.length} — ${target} (STARTTLS)…`;
      const tls = await invoke('scan_tls', { target, pqcMode }).catch(err => ({ target, error: err.toString() }));
      entries.push({ kind: 'tls', target, tls });
      await saveTlsHistory(tls);
      continue;
    }

    progressText.textContent = hasScheme
      ? `Scanning ${i + 1} / ${targets.length} — ${target}…`
      : `Scanning ${i + 1} / ${targets.length} — ${target} (HTTP & HTTPS)…`;

    if (includeTls) progressText.textContent += ' + TLS / SSL';
    const tlsTarget = target.replace(/^http:\/\/([^/:]+):80(\/|$)/i, 'https://$1$2');
    const tlsPending = includeTls
      ? invoke('scan_tls', { target: tlsTarget, pqcMode }).catch(err => ({ target: tlsTarget, error: err.toString() }))
      : Promise.resolve(null);

    if (hasScheme) {
      try {
        const result = await invoke('scan_url', { url: target, followRedirects, customHeaders });
        entries.push({ kind: 'single', target, result });
        if (!result.error) {
          try { await invoke('save_to_history', { url: target, result }); } catch {}
        }
      } catch (err) {
        entries.push({ kind: 'single', target, result: makeBatchFallbackError(target, err) });
      }
    } else {
      const httpUrl = `http://${target}`;
      const httpsUrl = `https://${target}`;
      const [httpRes, httpsRes] = await Promise.all([
        invoke('scan_url', { url: httpUrl, followRedirects, customHeaders }).catch(e => makeBatchFallbackError(httpUrl, e)),
        invoke('scan_url', { url: httpsUrl, followRedirects, customHeaders }).catch(e => makeBatchFallbackError(httpsUrl, e)),
      ]);
      entries.push({ kind: 'dual', target, httpUrl, httpsUrl, http: httpRes, https: httpsRes });
      if (!httpRes.error) {
        try { await invoke('save_to_history', { url: httpUrl, result: httpRes }); } catch {}
      }
      if (!httpsRes.error) {
        try { await invoke('save_to_history', { url: httpsUrl, result: httpsRes }); } catch {}
      }
    }
    if (includeTls) {
      const tls = await tlsPending;
      entries[entries.length - 1].tls = tls;
      await saveTlsHistory(tls);
    }
  }
  progressFill.style.width = '100%';
  batchResults = entries;
  showResults('batch', renderBatchHTML(entries));
});

document.getElementById('export-batch-json-btn').addEventListener('click', async () => {
  if (!batchResults) return;
  try {
    await downloadText(JSON.stringify(batchResults, null, 2), 'headerlens-batch-report.json', 'application/json');
  } catch (err) { console.error(err); }
});

document.getElementById('export-batch-md-btn').addEventListener('click', async () => {
  if (!batchResults) return;
  let md = '# HeaderLens — Batch Security Audit Report\n\n';
  for (const item of batchResults) {
    if (item.kind === 'tls') {
      md += `## ${item.target} (TLS / STARTTLS)\n\n`;
      if (item.tls?.error) {
        md += `Error: ${item.tls.error}\n\n`;
      } else if (item.tls) {
        try { md += (await invoke('export_tls_report', { result: item.tls, format: 'markdown' })) + '\n\n'; } catch {}
      }
      continue;
    }
    if (item.kind === 'dual') {
      md += `## ${item.target} (HTTP vs HTTPS)\n\n`;
      md += `### HTTP (${item.httpUrl})\n\n`;
      if (item.http.error) {
        md += `Error: ${item.http.error}\n\n`;
      } else {
        try { md += (await invoke('export_report', { result: item.http, format: 'markdown' })) + '\n\n'; } catch {}
      }
      md += `### HTTPS (${item.httpsUrl})\n\n`;
      if (item.https.error) {
        md += `Error: ${item.https.error}\n\n`;
      } else {
        try { md += (await invoke('export_report', { result: item.https, format: 'markdown' })) + '\n\n'; } catch {}
      }
      md += '---\n\n';
    } else {
      const result = item.result || item;
      if (result.error) {
        md += `## ${result.url || item.target}\n\nError: ${result.error}\n\n---\n\n`;
      } else {
        try {
          const report = await invoke('export_report', { result, format: 'markdown' });
          md += report + '\n---\n\n';
        } catch {}
      }
    }
    if (item.tls) {
      md += `### TLS / SSL (${item.target})\n\n`;
      if (item.tls.error) md += `Error: ${item.tls.error}\n\n`;
      else md += (await invoke('export_tls_report', { result: item.tls, format: 'markdown' })) + '\n\n';
    }
  }
  try {
    await downloadText(md, 'headerlens-batch-report.md', 'text/markdown');
  } catch (err) { console.error(err); }
});

// --- File Import ---

document.getElementById('browse-file-btn').addEventListener('click', async () => {
  try {
    const selected = await window.__TAURI__.dialog.open({
      multiple: false,
      filters: [{ name: 'Headers & testssl.sh Reports', extensions: ['txt', 'headers', 'http', 'log', 'json', 'csv', 'html', 'htm', '*'] }],
    });
    if (selected) {
      const content = await invoke('read_file', { path: selected });
      document.getElementById('file-content').value = content;
    }
  } catch (err) { console.error(err); }
});

document.getElementById('file-scan-btn').addEventListener('click', async () => {
  const content = document.getElementById('file-content').value.trim();
  if (!content) return;
  fileResult = null;
  showLoading('file');
  try {
    const format = document.getElementById('file-format').value;
    const label = document.getElementById('file-label').value.trim();
    if (format === 'testssl' || (format === 'auto' && TestsslImport.looksLike(content))) {
      const report = TestsslImport.parse(content, label);
      fileResult = report;
      showResults('file', renderImportedTestssl(report));
      for (const target of report.targets) {
        try { await invoke('save_to_history', { url: target.target, result: target }); }
        catch (err) { console.error('Failed to save imported TLS report:', err); }
      }
      return;
    }
    const result = await invoke('scan_file', { content });
    if (label) {
      result.url = label;
      result.final_url = label;
    }
    fileResult = result;
    if (result.error) {
      showError('file', result.error);
      return;
    }
    showResults('file', renderSingleResult(result));
    const historyUrl = label || `file: ${content.split('\n')[0].substring(0, 80)}`;
    await invoke('save_to_history', { url: historyUrl, result });
  } catch (err) {
    showError('file', err.toString());
  }
});

// --- File drag & drop (HTML5 + Tauri native drag-drop events) ---

function fileTabActive() {
  return document.getElementById('tab-file').classList.contains('active');
}

function batchTabActive() {
  return document.getElementById('tab-batch').classList.contains('active');
}

function loadDroppedFileName(name, content) {
  document.getElementById('file-content').value = content;
  const labelInput = document.getElementById('file-label');
  if (!labelInput.value.trim() && name) labelInput.value = name;
}

(function initFileDrop() {
  const dz = document.getElementById('file-drop-zone');
  const bdz = document.getElementById('batch-drop-zone');

  ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => {
    e.preventDefault();
    e.stopPropagation();
    if (fileTabActive()) dz.classList.add('drag-over');
  }));
  dz.addEventListener('dragleave', e => {
    e.preventDefault();
    e.stopPropagation();
    if (e.relatedTarget && dz.contains(e.relatedTarget)) return;
    dz.classList.remove('drag-over');
  });
  dz.addEventListener('drop', e => {
    e.preventDefault();
    e.stopPropagation();
    dz.classList.remove('drag-over');
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!file || !fileTabActive()) return;
    const reader = new FileReader();
    reader.onload = () => loadDroppedFileName(file.name, String(reader.result || ''));
    reader.readAsText(file);
  });

  if (bdz) {
    ['dragenter', 'dragover'].forEach(ev => bdz.addEventListener(ev, e => {
      e.preventDefault();
      e.stopPropagation();
      if (batchTabActive()) bdz.classList.add('drag-over');
    }));
    bdz.addEventListener('dragleave', e => {
      e.preventDefault();
      e.stopPropagation();
      if (e.relatedTarget && bdz.contains(e.relatedTarget)) return;
      bdz.classList.remove('drag-over');
    });
    bdz.addEventListener('drop', e => {
      e.preventDefault();
      e.stopPropagation();
      bdz.classList.remove('drag-over');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (!file || !batchTabActive()) return;
      const reader = new FileReader();
      reader.onload = () => mergeTargetsIntoBatchInput(String(reader.result || ''));
      reader.readAsText(file);
    });
  }

  // Tauri delivers OS-level file drops as events when dragDropEnabled is on (default).
  try {
    const tauriEvent = window.__TAURI__ && window.__TAURI__.event;
    if (tauriEvent && tauriEvent.listen) {
      tauriEvent.listen('tauri://drag-enter', () => {
        if (fileTabActive()) dz.classList.add('drag-over');
        if (bdz && batchTabActive()) bdz.classList.add('drag-over');
      });
      tauriEvent.listen('tauri://drag-over', () => {
        if (fileTabActive()) dz.classList.add('drag-over');
        if (bdz && batchTabActive()) bdz.classList.add('drag-over');
      });
      tauriEvent.listen('tauri://drag-leave', () => {
        dz.classList.remove('drag-over');
        if (bdz) bdz.classList.remove('drag-over');
      });
      tauriEvent.listen('tauri://drag-drop', async e => {
        dz.classList.remove('drag-over');
        if (bdz) bdz.classList.remove('drag-over');
        const paths = e.payload && e.payload.paths;
        if (!paths || !paths.length) return;
        if (fileTabActive()) {
          try {
            const content = await invoke('read_file', { path: paths[0] });
            loadDroppedFileName(paths[0].split(/[\\/]/).pop(), content);
          } catch (err) { console.error(err); }
        } else if (batchTabActive()) {
          try {
            const chunks = await Promise.all(paths.map(p => invoke('read_file', { path: p })));
            mergeTargetsIntoBatchInput(chunks.join('\n'));
          } catch (err) { console.error(err); }
        }
      });
    }
  } catch (err) { console.error(err); }
})();

// --- Export & copy (scan + file + headers table) ---

document.addEventListener('click', async (e) => {
  const combinedViewBtn = e.target.closest('.scan-combined-tab');
  if (combinedViewBtn) {
    const view = combinedViewBtn.dataset.scanView;
    const bar = combinedViewBtn.closest('.scan-combined-bar');
    if (bar) {
      bar.querySelectorAll('.scan-combined-tab').forEach(b => {
        b.setAttribute('aria-selected', b === combinedViewBtn ? 'true' : 'false');
      });
    }
    const hPane = document.getElementById('scan-combined-headers-pane');
    const tPane = document.getElementById('scan-combined-tls-pane');
    const tDivider = tPane ? tPane.querySelector('.scan-tls-divider') : null;
    if (hPane) hPane.classList.toggle('hidden', view === 'tls');
    if (tPane) tPane.classList.toggle('hidden', view === 'headers');
    if (tDivider) tDivider.classList.toggle('hidden', view === 'tls');
    if (view !== 'tls') {
      requestAnimationFrame(() => {
        alignPanelElements(document.getElementById('scan-split-http'), document.getElementById('scan-split-https'));
      });
    }
    return;
  }

  const jsonBtn = e.target.closest('.export-json-btn');
  if (jsonBtn) {
    const inScanTab = Boolean(jsonBtn.closest('#tab-scan'));
    if (inScanTab && scanDualResult) {
      const payload = {
        target: scanDualResult.target,
        http: scanDualResult.http,
        https: scanDualResult.https,
        ...(scanTlsResult ? { tls_ssl: scanTlsResult } : {}),
      };
      try {
        await downloadText(JSON.stringify(payload, null, 2), scanTlsResult ? 'headerlens-full-audit.json' : 'headerlens-http-vs-https.json', 'application/json');
      } catch (err) { console.error(err); }
      return;
    }
    const result = inScanTab ? scanResult : fileResult;
    if (!result) return;
    if (inScanTab && scanTlsResult) {
      const payload = { http_headers: result, tls_ssl: scanTlsResult };
      try {
        await downloadText(JSON.stringify(payload, null, 2), 'headerlens-full-audit.json', 'application/json');
      } catch (err) { console.error(err); }
      return;
    }
    try {
      const report = await invoke('export_report', { result, format: 'json' });
      await downloadText(report, 'headerlens-report.json', 'application/json');
    } catch (err) { console.error(err); }
    return;
  }

  const importedExport = e.target.closest('.file-export-json-btn, .file-export-md-btn');
  if (importedExport && fileResult?.source === 'testssl.sh') {
    const markdown = importedExport.classList.contains('file-export-md-btn');
    try {
      await downloadText(markdown ? importedTestsslMarkdown(fileResult) : JSON.stringify(fileResult, null, 2),
        `headerlens-testssl-report.${markdown ? 'md' : 'json'}`, markdown ? 'text/markdown' : 'application/json');
    } catch (err) { console.error(err); }
    return;
  }

  const mdBtn = e.target.closest('.export-md-btn, .file-export-md-btn');
  if (mdBtn) {
    const inScanTab = Boolean(mdBtn.closest('#tab-scan'));
    if (inScanTab && scanDualResult) {
      try {
        let md = `# HeaderLens — HTTP vs HTTPS${scanTlsResult ? ' + TLS/SSL' : ''} Audit (${scanDualResult.target})\n\n`;
        md += `## HTTP (${scanDualResult.httpUrl})\n\n`;
        if (scanDualResult.http.error) {
          md += `Error: ${scanDualResult.http.error}\n\n`;
        } else {
          md += (await invoke('export_report', { result: scanDualResult.http, format: 'markdown' })) + '\n\n';
        }
        md += `---\n\n## HTTPS (${scanDualResult.httpsUrl})\n\n`;
        if (scanDualResult.https.error) {
          md += `Error: ${scanDualResult.https.error}\n\n`;
        } else {
          md += (await invoke('export_report', { result: scanDualResult.https, format: 'markdown' })) + '\n';
        }
        if (scanTlsResult) {
          md += `\n---\n\n`;
          md += scanTlsResult.error
            ? `## TLS / SSL Audit\n\nError: ${scanTlsResult.error}\n`
            : (await invoke('export_tls_report', { result: scanTlsResult, format: 'markdown' })) + '\n';
        }
        await downloadText(md, scanTlsResult ? 'headerlens-full-audit.md' : 'headerlens-http-vs-https.md', 'text/markdown');
      } catch (err) { console.error(err); }
      return;
    }
    const result = inScanTab ? scanResult : fileResult;
    if (!result) return;
    try {
      let report = await invoke('export_report', { result, format: 'markdown' });
      if (inScanTab && scanTlsResult) {
        report += `\n\n---\n\n`;
        report += scanTlsResult.error
          ? `## TLS / SSL Audit\n\nError: ${scanTlsResult.error}\n`
          : await invoke('export_tls_report', { result: scanTlsResult, format: 'markdown' });
      }
      await downloadText(report, inScanTab && scanTlsResult ? 'headerlens-full-audit.md' : 'headerlens-report.md', 'text/markdown');
    } catch (err) { console.error(err); }
    return;
  }

  const fileJsonBtn = e.target.closest('.file-export-json-btn');
  if (fileJsonBtn) {
    if (!fileResult) return;
    try {
      const report = await invoke('export_report', { result: fileResult, format: 'json' });
      await downloadText(report, 'headerlens-report.json', 'application/json');
    } catch (err) { console.error(err); }
    return;
  }

  const structuredExportBtn = e.target.closest('.export-html-btn, .export-sarif-btn');
  if (structuredExportBtn) {
    const inScanTab = Boolean(structuredExportBtn.closest('#tab-scan'));
    if (!inScanTab) return;
    const format = structuredExportBtn.classList.contains('export-sarif-btn') ? 'sarif' : 'html';
    const http = scanDualResult
      ? (scanDualResult.https && !scanDualResult.https.error ? scanDualResult.https : scanDualResult.http)
      : scanResult;
    const tls = scanTlsResult && !scanTlsResult.error ? scanTlsResult : null;
    if (!http && !tls) return;
    const baseName = tls ? 'headerlens-full-audit' : 'headerlens-report';
    try {
      await exportFormattedReport(format, http, tls, baseName);
    } catch (err) { console.error(err); }
    return;
  }

  const toggleRawBtn = e.target.closest('.toggle-raw-headers-btn');
  if (toggleRawBtn) {
    const section = toggleRawBtn.closest('.result-section');
    if (!section) return;
    const tableBox = section.querySelector('.table-scroll');
    const rawBox = section.querySelector('.raw-http-scroll');
    if (!tableBox || !rawBox) return;
    const showRaw = rawBox.classList.contains('hidden');
    tableBox.classList.toggle('hidden', showRaw);
    rawBox.classList.toggle('hidden', !showRaw);
    toggleRawBtn.classList.toggle('active', showRaw);
    toggleRawBtn.setAttribute('aria-pressed', showRaw ? 'true' : 'false');

    const grid = section.closest('.compare-grid');
    if (grid) {
      const panels = grid.querySelectorAll('.compare-panel');
      if (panels.length === 2) {
        requestAnimationFrame(() => alignPanelElements(panels[0], panels[1]));
      }
    }
    return;
  }

  const copyBtn = e.target.closest('.copy-headers-btn');
  if (copyBtn) {
    const section = copyBtn.closest('.result-section');
    const rawBox = section ? section.querySelector('.raw-http-scroll') : null;
    let text = '';
    if (rawBox && !rawBox.classList.contains('hidden') && rawBox.dataset.rawHttp) {
      text = rawBox.dataset.rawHttp;
    } else {
      const rows = section ? section.querySelectorAll('.headers-table tbody tr') : [];
      if (!rows.length) return;
      text = Array.from(rows).map(r => {
        const cells = r.querySelectorAll('td');
        if (cells.length < 2) return '';
        const rawVal = cells[1].dataset.rawValue !== undefined ? cells[1].dataset.rawValue : cells[1].textContent.trim();
        return `${cells[0].textContent.trim()}: ${rawVal}`;
      }).filter(Boolean).join('\n');
    }
    if (!text) return;
    await copyText(text);
    const label = copyBtn.querySelector('.copy-label');
    if (label) {
      label.textContent = 'Copied';
      copyBtn.classList.add('copied');
      setTimeout(() => { label.textContent = 'Copy'; copyBtn.classList.remove('copied'); }, 1400);
    }
    return;
  }

  const jumpTlsBtn = e.target.closest('.jump-tls-btn');
  if (jumpTlsBtn) {
    const targetUrl = jumpTlsBtn.dataset.tlsTarget || '';
    const tlsInput = document.getElementById('tls-input');
    const tlsTab = document.getElementById('tab-btn-tls');
    if (tlsInput && tlsTab && targetUrl) {
      tlsInput.value = targetUrl;
      activateTab(tlsTab);
      window.scrollTo({ top: 0, behavior: 'smooth' });
      scanTls();
    }
    return;
  }

  const cspTrigger = e.target.closest('.csp-clickable-row');
  if (cspTrigger) {
    openInspectorFromEl(cspTrigger);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    const cspTrigger = e.target.closest && e.target.closest('.csp-clickable-row');
    if (cspTrigger && e.target === cspTrigger) {
      e.preventDefault();
      openInspectorFromEl(cspTrigger);
    }
  }
});

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch {}
    ta.remove();
  }
}

// --- Compare ---

document.querySelectorAll('.compare-headers-toggle').forEach(btn => {
  btn.addEventListener('click', () => {
    document.getElementById(btn.dataset.target).classList.toggle('hidden');
  });
});

document.getElementById('compare-file-toggle-headers-btn').addEventListener('click', () => {
  document.getElementById('compare-file-custom-headers-section').classList.toggle('hidden');
});

document.querySelectorAll('.compare-mode').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.compare-mode').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.compare-mode-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('[data-compare-action], [data-compare-options]').forEach(action => action.classList.toggle('hidden', (action.dataset.compareAction || action.dataset.compareOptions) !== btn.dataset.mode));
    document.getElementById(`compare-mode-${btn.dataset.mode}`).classList.add('active');
    document.getElementById('compare-results').classList.add('hidden');
    if (btn.dataset.mode === 'history') loadCompareHistoryPicker();
    if (btn.dataset.mode === 'hist-vs-hist') loadHistVsHistPickers();
  });
});

// --- Compare History Pickers (URL vs History + History vs History) ---

let compareHistoryCache = [];
let selectedHistoryEntry = null;
let selectedHvhEntryA = null;
let selectedHvhEntryB = null;

function renderHistoryPickerItems(listEl, searchInputEl, entries, getSelected, onSelect) {
  const query = ((searchInputEl && searchInputEl.value) || '').toLowerCase();
  const filtered = query ? entries.filter(e => e.url.toLowerCase().includes(query)) : entries;
  if (!filtered.length) {
    listEl.innerHTML = emptyState('inbox', 'No history entries', query ? 'No entries match your search.' : 'Run a scan first to build history.', true);
    return;
  }
  const currentSel = getSelected();
  listEl.innerHTML = filtered.map(e => {
    const score = e.result.error ? 0 : calculateScore(e.result);
    const chipCls = scoreToChipClass(score, Boolean(e.result.error));
    const sel = currentSel && currentSel.id === e.id ? ' selected' : '';
    const isFile = e.url.startsWith('file:');
    const isHttps = /^https:\/\//i.test(e.url);
    const protoBadge = isFile
      ? '<span class="proto-badge">FILE</span>'
      : `<span class="proto-badge ${isHttps ? 'proto-https' : 'proto-http'}">${isHttps ? 'HTTPS' : 'HTTP'}</span>`;
    return `<div class="compare-hist-item${sel}" data-hist-id="${esc(e.id)}">
      <div class="hist-item-url">${protoBadge} ${esc(e.url)}</div>
      <div class="hist-item-meta">
        <span class="csp-mini-chip ${chipCls}">Score ${score} · ${scoreGrade(score)}</span>
        <span class="csp-mini-chip">${esc(formatDate(e.timestamp))}</span>
      </div>
    </div>`;
  }).join('');

  listEl.querySelectorAll('.compare-hist-item').forEach(el => {
    el.addEventListener('click', () => {
      const chosen = compareHistoryCache.find(e => e.id === el.dataset.histId) || null;
      onSelect(chosen);
      listEl.querySelectorAll('.compare-hist-item').forEach(i => i.classList.remove('selected'));
      el.classList.add('selected');
    });
  });
}

async function loadCompareHistoryPicker() {
  try {
    compareHistoryCache = (await invoke('get_history')).filter(e => !isTlsHistory(e));
    renderCompareHistPicker(compareHistoryCache);
  } catch (err) { console.error(err); }
}

function renderCompareHistPicker(entries) {
  renderHistoryPickerItems(
    document.getElementById('compare-hist-list'),
    document.getElementById('compare-hist-search'),
    entries,
    () => selectedHistoryEntry,
    chosen => { selectedHistoryEntry = chosen; }
  );
}

async function loadHistVsHistPickers() {
  try {
    compareHistoryCache = (await invoke('get_history')).filter(e => !isTlsHistory(e));
    renderHvhPickerA();
    renderHvhPickerB();
  } catch (err) { console.error(err); }
}

function renderHvhPickerA() {
  renderHistoryPickerItems(
    document.getElementById('compare-hvh-list-a'),
    document.getElementById('compare-hvh-search-a'),
    compareHistoryCache,
    () => selectedHvhEntryA,
    chosen => { selectedHvhEntryA = chosen; }
  );
}

function renderHvhPickerB() {
  renderHistoryPickerItems(
    document.getElementById('compare-hvh-list-b'),
    document.getElementById('compare-hvh-search-b'),
    compareHistoryCache,
    () => selectedHvhEntryB,
    chosen => { selectedHvhEntryB = chosen; }
  );
}

document.getElementById('compare-hist-search').addEventListener('input', () => {
  renderCompareHistPicker(compareHistoryCache);
});
document.getElementById('compare-hvh-search-a').addEventListener('input', renderHvhPickerA);
document.getElementById('compare-hvh-search-b').addEventListener('input', renderHvhPickerB);

async function saveCompareHttpHistory(side) {
  const scans = side.isDual ? [side.http, side.https] : [side];
  for (const scan of scans) {
    if (!scan.result || scan.result.error) continue;
    try {
      await invoke('save_to_history', { url: scan.label?.startsWith('file:') ? scan.label : scan.result.url || scan.label, result: scan.result });
    } catch (err) { console.error('Failed to save Compare history:', err); }
  }
}

async function scanCompareUrlSide(rawInput, followRedirects, customHeaders, includeTls = false) {
  const target = rawInput.replace(/^http:\/\/([^/:]+):80(\/|$)/i, 'https://$1$2');
  const [side, tls] = await Promise.all([
    scanCompareHttpSide(rawInput, followRedirects, customHeaders),
    includeTls ? invoke('scan_tls', { target }).catch(err => ({ target, error: err.toString() })) : Promise.resolve(null),
  ]);
  await saveCompareHttpHistory(side);
  if (tls) {
    side.tls = tls;
    await saveTlsHistory(tls);
  }
  return side;
}

async function scanCompareHttpSide(rawInput, followRedirects, customHeaders) {
  const hasExplicitScheme = /^https?:\/\//i.test(rawInput);
  if (hasExplicitScheme) {
    const result = await invoke('scan_url', { url: rawInput, followRedirects, customHeaders }).catch(err => makeBatchFallbackError(rawInput, err));
    return {
      isDual: false,
      label: result.final_url || rawInput,
      result,
    };
  }
  const cleanTarget = rawInput.replace(/^:\/\/+/, '').replace(/^\/+/, '');
  const httpUrl = `http://${cleanTarget}`;
  const httpsUrl = `https://${cleanTarget}`;
  const [httpRes, httpsRes] = await Promise.all([
    invoke('scan_url', { url: httpUrl, followRedirects, customHeaders }).catch(err => makeBatchFallbackError(httpUrl, err)),
    invoke('scan_url', { url: httpsUrl, followRedirects, customHeaders }).catch(err => makeBatchFallbackError(httpsUrl, err)),
  ]);
  const defaultProto = httpsRes.error && !httpRes.error ? 'http' : 'https';
  return {
    isDual: true,
    target: cleanTarget,
    activeProto: defaultProto,
    http: { label: httpRes.final_url || httpUrl, result: httpRes },
    https: { label: httpsRes.final_url || httpsUrl, result: httpsRes },
  };
}

function makeSingleCompareSide(result, label) {
  return { isDual: false, label, result };
}

function resolveCompareSide(side) {
  if (!side.isDual) return { label: side.label, result: side.result };
  return side.activeProto === 'http' ? side.http : side.https;
}

let currentCompareState = null;

function buildCompareProtoTabsHTML(sideKey, side) {
  if (!side.isDual) return '';
  const httpRes = side.http.result;
  const httpsRes = side.https.result;
  const sHttp = httpRes.error ? 'ERR' : calculateScore(httpRes);
  const sHttps = httpsRes.error ? 'ERR' : calculateScore(httpsRes);
  return `
    <div class="compare-proto-tabs" role="tablist" aria-label="Protocol selector">
      <button type="button" role="tab" class="compare-proto-tab" data-compare-side="${sideKey}" data-proto="http" aria-selected="${side.activeProto === 'http' ? 'true' : 'false'}">
        HTTP <span class="proto-tab-score">${sHttp}</span>
      </button>
      <button type="button" role="tab" class="compare-proto-tab" data-compare-side="${sideKey}" data-proto="https" aria-selected="${side.activeProto === 'https' ? 'true' : 'false'}">
        HTTPS <span class="proto-tab-score">${sHttps}</span>
      </button>
    </div>`;
}

function compareTlsDetail(tls, re, field) {
  if (!tls || tls.error) return null;
  const list = Array.isArray(tls[field || 'fs_details']) ? tls[field || 'fs_details'] : [];
  return list.find(item => re.test(item.label || '')) || null;
}

/// Serialise client simulations as id -> "protocol / cipher" so two sides can be diffed.
function compareClientSimMap(tls) {
  const map = {};
  if (!tls || tls.error) return map;
  (tls.client_simulations || []).forEach(sim => {
    if (!sim || !sim.model_matched) return;
    map[sim.id] = (sim.predicted_protocol || sim.protocol || '') + ' / ' + (sim.predicted_openssl_cipher || sim.predicted_cipher || sim.cipher || '');
  });
  return map;
}

function compareVulnMap(tls) {
  const map = {};
  if (!tls || tls.error) return map;
  (tls.vulnerabilities || []).forEach(v => { if (v && v.id) map[v.id] = v.status; });
  return map;
}

function extractCompareTlsMetrics(side) {
  const tls = side && side.tls;
  const blank = {
    scoreGrade: '—', protocol: '—', cipher: '—', kx: '—', pqcReadiness: '—',
    pqcStatus: 'info', isPqcKx: false, protocols: '—', curves: '—', sigAlgs: '—',
    sigAlgs13: '—', hsts: '—', hstsStatus: 'info', vulns: '—', vulnsStatus: 'info',
    bestPractices: '—', bestStatus: 'info', cert: '—', certStatus: 'info',
    zeroRtt: '—', zeroRttStatus: 'info', extensions: '—',
    vulnMap: {}, clientMap: {},
  };
  if (!tls) return Object.assign({}, blank, { scoreGrade: 'Not Scanned' });
  if (tls.error) return Object.assign({}, blank, { scoreGrade: 'Error', pqcStatus: 'insecure' });
  const fsDetails = Array.isArray(tls.fs_details) ? tls.fs_details : [];
  const kxEntry = fsDetails.find(item => /Negotiated Key Exchange Group/i.test(item.label || ''));
  const kx = tls.negotiated_kx_group || (kxEntry && kxEntry.value) || '—';
  const pqcEntry = fsDetails.find(item => /PQC Readiness/i.test(item.label || ''));
  const isPqcKx = /ML-?KEM|KYBER|SNTRUP/i.test(kx);
  const protocols = (tls.protocols || []).filter(p => p.supported).map(p => p.protocol).join(', ') || '—';
  const curvesEntry = fsDetails.find(item => /Supported Elliptic Curves/i.test(item.label || ''));
  const sigEntry = fsDetails.find(item => /TLS 1\.2 Signature Algorithms/i.test(item.label || ''));
  const sig13Entry = fsDetails.find(item => /TLS 1\.3 Signature Algorithms/i.test(item.label || ''));
  const extEntry = compareTlsDetail(tls, /TLS Extensions Negotiated/i, 'server_defaults');
  const rttEntry = compareTlsDetail(tls, /0-RTT/i, 'server_defaults');
  const hsts = tls.hsts || {};
  const vulns = Array.isArray(tls.vulnerabilities) ? tls.vulnerabilities : [];
  const vulnerable = vulns.filter(v => v.status === 'vulnerable').length;
  const potential = vulns.filter(v => v.status === 'potentially_vulnerable').length;
  const bps = Array.isArray(tls.best_practices) ? tls.best_practices : [];
  const bpPassed = bps.filter(b => b.passed).length;
  const cert = tls.certificate || {};
  const certLabel = cert.issuer ? (cert.issuer + (cert.issuer_org ? ' (' + cert.issuer_org + ')' : '')) : '—';
  const certStatus = cert.trusted === false ? 'warning' : cert.days_remaining != null && cert.days_remaining < 30 ? 'warning' : 'secure';
  return {
    scoreGrade: tls.score != null ? tls.score + '/100 · ' + (tls.grade || '—') : '—',
    protocol: tls.negotiated_protocol || '—',
    cipher: tls.negotiated_cipher || '—',
    kx,
    pqcReadiness: (pqcEntry && pqcEntry.value) || '—',
    pqcStatus: (pqcEntry && pqcEntry.status) || (isPqcKx ? 'secure' : 'info'),
    isPqcKx,
    protocols,
    curves: curvesEntry ? curvesEntry.value : '—',
    sigAlgs: sigEntry ? sigEntry.value : '—',
    sigAlgs13: sig13Entry ? sig13Entry.value : '—',
    hsts: hsts.checked ? (hsts.present ? (hsts.value || 'present') : 'Not set') : '—',
    hstsStatus: hsts.status || 'info',
    vulns: vulns.length ? vulnerable + ' vulnerable · ' + potential + ' potential' : '—',
    vulnsStatus: vulnerable ? 'insecure' : potential ? 'warning' : 'secure',
    bestPractices: bps.length ? bpPassed + '/' + bps.length + ' passed' : '—',
    bestStatus: bps.length ? (bpPassed === bps.length ? 'secure' : 'warning') : 'info',
    cert: certLabel,
    certStatus,
    extensions: extEntry ? extEntry.value : '—',
    zeroRtt: rttEntry ? rttEntry.value : '—',
    zeroRttStatus: rttEntry ? rttEntry.status : 'info',
    vulnMap: compareVulnMap(tls),
    clientMap: compareClientSimMap(tls),
  };
}

/// Only ids present on both sides can be compared; a side that never produced an id (older
/// report, or a profile it did not model) must not show up as "X -> undefined".
function compareMapDiff(a, b) {
  const common = Object.keys(a).filter(id => Object.prototype.hasOwnProperty.call(b, id));
  const items = common.filter(id => a[id] !== b[id]).map(id => id + ': ' + a[id] + ' → ' + b[id]);
  return { items, identical: items.length === 0, total: common.length };
}

function compareVulnDiff(a, b) {
  return compareMapDiff(a, b);
}

function compareClientDiff(a, b) {
  return compareMapDiff(a, b);
}

/// A comparison cell uses the same chip renderer as the TLS tab, so lists split into neutral
/// chips and a leading summary keeps the row colour.
function compareTlsCell(value, status) {
  if (value === '—' || value == null || value === '') return '<span class="csp-mini-chip is-more">—</span>';
  return renderTlsDetailChips({ value: value, status: status || 'info' });
}

function compareDiffChips(diff, emptyLabel, max) {
  const limit = max || 6;
  if (diff.identical) return '<span class="csp-mini-chip is-good">' + esc(emptyLabel) + '</span>';
  const shown = diff.items.slice(0, limit).map(item => '<span class="csp-mini-chip is-risk">' + esc(item) + '</span>').join('');
  const more = diff.items.length > limit ? '<span class="csp-mini-chip is-more">+' + (diff.items.length - limit) + ' more</span>' : '';
  return shown + more;
}

function renderCompareTlsDiffCard(sideA, sideB, labelA, labelB) {
  const a = extractCompareTlsMetrics(sideA);
  const b = extractCompareTlsMetrics(sideB);
  const rows = [
    { label: 'Score / Grade', valA: a.scoreGrade, valB: b.scoreGrade, statusA: 'info', statusB: 'info' },
    { label: 'Protocol', valA: a.protocol, valB: b.protocol, statusA: 'info', statusB: 'info' },
    { label: 'Cipher', valA: a.cipher, valB: b.cipher, statusA: 'info', statusB: 'info' },
    { label: 'Protocols offered', valA: a.protocols, valB: b.protocols, statusA: 'info', statusB: 'info' },
    { label: 'Key Exchange (PQC)', valA: a.kx, valB: b.kx, statusA: a.isPqcKx ? 'secure' : 'info', statusB: b.isPqcKx ? 'secure' : 'info' },
    { label: 'PQC Readiness', valA: a.pqcReadiness, valB: b.pqcReadiness, statusA: a.pqcStatus, statusB: b.pqcStatus },
    { label: 'Curves / Groups', valA: a.curves, valB: b.curves, statusA: 'info', statusB: 'info' },
    { label: 'TLS 1.3 Signatures', valA: a.sigAlgs13, valB: b.sigAlgs13, statusA: 'info', statusB: 'info' },
    { label: 'TLS 1.2 Signatures', valA: a.sigAlgs, valB: b.sigAlgs, statusA: 'info', statusB: 'info' },
    { label: 'TLS extensions', valA: a.extensions, valB: b.extensions, statusA: 'info', statusB: 'info' },
    { label: 'HSTS', valA: a.hsts, valB: b.hsts, statusA: a.hstsStatus, statusB: b.hstsStatus },
    { label: '0-RTT / early data', valA: a.zeroRtt, valB: b.zeroRtt, statusA: a.zeroRttStatus, statusB: b.zeroRttStatus },
    { label: 'Certificate', valA: a.cert, valB: b.cert, statusA: a.certStatus, statusB: b.certStatus },
    { label: 'Vulnerabilities', valA: a.vulns, valB: b.vulns, statusA: a.vulnsStatus, statusB: b.vulnsStatus },
    { label: 'Best practices', valA: a.bestPractices, valB: b.bestPractices, statusA: a.bestStatus, statusB: b.bestStatus },
  ];
  const body = rows.map(row => {
    const same = row.valA === row.valB && row.valA !== '—';
    const diffBadge = row.valA === '—' && row.valB === '—'
      ? '<span class="csp-mini-chip is-more">—</span>'
      : same
        ? '<span class="csp-mini-chip is-good">Match</span>'
        : '<span class="csp-mini-chip is-risk">Diff</span>';
    return '<tr>'
      + '<td class="compare-tls-diff-metric">' + esc(row.label) + '</td>'
      + '<td class="compare-tls-diff-val has-chips">' + compareTlsCell(row.valA, row.statusA) + '</td>'
      + '<td class="compare-tls-diff-val has-chips">' + compareTlsCell(row.valB, row.statusB) + '</td>'
      + '<td>' + diffBadge + '</td>'
      + '</tr>';
  }).join('');

  const vulnDiff = compareVulnDiff(a.vulnMap, b.vulnMap);
  const clientDiff = compareClientDiff(a.clientMap, b.clientMap);
  const extras = ''
    + '<div class="compare-tls-diff-extra">'
    + '<div class="compare-tls-diff-extra-title">Where the two sides differ</div>'
    + '<div class="compare-tls-diff-extra-row"><span class="compare-tls-diff-metric">Vulnerability verdicts (' + vulnDiff.total + ')</span>'
    + '<span class="compare-tls-diff-val has-chips">' + compareDiffChips(vulnDiff, 'identical verdict on every check') + '</span></div>'
    + '<div class="compare-tls-diff-extra-row"><span class="compare-tls-diff-metric">Client predictions (' + clientDiff.total + ')</span>'
    + '<span class="compare-tls-diff-val has-chips">' + compareDiffChips(clientDiff, 'identical prediction on every profile') + '</span></div>'
    + '</div>';
  return ''
    + '<div class="compare-tls-diff-card">'
    + '<div class="compare-tls-diff-title">TLS &amp; PQC Comparison</div>'
    + '<table class="compare-tls-diff-table">'
    + '<thead><tr><th>Metric</th><th>Side A (' + esc(labelA) + ')</th><th>Side B (' + esc(labelB) + ')</th><th>Status</th></tr></thead>'
    + '<tbody>' + body + '</tbody>'
    + '</table>' + extras + '</div>';
}


function renderCompareTlsState(sideA, sideB) {
  const sides = [sideA, sideB];
  const labels = sides.map(side => side.tls?.target || resolveCompareSide(side).label);
  const scores = sides.map(side => side.tls?.error ? null : side.tls?.score ?? null);
  const diff = scores.every(score => score !== null) ? scores[0] - scores[1] : null;
  const summary = sides.map((side, i) => `<div class="vs-side">
    <div class="score-label">${esc(labels[i])}</div>
    <div class="vs-score-row"><span class="score-value">${scores[i] === null ? 'ERR' : scores[i]}</span>
    ${scores[i] === null ? '' : `<span class="grade-badge grade-sm">${esc(side.tls.grade)}</span>`}</div>
    </div>`);
  document.getElementById('compare-summary').innerHTML = summary[0]
    + `<div class="compare-arrow"><div class="vs-badge">VS</div><div class="vs-diff">${diff === null ? 'TLS / SSL Error' : diff === 0 ? 'Equal' : diff > 0 ? `A +${diff}` : `B +${Math.abs(diff)}`}</div></div>` + summary[1]
    + renderCompareTlsDiffCard(sideA, sideB, labels[0], labels[1]);
  sides.forEach((side, i) => {
    document.getElementById(`compare-panel-${i === 0 ? 'a' : 'b'}`).innerHTML = renderBatchTls(side.tls || { error: 'TLS / SSL was not scanned.' });
  });
  document.getElementById('compare-loading').classList.add('hidden');
  document.getElementById('compare-results').classList.remove('hidden');
  requestAnimationFrame(alignComparePanels);
}

function renderCompareState() {
  if (!currentCompareState) return;
  const { sideA, sideB } = currentCompareState;
  const hasTls = Boolean(sideA.tls || sideB.tls);
  document.getElementById('compare-result-views').classList.toggle('hidden', !hasTls);
  document.querySelectorAll('[data-compare-view]').forEach(button => button.setAttribute('aria-selected', String(button.dataset.compareView === (currentCompareState.view || 'headers'))));
  if (hasTls && currentCompareState.view === 'tls') {
    renderCompareTlsState(sideA, sideB);
    return;
  }
  const curA = resolveCompareSide(sideA);
  const curB = resolveCompareSide(sideB);

  const scoreA = curA.result.error ? 0 : calculateScore(curA.result);
  const scoreB = curB.result.error ? 0 : calculateScore(curB.result);
  const clsA = curA.result.error ? 'score-bad' : (scoreA >= 70 ? 'score-good' : scoreA >= 40 ? 'score-ok' : 'score-bad');
  const clsB = curB.result.error ? 'score-bad' : (scoreB >= 70 ? 'score-good' : scoreB >= 40 ? 'score-ok' : 'score-bad');
  const diff = scoreA - scoreB;
  const diffText = curA.result.error && curB.result.error
    ? 'Both Error'
    : curA.result.error
      ? 'B Wins'
      : curB.result.error
        ? 'A Wins'
        : diff > 0
          ? `A +${diff}`
          : diff < 0
            ? `B +${Math.abs(diff)}`
            : 'Equal';
  const diffCls = curA.result.error && !curB.result.error
    ? clsB
    : curB.result.error && !curA.result.error
      ? clsA
      : diff > 0
        ? clsA
        : diff < 0
          ? clsB
          : '';

  document.getElementById('compare-summary').innerHTML = `
    <div class="vs-side">
      ${buildCompareProtoTabsHTML('sideA', sideA)}
      <div class="score-label" title="${esc(curA.label)}">${esc(curA.label)}</div>
      <div class="vs-score-row">
        <span class="score-value ${clsA}">${curA.result.error ? 'ERR' : scoreA}</span>
        ${curA.result.error ? '' : `<span class="grade-badge grade-sm ${clsA}">${scoreGrade(scoreA)}</span>`}
      </div>
    </div>
    <div class="compare-arrow">
      <div class="vs-badge">VS</div>
      <div class="vs-diff ${diffCls}">${diffText}</div>
    </div>
    <div class="vs-side">
      ${buildCompareProtoTabsHTML('sideB', sideB)}
      <div class="score-label" title="${esc(curB.label)}">${esc(curB.label)}</div>
      <div class="vs-score-row">
        <span class="score-value ${clsB}">${curB.result.error ? 'ERR' : scoreB}</span>
        ${curB.result.error ? '' : `<span class="grade-badge grade-sm ${clsB}">${scoreGrade(scoreB)}</span>`}
      </div>
    </div>`;

  const eitherDual = sideA.isDual || sideB.isDual;
  const renderPanel = (sideKey, side, cur) => {
    const protoBar = side.isDual
      ? `<div class="compare-proto-bar">
          <span class="compare-proto-domain" title="${esc(side.target)}">${esc(side.target)}</span>
          ${buildCompareProtoTabsHTML(sideKey, side)}
        </div>`
      : eitherDual
        ? `<div class="compare-proto-bar">
            <span class="compare-proto-domain" title="${esc(cur.label)}">${esc(cur.label)}</span>
            <span class="csp-mini-chip">Fixed Source</span>
          </div>`
        : '';
    const body = cur.result.error
      ? `<div class="error-message">${ICONS.alert}<span>${esc(cur.result.error)}</span></div>`
      : renderSingleResult(cur.result);
    return protoBar + body;
  };

  document.getElementById('compare-panel-a').innerHTML = renderPanel('sideA', sideA, curA);
  document.getElementById('compare-panel-b').innerHTML = renderPanel('sideB', sideB, curB);

  document.getElementById('compare-loading').classList.add('hidden');
  document.getElementById('compare-results').classList.remove('hidden');
  requestAnimationFrame(alignComparePanels);
}

document.getElementById('tab-compare').addEventListener('click', (e) => {
  const viewButton = e.target.closest('[data-compare-view]');
  if (viewButton && currentCompareState) {
    currentCompareState.view = viewButton.dataset.compareView;
    renderCompareState();
    return;
  }
  const protoTab = e.target.closest('.compare-proto-tab');
  if (!protoTab || !currentCompareState) return;
  const sideKey = protoTab.dataset.compareSide;
  const proto = protoTab.dataset.proto;
  if (currentCompareState[sideKey] && currentCompareState[sideKey].isDual && (proto === 'http' || proto === 'https')) {
    if (currentCompareState[sideKey].activeProto !== proto) {
      currentCompareState[sideKey].activeProto = proto;
      renderCompareState();
    }
  }
});

document.getElementById('compare-hist-btn').addEventListener('click', async () => {
  const url = document.getElementById('compare-hist-url').value.trim();
  if (!url) return;
  if (!selectedHistoryEntry) {
    alert('Please select a history entry to compare against.');
    return;
  }
  const followRedirects = document.getElementById('compare-hist-follow-redirects').checked;
  const headersText = document.getElementById('compare-hist-custom-headers').value.trim();
  const customHeaders = headersText ? headersText.split('\n').filter(h => h.trim()) : [];
  const histLabel = `${selectedHistoryEntry.url} (${formatDate(selectedHistoryEntry.timestamp)})`;

  document.getElementById('compare-loading').classList.remove('hidden');
  document.getElementById('compare-results').classList.add('hidden');

  try {
    const sideA = await scanCompareUrlSide(url, followRedirects, customHeaders);
    const sideB = makeSingleCompareSide(selectedHistoryEntry.result, histLabel);
    currentCompareState = { sideA, sideB };
    renderCompareState();
  } catch (err) {
    showCompareError(err.toString());
  }
});

document.getElementById('compare-hvh-btn').addEventListener('click', () => {
  if (!selectedHvhEntryA || !selectedHvhEntryB) {
    alert('Please select both History Entry A and History Entry B to compare.');
    return;
  }
  const labelA = `${selectedHvhEntryA.url} (${formatDate(selectedHvhEntryA.timestamp)})`;
  const labelB = `${selectedHvhEntryB.url} (${formatDate(selectedHvhEntryB.timestamp)})`;
  currentCompareState = {
    sideA: makeSingleCompareSide(selectedHvhEntryA.result, labelA),
    sideB: makeSingleCompareSide(selectedHvhEntryB.result, labelB),
  };
  renderCompareState();
});

document.getElementById('compare-browse-btn').addEventListener('click', async () => {
  try {
    const selected = await window.__TAURI__.dialog.open({
      multiple: false,
      filters: [{ name: 'Text Files', extensions: ['txt', 'headers', 'http', 'log', '*'] }],
    });
    if (selected) {
      const content = await invoke('read_file', { path: selected });
      document.getElementById('compare-file-content').value = content;
    }
  } catch (err) { console.error(err); }
});

function showCompareError(msg) {
  currentCompareState = null;
  document.getElementById('compare-result-views').classList.add('hidden');
  document.getElementById('compare-loading').classList.add('hidden');
  document.getElementById('compare-results').classList.remove('hidden');
  document.getElementById('compare-summary').innerHTML = `<div class="error-message">${ICONS.alert}<span>${esc(msg)}</span></div>`;
  document.getElementById('compare-panel-a').innerHTML = '';
  document.getElementById('compare-panel-b').innerHTML = '';
}

// Measure every paired element first, then write the shared height back. Interleaving
// offsetHeight reads with style writes forces a synchronous layout per element, so a compare
// panel with N sections used to cost O(N) reflows; batching keeps it at one per selector.
function measurePairHeights(listA, listB) {
  const count = Math.min(listA.length, listB.length);
  const heights = new Array(count);
  for (let i = 0; i < count; i++) heights[i] = [listA[i].offsetHeight, listB[i].offsetHeight];
  return heights;
}

function alignPanelElements(panelA, panelB) {
  if (!panelA || !panelB) return;
  const stacked = window.innerWidth <= 880;

  // Always align top summary blocks (.score-hero and .meta-info)
  for (const selector of ['.score-hero', '.meta-info']) {
    const listA = panelA.querySelectorAll(selector);
    const listB = panelB.querySelectorAll(selector);
    listA.forEach(el => { el.style.minHeight = ''; });
    listB.forEach(el => { el.style.minHeight = ''; });
    if (stacked) continue;
    const heights = measurePairHeights(listA, listB);
    for (let i = 0; i < heights.length; i++) {
      const h = Math.max(heights[i][0], heights[i][1]) + 'px';
      listA[i].style.minHeight = h;
      listB[i].style.minHeight = h;
    }
  }

  // Only align paired .result-section heights when neither creates a large empty void (<= 110px diff)
  const secA = panelA.querySelectorAll('.result-section');
  const secB = panelB.querySelectorAll('.result-section');
  secA.forEach(el => { el.style.minHeight = ''; });
  secB.forEach(el => { el.style.minHeight = ''; });
  if (stacked) return;
  const secHeights = measurePairHeights(secA, secB);
  for (let i = 0; i < secHeights.length; i++) {
    const [hA, hB] = secHeights[i];
    if (Math.abs(hA - hB) <= 110) {
      const h = Math.max(hA, hB) + 'px';
      secA[i].style.minHeight = h;
      secB[i].style.minHeight = h;
    }
  }
}

function alignComparePanels() {
  alignPanelElements(
    document.getElementById('compare-panel-a'),
    document.getElementById('compare-panel-b')
  );
}

let alignPanelsScheduled = false;
function scheduleAlignPanels() {
  if (alignPanelsScheduled) return;
  alignPanelsScheduled = true;
  requestAnimationFrame(() => {
    alignPanelsScheduled = false;
    alignComparePanels();
    alignPanelElements(
      document.getElementById('scan-split-http'),
      document.getElementById('scan-split-https')
    );
    document.querySelectorAll('.batch-result-body.open .compare-grid').forEach(grid => {
      const panels = grid.querySelectorAll('.compare-panel');
      if (panels.length === 2) alignPanelElements(panels[0], panels[1]);
    });
  });
}

// A resize drag fires dozens of events per second; one alignment pass per frame is plenty.
window.addEventListener('resize', scheduleAlignPanels);

function renderDualProtocolComparison(dual, idPrefix = 'scan-split') {
  const { httpUrl, httpsUrl, http: resHttp, https: resHttps } = dual;
  const scoreHttp = resHttp.error ? 0 : calculateScore(resHttp);
  const scoreHttps = resHttps.error ? 0 : calculateScore(resHttps);
  const clsHttp = resHttp.error ? 'score-bad' : (scoreHttp >= 70 ? 'score-good' : scoreHttp >= 40 ? 'score-ok' : 'score-bad');
  const clsHttps = resHttps.error ? 'score-bad' : (scoreHttps >= 70 ? 'score-good' : scoreHttps >= 40 ? 'score-ok' : 'score-bad');

  const diff = scoreHttps - scoreHttp;
  const diffText = resHttp.error
    ? 'HTTPS Only'
    : resHttps.error
      ? 'HTTP Only'
      : diff > 0
        ? `HTTPS +${diff}`
        : diff < 0
          ? `HTTP +${Math.abs(diff)}`
          : 'Equal';
  const diffCls = resHttps.error && !resHttp.error
    ? clsHttp
    : diff > 0 || (resHttp.error && !resHttps.error)
      ? clsHttps
      : diff < 0
        ? clsHttp
        : '';

  const labelHttp = resHttp.final_url || httpUrl;
  const labelHttps = resHttps.final_url || httpsUrl;

  return `
    <div class="compare-summary">
      <div class="vs-side">
        <div class="vs-side-proto"><span class="proto-badge proto-http">HTTP</span></div>
        <div class="score-label" title="${esc(labelHttp)}">${esc(labelHttp)}</div>
        <div class="vs-score-row">
          <span class="score-value ${clsHttp}">${resHttp.error ? 'ERR' : scoreHttp}</span>
          ${resHttp.error ? '' : `<span class="grade-badge grade-sm ${clsHttp}">${scoreGrade(scoreHttp)}</span>`}
        </div>
      </div>
      <div class="compare-arrow">
        <div class="vs-badge">VS</div>
        <div class="vs-diff ${diffCls}">${diffText}</div>
      </div>
      <div class="vs-side">
        <div class="vs-side-proto"><span class="proto-badge proto-https">HTTPS</span></div>
        <div class="score-label" title="${esc(labelHttps)}">${esc(labelHttps)}</div>
        <div class="vs-score-row">
          <span class="score-value ${clsHttps}">${resHttps.error ? 'ERR' : scoreHttps}</span>
          ${resHttps.error ? '' : `<span class="grade-badge grade-sm ${clsHttps}">${scoreGrade(scoreHttps)}</span>`}
        </div>
      </div>
    </div>
    <div class="compare-grid">
      <div class="compare-panel" id="${esc(idPrefix)}-http">
        <div class="split-col-banner is-http">
          <span class="proto-badge proto-http">Plain HTTP</span>
          <span class="split-col-url" title="${esc(labelHttp)}">${esc(labelHttp)}</span>
        </div>
        ${resHttp.error
          ? `<div class="error-message">${ICONS.alert}<span>${esc(resHttp.error)}</span></div>`
          : renderSingleResult(resHttp)}
      </div>
      <div class="compare-panel" id="${esc(idPrefix)}-https">
        <div class="split-col-banner is-https">
          <span class="proto-badge proto-https">Encrypted HTTPS</span>
          <span class="split-col-url" title="${esc(labelHttps)}">${esc(labelHttps)}</span>
        </div>
        ${resHttps.error
          ? `<div class="error-message">${ICONS.alert}<span>${esc(resHttps.error)}</span></div>`
          : renderSingleResult(resHttps)}
      </div>
    </div>`;
}

document.getElementById('compare-btn').addEventListener('click', async () => {
  const urlA = document.getElementById('compare-url-a').value.trim();
  const urlB = document.getElementById('compare-url-b').value.trim();
  if (!urlA || !urlB) return;
  const includeTls = document.getElementById('compare-include-tls').checked;
  const followRedirects = document.getElementById('compare-follow-redirects').checked;
  const parseHeaders = id => (document.getElementById(id).value.trim()).split('\n').filter(h => h.trim());
  const customHeadersA = parseHeaders('compare-custom-headers-a');
  const customHeadersB = parseHeaders('compare-custom-headers-b');

  document.getElementById('compare-loading').classList.remove('hidden');
  document.getElementById('compare-results').classList.add('hidden');

  try {
    const [sideA, sideB] = await Promise.all([
      scanCompareUrlSide(urlA, followRedirects, customHeadersA, includeTls),
      scanCompareUrlSide(urlB, followRedirects, customHeadersB, includeTls),
    ]);
    currentCompareState = { sideA, sideB };
    renderCompareState();
  } catch (err) {
    showCompareError(err.toString());
  }
});

document.getElementById('compare-file-btn').addEventListener('click', async () => {
  const url = document.getElementById('compare-file-url').value.trim();
  const content = document.getElementById('compare-file-content').value.trim();
  if (!url || !content) return;
  const followRedirects = document.getElementById('compare-file-follow-redirects').checked;
  const label = document.getElementById('compare-file-label').value.trim() || 'File Headers';
  const fileHeadersText = document.getElementById('compare-file-custom-headers').value.trim();
  const fileCustomHeaders = fileHeadersText ? fileHeadersText.split('\n').filter(h => h.trim()) : [];

  document.getElementById('compare-loading').classList.remove('hidden');
  document.getElementById('compare-results').classList.add('hidden');

  try {
    const [sideA, resultB] = await Promise.all([
      scanCompareUrlSide(url, followRedirects, fileCustomHeaders),
      invoke('scan_file', { content }),
    ]);
    resultB.url = label;
    resultB.final_url = label;
    await saveCompareHttpHistory(makeSingleCompareSide(resultB, `file: ${label}`));
    currentCompareState = {
      sideA,
      sideB: makeSingleCompareSide(resultB, label),
    };
    renderCompareState();
  } catch (err) {
    showCompareError(err.toString());
  }
});

document.getElementById('export-compare-json-btn').addEventListener('click', async () => {
  if (!currentCompareState) return;
  const curA = resolveCompareSide(currentCompareState.sideA);
  const curB = resolveCompareSide(currentCompareState.sideB);
  const payload = {
    sideA: { label: curA.label, result: curA.result, ...(currentCompareState.sideA.tls ? { tls: currentCompareState.sideA.tls } : {}) },
    sideB: { label: curB.label, result: curB.result, ...(currentCompareState.sideB.tls ? { tls: currentCompareState.sideB.tls } : {}) },
  };
  try {
    await downloadText(JSON.stringify(payload, null, 2), 'headerlens-compare-report.json', 'application/json');
  } catch (err) { console.error(err); }
});

document.getElementById('export-compare-md-btn').addEventListener('click', async () => {
  if (!currentCompareState) return;
  const curA = resolveCompareSide(currentCompareState.sideA);
  const curB = resolveCompareSide(currentCompareState.sideB);
  try {
    let md = `# HeaderLens — Side-by-Side Comparison\n\n`;
    md += `## Side A — ${curA.label}\n\n`;
    md += curA.result.error
      ? `Error: ${curA.result.error}\n\n`
      : (await invoke('export_report', { result: curA.result, format: 'markdown' })) + '\n\n';
    md += `---\n\n## Side B — ${curB.label}\n\n`;
    md += curB.result.error
      ? `Error: ${curB.result.error}\n\n`
      : (await invoke('export_report', { result: curB.result, format: 'markdown' })) + '\n';
    for (const [key, label] of [['sideA', 'A'], ['sideB', 'B']]) {
      const tls = currentCompareState[key].tls;
      if (!tls) continue;
      md += `\n\n## Side ${label} — TLS / SSL (${tls.target})\n\n`;
      md += tls.error ? `Error: ${tls.error}\n` : await invoke('export_tls_report', { result: tls, format: 'markdown' });
    }
    await downloadText(md, 'headerlens-compare-report.md', 'text/markdown');
  } catch (err) { console.error(err); }
});

// Enter key triggers the relevant compare action.
[['compare-url-a', 'compare-btn'], ['compare-url-b', 'compare-btn'],
 ['compare-file-url', 'compare-file-btn'], ['compare-hist-url', 'compare-hist-btn']]
  .forEach(([inputId, btnId]) => {
    document.getElementById(inputId).addEventListener('keydown', e => {
      if (e.key === 'Enter') document.getElementById(btnId).click();
    });
  });

async function downloadText(text, filename, mime) {
  if (window.__TAURI__?.dialog?.save) {
    const dotIdx = filename.lastIndexOf('.');
    const ext = dotIdx !== -1 ? filename.slice(dotIdx + 1) : '';
    const filters = ext ? [{ name: ext.toUpperCase(), extensions: [ext] }] : undefined;
    const chosenPath = await window.__TAURI__.dialog.save({ defaultPath: filename, filters });
    if (!chosenPath) return;
    await invoke('save_export_file', { path: chosenPath, content: text });
    return;
  }
  const blob = new Blob([text], { type: mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

// Imported reports preserve testssl.sh observations without inventing native checks.
function importedTestsslStatus(severity) {
  if (severity === 'OK') return 'secure';
  if (['HIGH', 'CRITICAL', 'FATAL'].includes(severity)) return 'insecure';
  if (['LOW', 'MEDIUM', 'WARN'].includes(severity)) return 'warning';
  return 'info';
}

function importedTestsslPresentation(finding) {
  const raw = finding.finding.trim();
  const consoleLine = /^line_\d+$/.test(finding.id);
  if (consoleLine && (raw === finding.category || /^Testing\s[^\n]+$/.test(raw))) return null;
  if (consoleLine) {
    const columns = raw.match(/^(.+?)\s{2,}([\s\S]+)$/)
      || raw.match(/^(.+?)\s+((?:not offered|offered|not vulnerable|VULNERABLE)(?:\b[\s\S]*)?)$/i);
    return columns ? { label: columns[1].trim(), value: columns[2].trim() }
      : { label: finding.category === 'Report header' ? 'Report information' : 'Observation', value: raw };
  }
  const names = {
    SSLv2: 'SSL 2.0', SSLv3: 'SSL 3.0', TLS1: 'TLS 1.0', TLS1_1: 'TLS 1.1', TLS1_2: 'TLS 1.2', TLS1_3: 'TLS 1.3',
    cert_commonName: 'Certificate Common Name', cert_subjectAltName: 'Subject Alternative Names',
    cert_trust: 'Certificate Trust', cert_expirationStatus: 'Certificate Expiration',
    cert_chain_of_trust: 'Certificate Chain of Trust', final_score: 'Final Score', overall_grade: 'Overall Grade',
    cipherlist_NULL: 'NULL Ciphers', cipherlist_aNULL: 'Anonymous Ciphers', cipherlist_EXPORT: 'Export Ciphers',
    cipherlist_LOW: 'Low Strength Ciphers', cipherlist_3DES_IDEA: 'Triple DES / IDEA',
    cipherlist_CBC: 'Block Cipher Mode (CBC)', cipherlist_AEAD: 'AEAD Ciphers', cipherlist_PFS: 'Forward Secrecy Ciphers',
  };
  return { label: names[finding.id] || finding.id.replace(/_/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2'), value: raw };
}

function renderImportedTestssl(report) {
  const targets = report.targets || [report];
  return targets.map(target => {
    const observations = target.findings.map(finding => ({ finding, display: importedTestsslPresentation(finding) })).filter(item => item.display);
    const counts = new Map();
    observations.forEach(({ finding }) => counts.set(finding.severity, (counts.get(finding.severity) || 0) + 1));
    const categories = new Map();
    observations.forEach(item => {
      if (!categories.has(item.finding.category)) categories.set(item.finding.category, []);
      categories.get(item.finding.category).push(item);
    });
    let html = `<div class="meta-info">
      <span class="meta-item"><span class="meta-key">TLS / SSL import</span><span class="meta-val mono">${esc(target.target)}</span></span>
      <span class="meta-item"><span class="meta-key">Source</span><span class="meta-val">testssl.sh ${esc(target.version || '')} · ${esc(target.format.toUpperCase())}</span></span>
      ${target.ip ? `<span class="meta-item"><span class="meta-key">IP</span><span class="meta-val mono">${esc(target.ip)}</span></span>` : ''}
    </div><div class="metric-pills">${[...counts].map(([severity, count]) => `<span class="csp-mini-chip ${tlsStatusChipClass(importedTestsslStatus(severity))}">${esc(severity)} ${count}</span>`).join('')}</div>
    <p class="import-report-note">Imported observations from testssl.sh. No new network scan is run. Missing checks remain unknown; INFO is not a pass.</p>`;
    for (const [category, items] of categories) {
      const statuses = items.map(({ finding }) => importedTestsslStatus(finding.severity));
      const color = statuses.includes('insecure') ? 'red' : statuses.includes('warning') ? 'yellow' : statuses.every(status => status === 'secure') ? 'green' : 'cyan';
      const categoryName = category.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ').replace(/^Testing\s+/i, '');
      html += renderSection(color, 'shield', `${categoryName} (${items.length})`, items.map(({ finding, display }) => {
        const status = importedTestsslStatus(finding.severity);
        const chipClass = tlsStatusChipClass(status);
        const icon = status === 'secure' ? 'check' : status === 'insecure' ? 'xCircle' : status === 'warning' ? 'zap' : 'info';
        const rowClass = status === 'insecure' ? ' is-weak-cipher' : status === 'warning' ? ' is-weak-alg' : '';
        // Same chip treatment as the TLS tab: lists split, a leading summary keeps the colour.
        return `<div class="result-item csp-clickable-row${rowClass}" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(display.label)}" data-inspect-value="${esc(display.value)}" data-inspect-extra="${status}||Imported testssl.sh — ${esc(finding.severity)}||${esc([`Source record: ${finding.id}`, finding.finding, finding.cve, finding.cwe, finding.hint].filter(Boolean).join(' | '))}">
          <div class="item-head"><span class="item-title"><span class="item-icon ${status === 'secure' ? 'ok' : ['warning', 'insecure'].includes(status) ? 'bad' : ''}">${ICONS[icon] || ICONS.lock}</span><span class="result-label">${esc(display.label)}</span></span><span class="csp-inspect-chip">${ICONS.search} Inspect</span></div>
          <div class="result-value csp-summary-chips"><span class="csp-mini-chip ${chipClass}">${esc(finding.severity)}</span>
          ${renderTlsDetailChips({ value: display.value, status })}
          ${[finding.cve, finding.cwe].filter(Boolean).map(value => `<span class="csp-mini-chip">${esc(value)}</span>`).join('')}</div>
        </div>`;
      }));
    }
    return html;
  }).join('');
}

function importedTestsslMarkdown(report) {
  // Escape report text so imported HTML stays text in exported Markdown too.
  const safe = value => String(value || '').replace(/[&<>]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[char])).replace(/([\\`*_{}\[\]#|])/g, '\\$1');
  let markdown = '# HeaderLens — Imported testssl.sh Report\n\n';
  for (const target of report.targets || [report]) {
    markdown += `## ${safe(target.target)}\n\nSource: testssl.sh ${safe(target.version)} (${safe(target.format)})\n\n`;
    for (const finding of target.findings) {
      markdown += `- **${safe(finding.severity)} — ${safe(finding.id)}:** ${safe(finding.finding).replace(/\n/g, '\n  ')}\n`;
      if (finding.cve || finding.cwe) markdown += `  ${safe([finding.cve, finding.cwe].filter(Boolean).join(' · '))}\n`;
      if (finding.hint) markdown += `  Remediation: ${safe(finding.hint)}\n`;
    }
    markdown += '\n';
  }
  return markdown;
}

// --- History ---

document.getElementById('clear-history-btn').addEventListener('click', async () => {
  if (!confirm('Clear all scan history?')) return;
  try { await invoke('clear_history'); loadHistory(); } catch (err) { console.error(err); }
});

let activeHistoryId = null;
let historyCache = [];

document.getElementById('history-search').addEventListener('input', () => {
  renderHistoryList(historyCache);
});

async function loadHistory() {
  try {
    historyCache = await invoke('get_history');
    activeHistoryId = null;
    renderHistoryList(historyCache);
  } catch (err) { console.error(err); }
}

function isTlsHistory(entry) {
  return entry.result.source === 'testssl.sh' || (typeof entry.result.host === 'string' && Array.isArray(entry.result.protocols));
}

function historyScore(entry) {
  if (entry.result.source === 'testssl.sh') return null;
  return entry.result.error ? 0 : isTlsHistory(entry) ? Number(entry.result.score) || 0 : calculateScore(entry.result);
}

function renderHistoryResult(entry) {
  if (entry.result.source === 'testssl.sh') return renderImportedTestssl(entry.result);
  return isTlsHistory(entry) ? renderTlsResult(entry.result) : renderSingleResult(entry.result);
}

function renderHistoryList(history) {
  const container = document.getElementById('history-list');
  const query = (document.getElementById('history-search').value || '').toLowerCase();
  const filtered = query ? history.filter(e => e.url.toLowerCase().includes(query)) : history;

  if (!filtered.length) {
    container.innerHTML = query
      ? emptyState('search', 'No matching results', 'Try a different URL filter.')
      : emptyState('clock', 'No scan history yet', 'Scans you run will appear here, grouped by URL with version history.');
    return;
  }

  const groups = new Map();
  for (const entry of filtered) {
    const key = JSON.stringify([entry.result.source === 'testssl.sh' ? 'testssl' : isTlsHistory(entry) ? 'tls' : 'http', entry.url]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(entry);
  }

  const latestScores = [];
  for (const [, entries] of groups) {
    if (!entries[0].result.error && historyScore(entries[0]) !== null) latestScores.push(historyScore(entries[0]));
  }
  const avgScore = latestScores.length
    ? Math.round(latestScores.reduce((a, b) => a + b, 0) / latestScores.length)
    : 0;
  const avgCls = avgScore >= 70 ? 'mp-green' : avgScore >= 40 ? 'mp-yellow' : 'mp-red';

  let html = `
    <div class="batch-summary-bar">
      <div class="batch-summary-pills">
        <span class="metric-pill mp-neutral">${ICONS.globe} ${groups.size} Target${groups.size === 1 ? '' : 's'}</span>
        <span class="metric-pill mp-neutral">${ICONS.clock} ${filtered.length} Saved Scan${filtered.length === 1 ? '' : 's'}</span>
        ${latestScores.length ? `<span class="metric-pill ${avgCls}">${ICONS.activity} Avg Score: ${avgScore}/100</span>` : ''}
      </div>
    </div>`;

  for (const [groupKey, entries] of groups) {
    const latest = entries[0];
    const url = latest.url;
    const isTls = isTlsHistory(latest);
    const score = historyScore(latest);
    const chipCls = scoreToChipClass(score, Boolean(latest.result.error));
    const isFile = url.startsWith('file:') || latest.result.final_url === '(file)';
    const isHttps = /^https:\/\//i.test(url);
    const protoBadge = isTls
      ? '<span class="proto-badge proto-https">TLS / SSL</span>'
      : isFile
      ? '<span class="proto-badge">FILE</span>'
      : `<span class="proto-badge ${isHttps ? 'proto-https' : 'proto-http'}">${isHttps ? 'HTTPS' : 'HTTP'}</span>`;
    const countBadge = entries.length > 1 ? `<span class="csp-mini-chip is-more">${entries.length} scans</span>` : '';

    html += `
      <div class="history-group" data-url="${esc(groupKey)}">
        <div class="history-entry" data-id="${esc(latest.id)}">
          <div class="batch-head-top">
            <div class="batch-head-left">
              ${protoBadge}
              <span class="history-url">${esc(url)}</span>
              ${countBadge}
            </div>
            <div class="batch-head-right">
              ${latest.result.error
                ? '<span class="csp-mini-chip is-danger">Error</span>'
                : `<span class="csp-mini-chip">${isTls ? '' : 'HTTP '}${isTls ? esc(latest.result.source === 'testssl.sh' ? 'testssl.sh import' : latest.result.negotiated_protocol || 'TLS') : latest.result.status_code}</span>`}
              ${score === null ? '<span class="csp-mini-chip">Imported report</span>' : `<span class="csp-mini-chip ${chipCls}">Score ${score} · ${scoreGrade(score)}</span>`}
              <span class="csp-mini-chip">${esc(formatDate(latest.timestamp))}</span>
              <button class="history-delete" type="button" onclick="event.stopPropagation(); deleteHistoryEntry('${esc(latest.id)}')" title="Delete entry" aria-label="Delete entry">${ICONS.trash}</button>
              <span class="chevron">${ICONS.chevron}</span>
            </div>
          </div>
          <div class="batch-head-chips">${latest.result.source === 'testssl.sh' ? `<span class="csp-mini-chip">${latest.result.findings.length} imported observations</span>` : isTls ? `<span class="csp-mini-chip">${esc(latest.result.negotiated_cipher)}</span>` : buildResultOverviewChips(latest.result)}</div>
        </div>
      </div>`;
  }
  container.innerHTML = html;

  container.querySelectorAll('.history-entry').forEach(el => {
    el.addEventListener('click', () => {
      const group = el.closest('.history-group');
      const url = group.dataset.url;
      const entries = groups.get(url);
      let currentEntry = entries.find(h => h.id === el.dataset.id) || entries[0];
      if (!currentEntry) return;

      const existing = container.querySelector('.history-detail-inline');

      if (activeHistoryId && entries.some(e => e.id === activeHistoryId) && el.classList.contains('selected')) {
        if (existing) existing.remove();
        el.classList.remove('selected');
        activeHistoryId = null;
        return;
      }

      if (existing) existing.remove();
      container.querySelectorAll('.history-entry').forEach(e => e.classList.remove('selected'));

      el.classList.add('selected');
      activeHistoryId = currentEntry.id;

      const detail = document.createElement('div');
      detail.className = 'history-detail-inline';

      let versionsHTML = '';
      if (entries.length > 1) {
        versionsHTML = `<div class="history-versions"><span class="versions-label">Versions:</span>`;
        entries.forEach(e => {
          const s = historyScore(e);
          const c = s === null ? '' : s >= 70 ? 'status-secure' : s >= 40 ? 'status-warning' : 'status-insecure';
          const active = e.id === currentEntry.id ? ' version-active' : '';
          versionsHTML += `<button class="version-btn${active}" type="button" data-version-id="${esc(e.id)}"><span class="${c}">${s === null ? 'Imported report' : `${s} · ${scoreGrade(s)}`}</span> · ${esc(formatDate(e.timestamp))}</button>`;
        });
        versionsHTML += `</div>`;
      } else {
        versionsHTML = `<div class="history-versions"><span class="versions-label">Scanned ${esc(formatDate(currentEntry.timestamp))}</span></div>`;
      }

      const isImportedTestssl = (entry) => entry?.result?.source === 'testssl.sh';
      const syncHistoryExportButtons = () => {
        const imported = isImportedTestssl(currentEntry);
        const htmlBtn = detail.querySelector('.hist-export-html-btn');
        const sarifBtn = detail.querySelector('.hist-export-sarif-btn');
        if (htmlBtn) {
          htmlBtn.disabled = imported;
          htmlBtn.title = imported ? 'HTML export is available for native HeaderLens scans' : '';
        }
        if (sarifBtn) {
          sarifBtn.disabled = imported;
          sarifBtn.title = imported ? 'SARIF export is available for native HeaderLens scans' : '';
        }
      };

      detail.innerHTML = `
        <div class="history-detail-bar">
          ${versionsHTML}
          <div class="export-btns">
            <button class="btn-small hist-export-json-btn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5" /><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" /></svg>Export JSON</button>
            <button class="btn-small hist-export-md-btn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5" /><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" /></svg>Export Markdown</button>
            <button class="btn-small hist-export-html-btn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5" /><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" /></svg>Export HTML</button>
            <button class="btn-small hist-export-sarif-btn" type="button"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11m0 0 4.5-4.5M12 15l-4.5-4.5" /><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" /></svg>Export SARIF</button>
          </div>
        </div>
        <div class="history-detail-content">${renderHistoryResult(currentEntry)}</div>`;

      group.insertAdjacentElement('afterend', detail);
      syncHistoryExportButtons();

      detail.querySelectorAll('.version-btn').forEach(btn => {
        btn.addEventListener('click', () => {
          const vEntry = entries.find(e => e.id === btn.dataset.versionId);
          if (!vEntry) return;
          currentEntry = vEntry;
          activeHistoryId = vEntry.id;
          detail.querySelectorAll('.version-btn').forEach(b => b.classList.remove('version-active'));
          btn.classList.add('version-active');
          detail.querySelector('.history-detail-content').innerHTML = renderHistoryResult(vEntry);
          syncHistoryExportButtons();
        });
      });

      detail.querySelector('.hist-export-json-btn').addEventListener('click', async () => {
        try {
          const report = isImportedTestssl(currentEntry) ? JSON.stringify(currentEntry.result, null, 2) : await invoke(isTlsHistory(currentEntry) ? 'export_tls_report' : 'export_report', { result: currentEntry.result, format: 'json' });
          await downloadText(report, 'headerlens-history-report.json', 'application/json');
        } catch (err) { console.error(err); }
      });

      detail.querySelector('.hist-export-md-btn').addEventListener('click', async () => {
        try {
          const report = isImportedTestssl(currentEntry) ? importedTestsslMarkdown(currentEntry.result) : await invoke(isTlsHistory(currentEntry) ? 'export_tls_report' : 'export_report', { result: currentEntry.result, format: 'markdown' });
          await downloadText(report, 'headerlens-history-report.md', 'text/markdown');
        } catch (err) { console.error(err); }
      });

      detail.querySelector('.hist-export-html-btn').addEventListener('click', async () => {
        if (isImportedTestssl(currentEntry)) return;
        try {
          const isTls = isTlsHistory(currentEntry);
          await exportFormattedReport('html', isTls ? null : currentEntry.result, isTls ? currentEntry.result : null, 'headerlens-history-report');
        } catch (err) { console.error(err); }
      });

      detail.querySelector('.hist-export-sarif-btn').addEventListener('click', async () => {
        if (isImportedTestssl(currentEntry)) return;
        try {
          const isTls = isTlsHistory(currentEntry);
          await exportFormattedReport('sarif', isTls ? null : currentEntry.result, isTls ? currentEntry.result : null, 'headerlens-history-report');
        } catch (err) { console.error(err); }
      });

      detail.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  });
}

window.deleteHistoryEntry = async function(id) {
  try { await invoke('delete_history_entry', { id }); loadHistory(); } catch (err) { console.error(err); }
};

// --- UI Helpers ---

function showLoading(tab) {
  const empty = document.getElementById(`${tab}-empty`);
  if (empty) empty.classList.add('hidden');
  document.getElementById(`${tab}-loading`).classList.remove('hidden');
  document.getElementById(`${tab}-results`).classList.add('hidden');
}

function showResults(tab, html) {
  document.getElementById(`${tab}-loading`).classList.add('hidden');
  const container = document.getElementById(`${tab}-results`);
  container.classList.remove('hidden');
  container.querySelector('.results-content').innerHTML = html;
}

function showError(tab, msg) {
  document.getElementById(`${tab}-loading`).classList.add('hidden');
  const container = document.getElementById(`${tab}-results`);
  container.classList.remove('hidden');
  container.querySelector('.results-content').innerHTML = `<div class="error-message">${ICONS.alert}<span>${esc(msg)}</span></div>`;
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatDate(iso) {
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function calculateScore(result) {
  const total = 11;
  const present = result.present_headers.length;
  const criticals = result.warnings.filter(w => w.severity === 'critical').length;
  return Math.max(0, Math.round((present / total) * 100) - criticals * 15);
}

function scoreGrade(score) {
  return score >= 90 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : score >= 30 ? 'D' : 'F';
}

function scoreBlurb(score) {
  if (score >= 90) return 'Excellent — headers are well hardened.';
  if (score >= 70) return 'Good — a few improvements available.';
  if (score >= 50) return 'Fair — several security gaps found.';
  if (score >= 30) return 'Poor — significant exposure detected.';
  return 'Critical — site is highly exposed.';
}

function emptyState(iconName, title, sub, compact) {
  return `<div class="empty-state${compact ? ' compact' : ''}">
    <div class="empty-icon">${ICONS[iconName]}</div>
    <p class="empty-title">${title}</p>
    ${sub ? `<p class="empty-sub">${sub}</p>` : ''}
  </div>`;
}

// --- Rendering ---

const STATUS_LABELS = { secure: 'Secure', insecure: 'Insecure', warning: 'Warning', info: 'Info' };
const SEVERITY_LABELS = { critical: 'Critical', warning: 'Warning', info: 'Info' };

function renderScoreHero(result, score, scoreClass) {
  const present = result.present_headers.length;
  const missing = result.missing_headers.length;
  const warningCount = result.warnings.length;
  const criticals = result.warnings.filter(w => w.severity === 'critical').length;
  const circumference = 2 * Math.PI * 52;
  const clamped = Math.min(100, Math.max(0, score));
  const offset = (circumference * (1 - clamped / 100)).toFixed(1);

  return `
  <div class="score-hero ${scoreClass}">
    <div class="score-ring-wrap">
      <svg class="score-ring" viewBox="0 0 120 120" aria-hidden="true">
        <circle class="ring-track" cx="60" cy="60" r="52"></circle>
        <circle class="ring-progress" cx="60" cy="60" r="52" stroke-dasharray="${circumference.toFixed(1)}" stroke-dashoffset="${offset}" transform="rotate(-90 60 60)"></circle>
      </svg>
      <div class="score-ring-text"><span class="score-num">${score}</span><span class="score-denom">/100</span></div>
    </div>
    <div class="score-hero-body">
      <div class="score-hero-top">
        <span class="grade-badge ${scoreClass}">${scoreGrade(score)}</span>
        <div>
          <div class="score-hero-title">Security Score</div>
          <div class="score-hero-sub">${scoreBlurb(score)}</div>
        </div>
      </div>
      <div class="metric-pills">
        <span class="metric-pill mp-green">${ICONS.checkCircle} ${present} Present</span>
        <span class="metric-pill mp-red">${ICONS.xCircle} ${missing} Missing</span>
        <span class="metric-pill mp-yellow">${ICONS.zap} ${warningCount} Warnings${criticals ? ` · ${criticals} critical` : ''}</span>
        <span class="metric-pill mp-neutral">${ICONS.activity} ${result.status_code || '—'} · ${esc(result.http_version || 'Unknown')}</span>
      </div>
    </div>
  </div>`;
}

function renderSingleResult(result) {
  const score = calculateScore(result);
  const scoreClass = score >= 70 ? 'score-good' : score >= 40 ? 'score-ok' : 'score-bad';

  let html = renderScoreHero(result, score, scoreClass);

  html += `<div class="meta-info">
    <span class="meta-item"><span class="meta-key">URL</span><span class="meta-val mono">${esc(result.final_url)}</span></span>
    <span class="meta-item"><span class="meta-key">Status</span><span class="meta-val mono">${result.status_code}</span></span>
    <span class="meta-item"><span class="meta-key">HTTP</span><span class="meta-val mono">${esc(result.http_version)}</span></span>
  </div>`;

  const headerEntries = Object.entries(result.all_headers || {});
  if (headerEntries.length > 0) {
    const statusHeaderLine = result.http_version || result.status_code
      ? `${result.http_version || 'HTTP/1.1'} ${result.status_code || ''}`.trim()
      : '';
    const rawPlainText = [
      statusHeaderLine,
      ...headerEntries.map(([k, v]) => `${k}: ${v}`),
    ].filter(Boolean).join('\n');

    html += renderSection('blue', 'list', `All Response Headers (${headerEntries.length})`,
      [
        `<div class="table-scroll"><table class="headers-table"><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>${headerEntries.map(([k, v]) => {
          const { chipsHTML, count } = buildInlineChipsForHeader(k, v);
          return `<tr class="csp-clickable-row" tabindex="0" role="button" data-inspect-kind="raw" data-inspect-name="${esc(k)}" data-inspect-value="${esc(v)}" title="Click to inspect ${esc(k)}">
            <td>${esc(k)}</td>
            <td data-raw-value="${esc(v)}">
              <div class="raw-cell-wrap">
                <div class="csp-summary-chips">${chipsHTML}</div>
                <span class="csp-inspect-chip">${ICONS.search} Inspect${count > 1 ? ` (${count})` : ''}</span>
              </div>
            </td>
          </tr>`;
        }).join('')}</tbody></table></div>`,
        `<div class="raw-http-scroll hidden" data-raw-http="${esc(rawPlainText)}">${renderRawHttpSyntax(result, headerEntries)}</div>`,
      ],
      `<div class="section-actions">
        <button type="button" class="btn-small toggle-raw-headers-btn" aria-pressed="false">${ICONS.code}<span class="raw-btn-label">Raw Data</span></button>
        <button type="button" class="btn-small copy-headers-btn">${ICONS.copy}<span class="copy-label">Copy</span></button>
      </div>`
    );
  } else {
    html += renderSection('blue', 'list', 'All Response Headers (0)', [
      `<div class="section-empty">${ICONS.list}<span>No response headers captured</span></div>`,
    ]);
  }

  const canJumpTls = /^https?:\/\//i.test(result.final_url || '');
  const transportActions = canJumpTls
    ? `<div class="section-actions"><button type="button" class="btn-small jump-tls-btn" data-tls-target="${esc(result.final_url)}" title="Run deep TLS/SSL &amp; X.509 certificate audit">${ICONS.lock}<span>Audit TLS / SSL</span></button></div>`
    : '';

  html += renderSection('blue', 'shield', 'Transport Security', result.transport_security.map(t => {
    const chipCls = t.status === 'secure' ? ' is-good' : t.status === 'insecure' ? ' is-danger' : t.status === 'warning' ? ' is-risk' : '';
    return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="transport" data-inspect-name="${esc(t.label)}" data-inspect-value="${esc(t.value)}" data-inspect-extra="${esc(t.status)}" title="Click to inspect transport check">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${t.status === 'secure' ? 'ok' : t.status === 'insecure' ? 'bad' : ''}">${t.status === 'secure' ? ICONS.check : t.status === 'insecure' ? ICONS.xCircle : ICONS.shield}</span>
          <span class="result-label">${esc(t.label)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        <span class="csp-mini-chip${chipCls}">${esc(t.value)}</span>
      </div>
    </div>`;
  }), transportActions);

  html += renderSection('cyan', 'globe', 'CORS Configuration',
    result.cors.length === 0
      ? [`<div class="section-empty">${ICONS.globe}<span>No CORS headers (same-origin default)</span></div>`]
      : result.cors.map(c => {
          const { chipsHTML, count } = buildInlineChipsForHeader(c.header, c.value);
          return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="cors" data-inspect-name="${esc(c.header)}" data-inspect-value="${esc(c.value)}" title="Click to inspect CORS header">
            <div class="item-head">
              <span class="result-label mono">${esc(c.header)}</span>
              <span class="csp-inspect-chip">${ICONS.search} Inspect${count > 1 ? ` (${count})` : ''}</span>
            </div>
            <div class="result-value csp-summary-chips">${chipsHTML}</div>
          </div>`;
        })
  );

  html += renderSection('magenta', 'cookie', 'Cookie Security',
    result.cookie_warnings.length === 0
      ? [`<div class="section-empty ok">${ICONS.checkCircle}<span>No cookie issues</span></div>`]
      : result.cookie_warnings.map(c => {
          const flags = c.missing_flags.split(',').map(f => f.trim()).filter(Boolean);
          const chips = flags.map(f => `<span class="csp-mini-chip is-risk">Missing: ${esc(f)}</span>`).join('');
          return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="cookie" data-inspect-name="${esc(c.name)}" data-inspect-value="${esc(c.missing_flags)}" title="Click to inspect cookie hardening">
            <div class="item-head">
              <span class="item-title">
                <span class="item-icon bad">${ICONS.cookie}</span>
                <span class="result-label mono header-missing">${esc(c.name)}</span>
              </span>
              <span class="csp-inspect-chip">${ICONS.search} Inspect (${flags.length})</span>
            </div>
            <div class="result-value csp-summary-chips">${chips}</div>
          </div>`;
        })
  );

  html += renderSection('green', 'checkCircle', `Security Headers Present (${result.present_headers.length})`,
    result.present_headers.length === 0
      ? [`<div class="section-empty">${ICONS.xCircle}<span>No security headers present</span></div>`]
      : result.present_headers.map(h => {
          const { chipsHTML, count } = buildInlineChipsForHeader(h.name, h.value);
          return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="present" data-inspect-name="${esc(h.name)}" data-inspect-value="${esc(h.value)}" title="Click to inspect ${esc(h.name)}">
            <div class="item-head">
              <span class="item-title">
                <span class="item-icon ok">${ICONS.check}</span>
                <span class="result-label mono header-present">${esc(h.name)}</span>
              </span>
              <span class="csp-inspect-chip">${ICONS.search} Inspect${count > 1 ? ` (${count})` : ''}</span>
            </div>
            <div class="result-value csp-summary-chips">${chipsHTML}</div>
          </div>`;
        })
  );

  // The section frame follows the docs legend: red only when something is actually missing.
  const missingCls = result.missing_headers.length === 0 ? 'green' : 'red';
  const missingIcon = result.missing_headers.length === 0 ? 'checkCircle' : 'alert';
  html += renderSection(missingCls, missingIcon, `Missing Security Headers (${result.missing_headers.length})`,
    result.missing_headers.length === 0
      ? [`<div class="section-empty ok">${ICONS.checkCircle}<span>None — all recommended headers present</span></div>`]
      : result.missing_headers.map(h => {
          const kb = getHeaderDoc(h.name);
          const recPreview = kb.shortRec || kb.recommended || 'Configure header';
          return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="missing" data-inspect-name="${esc(h.name)}" data-inspect-value="" data-inspect-extra="${esc(h.description)}" title="Click to view explanation & recommended config">
            <div class="item-head">
              <span class="item-title">
                <span class="item-icon bad">${ICONS.xCircle}</span>
                <span class="result-label mono header-missing">${esc(h.name)}</span>
              </span>
              <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
            </div>
            <div class="result-value csp-summary-chips">
              <span class="csp-mini-chip is-danger">Not Set</span>
              <span class="csp-mini-chip is-rec">Recommended: ${esc(recPreview)}</span>
            </div>
          </div>`;
        })
  );

  html += renderSection('yellow', 'zap', `Warnings & Info Leaks (${result.warnings.length})`,
    result.warnings.length === 0
      ? [`<div class="section-empty ok">${ICONS.checkCircle}<span>No warnings or info leaks detected</span></div>`]
      : result.warnings.map(w => {
          const sevCls = w.severity === 'critical' ? 'is-danger' : w.severity === 'warning' ? 'is-risk' : '';
          const rawVal = result.all_headers && result.all_headers[w.header.toLowerCase()] ? result.all_headers[w.header.toLowerCase()] : '';
          return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="warning" data-inspect-name="${esc(w.header)}" data-inspect-value="${esc(w.message)}" data-inspect-extra="${esc(w.severity)}||${esc(rawVal)}" title="Click to inspect warning & fix">
            <div class="item-head">
              <span class="result-label mono status-${w.severity === 'critical' ? 'insecure' : w.severity}">${esc(w.header)}</span>
              <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
            </div>
            <div class="result-value csp-summary-chips">
              <span class="csp-mini-chip ${sevCls}">${SEVERITY_LABELS[w.severity] || 'Info'}</span>
              <span class="csp-mini-chip">${esc(w.message)}</span>
            </div>
          </div>`;
        })
  );

  return html;
}

function tlsScoreBlurb(score, grade) {
  if (grade === 'A+') return 'Exceptional — TLS 1.3, Forward Secrecy, AEAD & trusted certificate.';
  if (score >= 85) return 'Strong — modern TLS configuration with trusted X.509 chain.';
  if (score >= 70) return 'Good — minor legacy cipher or protocol hardening recommended.';
  if (score >= 50) return 'Fair — deprecated protocols or weak ciphers enabled.';
  return 'Critical — untrusted certificate, expired chain, or severe TLS vulnerability.';
}

function tlsStatusChipClass(status) {
  if (status === 'secure') return 'is-good';
  if (status === 'insecure' || status === 'critical') return 'is-danger';
  if (status === 'warning') return 'is-risk';
  return '';
}

function renderRawTlsSyntax(rawSummary) {
  const lines = String(rawSummary || '').split(/\r?\n/);
  let ln = 1;
  return lines.map((line, idx) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return `<div class="raw-http-line"><span class="raw-ln">${ln++}</span><span class="raw-code"></span></div>`;
    }
    if (/^\[.+\]$/.test(trimmed)) {
      return `<div class="raw-http-line is-section"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-section">${esc(trimmed)}</span></span></div>`;
    }
    if (idx < 3 && trimmed.includes(':')) {
      const colonIdx = line.indexOf(':');
      const k = line.slice(0, colonIdx);
      const v = line.slice(colonIdx + 1).trim();
      return `<div class="raw-http-line${idx === 2 ? ' is-status' : ''}"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-proto">${esc(k)}</span><span class="hl-colon">: </span><span class="hl-val">${highlightHttpValueSyntax(v)}</span></span></div>`;
    }
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0 && !trimmed.startsWith('[')) {
      const k = line.slice(0, colonIdx);
      const v = line.slice(colonIdx + 1).trim();
      return `<div class="raw-http-line"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-key">${esc(k)}</span><span class="hl-colon">: </span><span class="hl-val">${highlightHttpValueSyntax(v)}</span></span></div>`;
    }
    return `<div class="raw-http-line"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-val">${highlightHttpValueSyntax(line)}</span></span></div>`;
  }).join('');
}

// Repeated checks share the same finding, evidence and severity in every section.
const TLS_CHECK_PRACTICES = {
  'Forward Secrecy (PFS)': 'BP-10-PFS-RSA',
  'Diffie-Hellman (DHE) Prime Strength': 'BP-06-DHE-2048',
  'Block Cipher Mode (CBC)': 'BP-04-CBC-MODE',
  'MAC Algorithm (HMAC-SHA1 / MD5)': 'BP-05-SHA1-MAC',
  'Weak Encryption Ciphers': 'BP-03-WEAK-CIPHER',
  'CA Trust & Self-Signed Check': 'BP-07-CA-TRUST',
  'Chain of Trust Completeness': 'BP-08-CERT-CHAIN',
  'SAN vs FQDN Verification': 'BP-12-SAN-MATCH',
  'Max Validity Period (<= 398 Days)': 'BP-09-MAX-398D',
};

function tlsPracticeStatus(bp) {
  return bp.passed ? 'secure' : bp.severity === 'critical' ? 'insecure' : 'warning';
}

function renderTlsPracticeChips(bp, includeEvidence = !bp.passed) {
  const cls = tlsStatusChipClass(tlsPracticeStatus(bp));
  const evidence = [...new Set(bp.evidence || [])];
  const showCipherList = !bp.passed && includeEvidence && evidence.length > 0
    && ['BP-03-WEAK-CIPHER', 'BP-04-CBC-MODE', 'BP-05-SHA1-MAC', 'BP-10-PFS-RSA'].includes(bp.id);
  const visibleEvidence = showCipherList ? evidence : evidence.slice(0, 4);
  return (showCipherList ? '' : `<span class="csp-mini-chip ${cls}">${esc(bp.finding)}</span>`)
    + (includeEvidence ? visibleEvidence.map(item => `<span class="csp-mini-chip ${cls}">${esc(item)}</span>`).join('')
      + (!showCipherList && evidence.length > 4 ? `<span class="csp-mini-chip is-more">+${evidence.length - 4} more</span>` : '') : '');
}

function tlsPracticePayload(bp) {
  return esc(JSON.stringify(bp));
}

function renderTlsDetailChips(item) {
  const chipCls = tlsStatusChipClass(item.status);
  const val = String(item.value ?? '');
  if (val.includes(' | ')) {
    const parts = val.split(' | ').map(s => s.trim()).filter(Boolean);
    return parts.map((p, idx) => `<span class="csp-mini-chip${idx === 0 && chipCls ? ' ' + chipCls : ''}">${esc(p)}</span>`).join('');
  }
  if (val.includes(' — ')) {
    const dashIdx = val.indexOf(' — ');
    const prefix = val.slice(0, dashIdx).trim();
    const rest = val.slice(dashIdx + 3).trim();
    const tokens = rest.includes(', ')
      ? rest.split(', ').map(s => s.trim()).filter(Boolean)
      : rest.split(/\s+/).filter(Boolean);
    if (tokens.length >= 2) {
      const maxShown = 6;
      const tail = tokens.slice(0, maxShown).map(t => `<span class="csp-mini-chip">${esc(t)}</span>`).join('')
        + (tokens.length > maxShown ? `<span class="csp-mini-chip is-more">+${tokens.length - maxShown} more</span>` : '');
      return `<span class="csp-mini-chip${chipCls ? ' ' + chipCls : ''}">${esc(prefix)}</span>${tail}`;
    }
  }
  if (val.includes(', ')) {
    const parts = val.split(', ').map(s => s.trim()).filter(Boolean);
    if (parts.length >= 2) {
      const maxShown = 8;
      // A bare token list (cipher suites, curves, signature schemes) carries no per-item
      // verdict. Colouring the first token with the row status reads as a judgement on that
      // token, e.g. X25519 green next to prime256v1 grey although both are simply supported.
      // Only a leading summary sentence keeps the row status colour.
      const isTokenList = parts.every(p => !/\s/.test(p));
      return parts.slice(0, maxShown).map((p, idx) =>
        `<span class="csp-mini-chip${idx === 0 && chipCls && !isTokenList ? ' ' + chipCls : ''}">${esc(p)}</span>`
      ).join('') + (parts.length > maxShown ? `<span class="csp-mini-chip is-more">+${parts.length - maxShown} more</span>` : '');
    }
  }
  return `<span class="csp-mini-chip${chipCls ? ' ' + chipCls : ''}">${esc(val)}</span>`;
}

function renderTlsGenericChecks(items, categoryLabel) {
  return items.map(c => {
    const iconCls = c.status === 'secure' ? 'ok' : (c.status === 'insecure' || c.status === 'warning') ? 'bad' : '';
    const iconSvg = c.status === 'secure'
      ? ICONS.check
      : c.status === 'insecure'
        ? ICONS.xCircle
        : c.status === 'warning'
          ? ICONS.zap
          : ICONS.shield;
    const isWeakCipher = c.status === 'insecure' && /NULL|EXPORT|LOW|3DES|RC4/i.test(c.label);
    const isWeakAlg = !isWeakCipher && (c.status === 'warning' || c.status === 'insecure') && /CBC|SHA-1|No FS|Obsoleted/i.test(c.label);
    const weakMark = isWeakCipher
      ? `<span class="weak-mark is-cipher">${ICONS.alert} WEAK CIPHER</span>`
      : isWeakAlg
        ? `<span class="weak-mark is-alg">${ICONS.zap} WEAK ALGORITHM</span>`
        : '';
    const rowWeakCls = isWeakCipher ? ' is-weak-cipher' : isWeakAlg ? ' is-weak-alg' : '';
    return `<div class="result-item csp-clickable-row${rowWeakCls}" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(c.label)}" data-inspect-value="${esc(c.value)}" data-inspect-extra="${esc(c.status)}||${esc(categoryLabel)}||${esc(c.detail || '')}" title="Click to inspect ${esc(c.label)}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${iconCls}">${iconSvg}</span>
          <span class="result-label">${esc(c.label)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        ${weakMark}
        ${renderTlsDetailChips(c)}
      </div>
    </div>`;
  });
}

const TLS_VULN_STATUSES = new Set([
  'vulnerable',
  'potentially_vulnerable',
  'inconclusive',
  'not_tested',
  'not_vulnerable',
]);

function tlsVulnStatus(v) {
  if (!v) return 'inconclusive';
  if (typeof v.status === 'string' && TLS_VULN_STATUSES.has(v.status)) {
    return v.status;
  }
  if (/potential/i.test(v.summary || '')) return 'potentially_vulnerable';
  if (/not tested/i.test(v.summary || '')) return 'not_tested';
  if (/inconclusive/i.test(v.summary || '')) return 'inconclusive';
  if (v.vulnerable === true) return 'vulnerable';
  if (v.vulnerable === false) return 'not_vulnerable';
  return 'inconclusive';
}

function tlsVulnStatusMeta(status, severity) {
  switch (status) {
    case 'vulnerable':
      return {
        label: 'Vulnerable',
        chipCls: severity === 'critical' ? 'is-danger' : 'is-risk',
        summaryCls: tlsStatusChipClass(severity),
        iconCls: 'bad',
        iconSvg: severity === 'critical' ? ICONS.xCircle : ICONS.zap,
        weakCls: severity === 'critical' ? ' is-weak-cipher' : ' is-weak-alg',
      };
    case 'potentially_vulnerable':
      return {
        label: 'Potentially Vulnerable',
        chipCls: severity === 'critical' ? 'is-danger' : severity === 'warning' ? 'is-risk' : 'is-rec',
        summaryCls: severity === 'critical' ? 'is-danger' : severity === 'warning' ? 'is-risk' : 'is-rec',
        iconCls: (severity === 'warning' || severity === 'critical') ? 'bad' : '',
        iconSvg: (severity === 'warning' || severity === 'critical') ? ICONS.zap : ICONS.shield,
        weakCls: (severity === 'warning' || severity === 'critical') ? ' is-weak-alg' : '',
      };
    case 'inconclusive':
      return {
        label: 'Inconclusive',
        chipCls: 'is-risk',
        summaryCls: 'is-risk',
        iconCls: '',
        iconSvg: ICONS.shield,
        weakCls: '',
      };
    case 'not_tested':
      return {
        label: 'Not Tested',
        chipCls: '',
        summaryCls: '',
        iconCls: '',
        iconSvg: ICONS.shield,
        weakCls: '',
      };
    default:
      return {
        label: 'Not Vulnerable',
        chipCls: 'is-good',
        summaryCls: 'is-good',
        iconCls: 'ok',
        iconSvg: ICONS.check,
        weakCls: '',
      };
  }
}

function renderTlsCertificateSection(cert, chain, host, practiceFor, sectionTitle) {
  const trustStatus = (cert.trusted && !cert.is_self_signed) ? 'secure' : 'insecure';
  const chainStatus = cert.chain_complete ? 'secure' : 'warning';
  const sanStatus = cert.san_match ? 'secure' : 'insecure';
  const lifespanStatus = cert.exceeds_398_days ? 'warning' : 'secure';
  const expStatus = (cert.is_expired || cert.is_not_yet_valid) ? 'insecure' : cert.days_remaining < 30 ? 'warning' : 'secure';
  const keyWeak = cert.key_algorithm === 'RSA' && cert.key_bits > 0 && cert.key_bits < 2048;
  const keyStatus = keyWeak ? 'insecure' : 'secure';
  const sigWeak = /sha1|md5/i.test(cert.signature_algorithm || '');
  const sigStatus = sigWeak ? 'insecure' : 'secure';
  const sctStatus = cert.has_sct ? 'secure' : 'warning';

  const certItems = [
    {
      label: 'CA Trust & Self-Signed Check',
      val: cert.is_self_signed && !cert.trusted
        ? `Self-Signed Certificate (${cert.common_name})`
        : cert.trusted
          ? 'Trusted by Mozilla / WebPKI Root Store'
          : (cert.trust_error || 'Untrusted Certificate Authority'),
      chips: [
        {
          text: cert.is_self_signed && !cert.trusted
            ? 'Self-Signed Certificate'
            : cert.trusted
              ? 'Trusted CA (WebPKI)'
              : 'Untrusted CA',
          cls: tlsStatusChipClass(trustStatus),
        },
        ...(cert.trusted ? [] : [{ text: cert.trust_error || 'Untrusted issuer', cls: 'is-rec' }]),
      ],
      status: trustStatus,
      desc: 'Checks whether the certificate is self-signed or issued by an untrusted CA against Mozilla WebPKI root anchors.',
    },
    {
      label: 'Chain of Trust Completeness',
      val: cert.chain_complete
        ? `Complete (${chain.length} certificates sent)`
        : (cert.chain_issue || 'Incomplete certificate chain'),
      chips: [
        {
          text: cert.chain_complete ? `Complete Chain (${chain.length})` : 'Incomplete Chain',
          cls: tlsStatusChipClass(chainStatus),
        },
        ...(cert.chain_complete ? [] : [{ text: cert.chain_issue, cls: 'is-rec' }]),
      ],
      status: chainStatus,
      desc: 'Verifies that the server sends all required Intermediate CA certificates in the correct order to form a complete Chain of Trust.',
    },
    {
      label: 'SAN vs FQDN Verification',
      val: cert.san_match
        ? `Matched (${host} in SAN)`
        : (cert.sans || []).length === 0
          ? `Missing SAN Extension (CN: ${cert.common_name})`
          : `SAN Mismatch for ${host}`,
      chips: [
        {
          text: cert.san_match ? `SAN Matches ${host}` : ((cert.sans || []).length === 0 ? 'Missing SAN' : `SAN Mismatch (${host})`),
          cls: tlsStatusChipClass(sanStatus),
        },
        { text: `CN: ${cert.common_name}`, cls: '' },
      ],
      status: sanStatus,
      desc: 'Strictly verifies that the certificate subjectAltName (SAN) extension contains an exact or wildcard match for the server FQDN.',
    },
    ...(cert.common_name_wo_sni ? [{
      label: 'Default CN (without SNI)',
      val: cert.common_name_wo_sni,
      chips: [
        { text: cert.common_name_wo_sni, cls: cert.common_name_wo_sni === cert.common_name ? 'is-good' : '' },
        { text: cert.common_name_wo_sni === cert.common_name ? 'Matches SNI CN' : 'CDN / Virtual-Host Default Cert', cls: 'is-rec' },
      ],
      status: 'info',
      desc: 'Default X.509 Common Name presented when a client connects to the IP without the TLS Server Name Indication (SNI) extension (matches testssl.sh cert_commonName_wo_SNI).',
    }] : []),
    {
      label: 'Max Validity Period (<= 398 Days)',
      val: `${cert.validity_days} days total (${cert.exceeds_398_days ? 'Exceeds 398-day limit' : 'Within 398-day limit'})`,
      chips: [
        {
          text: `${cert.validity_days} days lifespan`,
          cls: tlsStatusChipClass(lifespanStatus),
        },
        {
          text: cert.exceeds_398_days ? 'Exceeds 398d Max' : '<= 398 Days Compliant',
          cls: cert.exceeds_398_days ? 'is-risk' : 'is-good',
        },
      ],
      status: lifespanStatus,
      desc: 'CA/Browser Forum Ballot SC31 mandates that TLS server certificates must not have a validity period longer than 398 days.',
    },
    {
      label: 'Expiration Status',
      val: `${cert.not_before} → ${cert.not_after} (${cert.days_remaining} days remaining)`,
      chips: [
        {
          text: cert.is_expired
            ? `Expired (${Math.abs(cert.days_remaining)}d ago)`
            : cert.is_not_yet_valid
              ? 'Not Yet Valid'
              : `${cert.days_remaining} days remaining`,
          cls: tlsStatusChipClass(expStatus),
        },
        { text: `From: ${cert.not_before}`, cls: '' },
        { text: `Until: ${cert.not_after}`, cls: '' },
      ],
      status: expStatus,
      desc: 'X.509 NotBefore and NotAfter timestamps. Renew certificates at least 30 days prior to expiration.',
    },
    {
      label: 'Issuer CA',
      val: `${cert.issuer}${cert.issuer_org ? ` (${cert.issuer_org})` : ''}`,
      chips: [
        { text: cert.issuer, cls: cert.is_self_signed ? 'is-risk' : 'is-good' },
        ...(cert.issuer_org ? [{ text: cert.issuer_org, cls: '' }] : []),
      ],
      status: cert.is_self_signed ? 'warning' : 'secure',
      desc: 'Certificate Authority that issued and digitally signed the server leaf certificate.',
    },
    {
      label: 'Public Key & Signature',
      val: `${cert.key_algorithm} ${cert.key_bits}-bit${cert.rsa_exponent ? ` (e=${cert.rsa_exponent})` : ''} · ${cert.signature_algorithm}`,
      chips: [
        ...(keyWeak ? [{ text: 'WEAK KEY (< 2048-bit)', cls: 'is-danger' }] : []),
        ...(sigWeak ? [{ text: 'WEAK SIG ALGORITHM', cls: 'is-danger' }] : []),
        { text: `${cert.key_algorithm} ${cert.key_bits ? `${cert.key_bits}-bit` : ''}`.trim(), cls: tlsStatusChipClass(keyStatus) },
        ...(cert.rsa_exponent ? [{ text: `e=${cert.rsa_exponent}`, cls: '' }] : []),
        { text: cert.signature_algorithm, cls: tlsStatusChipClass(sigStatus) },
      ],
      status: keyWeak || sigWeak ? 'insecure' : 'secure',
      desc: 'Asymmetric public key strength (minimum RSA 2048-bit or ECDSA P-256/P-384/Ed25519), RSA public exponent, and CA signature hash algorithm.',
    },
    ...(((cert.key_usage && cert.key_usage.length) || (cert.ext_key_usage && cert.ext_key_usage.length)) ? [{
      label: 'Key Usage & Extended Key Usage',
      val: `KU: ${(cert.key_usage || []).join(', ') || '—'} | EKU: ${(cert.ext_key_usage || []).join(', ') || '—'}`,
      chips: [
        ...(cert.key_usage || []).map(u => ({ text: u, cls: 'is-good' })),
        ...(cert.ext_key_usage || []).map(u => ({ text: u, cls: '' })),
      ],
      status: 'secure',
      desc: 'X.509 Key Usage (RFC 5280 §4.2.1.3) and Extended Key Usage (§4.2.1.12) constraints bound to the leaf certificate.',
    }] : []),
    {
      label: 'OCSP Stapling & Must-Staple',
      val: `OCSP Stapling: ${cert.ocsp_stapling ? 'offered' : 'not offered'} | OCSP Must-Staple: ${cert.must_staple ? 'present' : 'not present'}`,
      chips: [
        { text: `OCSP Stapling: ${cert.ocsp_stapling ? 'offered' : 'not offered'}`, cls: cert.ocsp_stapling ? 'is-good' : (cert.must_staple ? 'is-danger' : '') },
        { text: `Must-Staple: ${cert.must_staple ? 'required (RFC 7633)' : 'not set'}`, cls: cert.must_staple ? 'is-good' : 'is-rec' },
      ],
      status: cert.must_staple && !cert.ocsp_stapling ? 'insecure' : cert.ocsp_stapling ? 'secure' : 'info',
      desc: 'Verifies whether the server staples a signed OCSP status response during the TLS handshake (RFC 6066) and whether TLS Feature status_request (Must-Staple, RFC 7633) is enforced.',
    },
    ...(cert.dns_caa !== undefined ? [{
      label: 'DNS CAA Record (RFC 8659)',
      val: (cert.dns_caa && cert.dns_caa.length) ? cert.dns_caa.join(' | ') : 'None (--)',
      chips: (cert.dns_caa && cert.dns_caa.length)
        ? cert.dns_caa.slice(0, 5).map(r => ({ text: r, cls: 'is-good' }))
        : [{ text: '-- (No CAA policy published)', cls: 'is-rec' }],
      status: (cert.dns_caa && cert.dns_caa.length) ? 'secure' : 'info',
      desc: 'DNS Certification Authority Authorization (CAA, TYPE 257) restricts which CAs are permitted to issue TLS certificates for this domain or its parent zone.',
    }] : []),
    ...(cert.is_ev !== undefined ? [{
      label: 'Extended Validation (EV) & Scope',
      val: `EV Policy: ${cert.is_ev ? 'Yes (Extended Validation)' : 'No (DV / OV)'} | Wildcard Match: ${cert.wildcard_trust ? 'Wildcard SAN' : 'Exact FQDN'}`,
      chips: [
        { text: cert.is_ev ? 'Extended Validation (EV)' : 'DV / OV Certificate', cls: cert.is_ev ? 'is-good' : '' },
        { text: cert.wildcard_trust ? 'Wildcard SAN Match' : 'Exact Host Match', cls: '' },
      ],
      status: 'info',
      desc: 'Checks CA/Browser Forum Extended Validation (EV) policy OIDs and whether hostname trust relies on a wildcard (*.domain) vs exact FQDN match.',
    }] : []),
    {
      label: 'Certificate Transparency (SCT)',
      val: cert.has_sct
        ? `Embedded SCTs Present (${cert.sct_count ? `${cert.sct_count} SCTs, ` : ''}RFC 6962)`
        : 'No Embedded SCT Extension',
      chips: [
        { text: cert.has_sct ? `SCT Present${cert.sct_count ? ` (${cert.sct_count})` : ''}` : 'No Embedded SCT', cls: tlsStatusChipClass(sctStatus) },
      ],
      status: sctStatus,
      desc: 'Signed Certificate Timestamps prove the certificate was publicly logged in Certificate Transparency logs.',
    },
    ...(((cert.ocsp_urls && cert.ocsp_urls.length) || (cert.crl_urls && cert.crl_urls.length) || (cert.ca_issuers_urls && cert.ca_issuers_urls.length)) ? [{
      label: 'Revocation & AIA Endpoints',
      val: [
        ...(cert.ocsp_urls || []).map(u => `OCSP: ${u}`),
        ...(cert.crl_urls || []).map(u => `CRL: ${u}`),
        ...(cert.ca_issuers_urls || []).map(u => `CA Issuers: ${u}`),
      ].join(' | '),
      chips: [
        ...(cert.ocsp_urls || []).slice(0, 2).map(u => ({ text: `OCSP: ${u}`, cls: '' })),
        ...(cert.crl_urls || []).slice(0, 2).map(u => ({ text: `CRL: ${u}`, cls: '' })),
        ...(cert.ca_issuers_urls || []).slice(0, 1).map(u => ({ text: `AIA: ${u}`, cls: 'is-rec' })),
      ],
      status: 'info',
      desc: 'Authority Information Access (OCSP Responder & CA Issuers) and CRL Distribution Point URIs embedded in the X.509 certificate.',
    }] : []),
    {
      label: 'Serial & Fingerprints (SHA-256 / SHA-1)',
      val: `SHA-256: ${cert.sha256_fingerprint}${cert.sha1_fingerprint ? ` | SHA-1: ${cert.sha1_fingerprint}` : ''}${cert.serial_hex ? ` | Serial: ${cert.serial_hex}` : ''}`,
      chips: [
        ...(cert.serial_hex ? [{ text: `Serial: ${cert.serial_hex}`, cls: '' }] : []),
        ...(cert.sha1_fingerprint ? [{ text: `SHA-1: ${cert.sha1_fingerprint}`, cls: '' }] : []),
        { text: `SHA-256: ${cert.sha256_fingerprint}`, cls: '' },
      ],
      status: 'info',
      desc: 'Unique CA serial number and cryptographic SHA-256 / SHA-1 fingerprints of the DER-encoded leaf certificate.',
    },
  ];

  const renderedCertRows = certItems.map(original => {
    const bp = practiceFor(original.label);
    const item = bp ? { ...original, val: bp.finding, status: tlsPracticeStatus(bp) } : original;
    const iconCls = item.status === 'secure' ? 'ok' : item.status === 'insecure' ? 'bad' : '';
    const iconSvg = item.status === 'secure' ? ICONS.check : item.status === 'insecure' ? ICONS.xCircle : ICONS.shield;
    const chipsHTML = bp ? renderTlsPracticeChips(bp) : item.chips.map(c => `<span class="csp-mini-chip${c.cls ? ' ' + c.cls : ''}">${esc(c.text)}</span>`).join('');
    return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="${bp ? 'tls-bp' : 'tls'}" data-inspect-name="${esc(item.label)}" data-inspect-value="${esc(item.val)}" data-inspect-extra="${bp ? tlsPracticePayload(bp) : `${esc(item.status)}||X.509 Leaf Certificate||${esc(item.desc)}`}" title="Click to inspect ${esc(item.label)}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${iconCls}">${iconSvg}</span>
          <span class="result-label">${esc(item.label)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">${chipsHTML}</div>
    </div>`;
  });

  if (cert.sans && cert.sans.length > 0) {
    const maxShown = 7;
    const sanChips = cert.sans.slice(0, maxShown).map(s => `<span class="csp-mini-chip">${esc(s)}</span>`);
    if (cert.sans.length > maxShown) {
      sanChips.push(`<span class="csp-mini-chip is-more">+${cert.sans.length - maxShown} more</span>`);
    }
    renderedCertRows.push(`
      <div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="tls-sans" data-inspect-name="Subject Alternative Names (SANs)" data-inspect-value="${esc(cert.sans.join(', '))}" data-inspect-extra="${esc(host)}" title="Click to view all ${cert.sans.length} SAN entries">
        <div class="item-head">
          <span class="item-title">
            <span class="item-icon ok">${ICONS.globe}</span>
            <span class="result-label">Subject Alternative Names</span>
          </span>
          <span class="csp-inspect-chip">${ICONS.search} Inspect (${cert.sans.length})</span>
        </div>
        <div class="result-value csp-summary-chips">${sanChips.join('')}</div>
      </div>`);
  }

  if (cert.pem) {
    renderedCertRows.push(`
      <div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="tls-pem" data-inspect-name="Leaf Certificate PEM (${esc(cert.common_name)})" data-inspect-value="${esc(cert.pem)}" data-inspect-extra="${esc(cert.sha256_fingerprint || '')}" title="Click to view and copy PEM-encoded X.509 certificate">
        <div class="item-head">
          <span class="item-title">
            <span class="item-icon ok">${ICONS.code}</span>
            <span class="result-label">PEM Certificate Export</span>
          </span>
          <span class="csp-inspect-chip">${ICONS.copy} View / Copy PEM</span>
        </div>
        <div class="result-value csp-summary-chips">
          <span class="csp-mini-chip is-good">-----BEGIN CERTIFICATE-----</span>
          <span class="csp-mini-chip is-rec">${cert.pem.length.toLocaleString()} chars · Base64 DER</span>
        </div>
      </div>`);
  }

  const certSecColor = (!cert.trusted || !cert.san_match || cert.is_expired) ? 'red' : (!cert.chain_complete || cert.exceeds_398_days) ? 'yellow' : 'green';
  return renderSection(certSecColor, 'checkCircle', sectionTitle, renderedCertRows);
}

function renderTlsCertChainSection(chain, sectionTitle) {
  return renderSection('magenta', 'list', sectionTitle, chain.map(entry => {
    const validWindow = entry.valid_from ? `${entry.valid_from} -> ${entry.valid_until}` : `Until ${entry.valid_until}`;
    const daysTag = typeof entry.days_remaining === 'number' && entry.valid_from ? ` (${entry.days_remaining}d left)` : '';
    const valStr = `Subject: ${entry.subject} | Issuer: ${entry.issuer}${entry.issuer_org ? ` (${entry.issuer_org})` : ''} | Key: ${entry.key_info} | Signature: ${entry.sig_alg} | Validity: ${validWindow}${daysTag}${entry.sha256_fingerprint ? ` | SHA-256: ${entry.sha256_fingerprint}` : ''}`;
    const inspectKind = entry.pem ? 'tls-pem' : 'tls';
    const inspectVal = entry.pem ? entry.pem : valStr;
    const inspectExtra = entry.pem
      ? `${entry.sha256_fingerprint || ''}||${valStr}`
      : `secure||X.509 Certificate Chain [#${entry.index}]||Certificate #${entry.index} (${entry.role}) signed by ${entry.issuer} using ${entry.sig_alg}.`;
    return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="${inspectKind}" data-inspect-name="[${entry.index}] ${esc(entry.role)} — ${esc(entry.subject)}" data-inspect-value="${esc(inspectVal)}" data-inspect-extra="${esc(inspectExtra)}" title="Click to inspect chain certificate #${entry.index}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ok">${ICONS.shield}</span>
          <span class="result-label mono">[${entry.index}] ${esc(entry.role)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        <span class="csp-mini-chip is-good">${esc(entry.subject)}</span>
        <span class="csp-mini-chip">Issuer: ${esc(entry.issuer)}</span>
        <span class="csp-mini-chip">${esc(entry.key_info)}</span>
        <span class="csp-mini-chip is-rec">Until ${esc(entry.valid_until)}${esc(daysTag)}</span>
        ${entry.sha256_fingerprint ? `<span class="csp-mini-chip">SHA-256: ${esc(entry.sha256_fingerprint.slice(0, 23))}…</span>` : ''}
      </div>
    </div>`;
  }));
}

function renderTlsResult(res) {
  const score = Number(res.score) || 0;
  const grade = res.grade || scoreGrade(score);
  const scoreClass = grade === 'F' ? 'score-bad' : (score >= 70 ? 'score-good' : score >= 45 ? 'score-ok' : 'score-bad');
  const circumference = 2 * Math.PI * 52;
  const clamped = Math.min(100, Math.max(0, score));
  const offset = (circumference * (1 - clamped / 100)).toFixed(1);

  const bpList = res.best_practices || [];
  const practiceFor = label => bpList.find(bp => bp.id === TLS_CHECK_PRACTICES[label]);
  const bpPassed = bpList.filter(b => b.passed).length;
  const bpFailed = bpList.length - bpPassed;
  const vulnList = res.vulnerabilities || [];
  const vulnFindings = vulnList.filter(v => tlsVulnStatus(v) === 'vulnerable' && v.severity !== 'info');
  const potentialWarnings = vulnList.filter(v => tlsVulnStatus(v) === 'potentially_vulnerable' && (v.severity === 'warning' || v.severity === 'critical'));
  const uncertainVulns = vulnList.filter(v => ['potentially_vulnerable', 'inconclusive', 'not_tested'].includes(tlsVulnStatus(v))).length;
  const criticalVulns = vulnFindings.filter(v => v.severity === 'critical').length;
  const certs = (Array.isArray(res.certificates) && res.certificates.length > 0)
    ? res.certificates
    : (res.certificate ? [res.certificate] : []);
  const cert = res.certificate || certs[0] || null;
  const certChains = (Array.isArray(res.cert_chains) && res.cert_chains.length > 0)
    ? res.cert_chains
    : (res.cert_chain && res.cert_chain.length > 0 ? [res.cert_chain] : []);
  const primaryChain = res.cert_chain || certChains[0] || [];
  const rating = res.rating || null;
  const hsts = res.hsts || { checked: false, present: false, value: '', status: 'info', note: '' };

  const protoModern = res.negotiated_protocol === 'TLS 1.3' || res.negotiated_protocol === 'TLS 1.2';
  const certOk = cert && cert.trusted && cert.san_match && !cert.is_expired && !cert.is_not_yet_valid;
  const certPillCls = !cert
    ? 'mp-red'
    : (!certOk ? 'mp-red' : (cert.days_remaining < 30 || cert.exceeds_398_days || !cert.chain_complete) ? 'mp-yellow' : 'mp-green');
  const certPillLabel = !cert
    ? 'No Certificate'
    : cert.is_expired
      ? `Expired (${Math.abs(cert.days_remaining)}d ago)`
      : cert.is_self_signed && !cert.trusted
        ? 'Self-Signed Cert'
        : !cert.trusted
          ? 'Untrusted CA'
          : !cert.san_match
            ? 'SAN Mismatch'
            : `Valid · ${cert.days_remaining}d left`;

  const hstsPillCls = !hsts.checked
    ? 'mp-neutral'
    : hsts.status === 'secure'
      ? 'mp-green'
      : hsts.status === 'warning'
        ? 'mp-yellow'
        : 'mp-red';
  const hstsPillLabel = !hsts.checked
    ? 'HSTS N/A'
    : hsts.present
      ? 'HSTS Present'
      : 'Missing HSTS';

  const ratingStripHTML = rating ? `
      <div class="tls-rating-strip" title="${esc(rating.spec || 'SSL Labs Rating Guide')}">
        <span class="tls-rating-label">SSL Labs 2009r</span>
        <span class="csp-mini-chip ${rating.protocol_score >= 95 ? 'is-good' : rating.protocol_score >= 70 ? 'is-risk' : 'is-danger'}">Protocol 30%: ${rating.protocol_score} (${rating.protocol_weighted})</span>
        <span class="csp-mini-chip ${rating.key_exchange_score >= 90 ? 'is-good' : rating.key_exchange_score >= 70 ? 'is-risk' : 'is-danger'}">Key Exchange 30%: ${rating.key_exchange_score} (${rating.key_exchange_weighted})</span>
        <span class="csp-mini-chip ${rating.cipher_strength_score >= 90 ? 'is-good' : rating.cipher_strength_score >= 70 ? 'is-risk' : 'is-danger'}">Cipher Strength 40%: ${rating.cipher_strength_score} (${rating.cipher_strength_weighted})</span>
        ${rating.grade_cap ? `<span class="csp-mini-chip is-risk">Cap ${esc(rating.grade_cap)}: ${esc(rating.grade_cap_reason)}</span>` : ''}
      </div>` : '';

  let html = `
  <div class="score-hero ${scoreClass}">
    <div class="score-ring-wrap">
      <svg class="score-ring" viewBox="0 0 120 120" aria-hidden="true">
        <circle class="ring-track" cx="60" cy="60" r="52"></circle>
        <circle class="ring-progress" cx="60" cy="60" r="52" stroke-dasharray="${circumference.toFixed(1)}" stroke-dashoffset="${offset}" transform="rotate(-90 60 60)"></circle>
      </svg>
      <div class="score-ring-text"><span class="score-num">${score}</span><span class="score-denom">/100</span></div>
    </div>
    <div class="score-hero-body">
      <div class="score-hero-top">
        <span class="grade-badge ${scoreClass}">${esc(grade)}</span>
        <div>
          <div class="score-hero-title">TLS / SSL Security Score</div>
          <div class="score-hero-sub">${esc(tlsScoreBlurb(score, grade))}</div>
        </div>
      </div>
      <div class="metric-pills">
        <span class="metric-pill ${protoModern ? 'mp-green' : 'mp-red'}">${ICONS.lock} ${esc(res.negotiated_protocol || 'Unknown')}</span>
        <span class="metric-pill ${hstsPillCls}">${hsts.present ? ICONS.checkCircle : ICONS.alert} ${esc(hstsPillLabel)}</span>
        ${bpList.length ? `<span class="metric-pill ${bpFailed === 0 ? 'mp-green' : bpFailed <= 3 ? 'mp-yellow' : 'mp-red'}">${bpFailed === 0 ? ICONS.checkCircle : ICONS.zap} ${bpPassed}/${bpList.length} Best Practices</span>` : ''}
        <span class="metric-pill ${certPillCls}">${certOk ? ICONS.checkCircle : ICONS.alert} ${esc(certPillLabel)}</span>
        ${uncertainVulns ? `<span class="metric-pill mp-neutral">${uncertainVulns} potential / inconclusive / not tested</span>` : ''}
      </div>${ratingStripHTML}
    </div>
  </div>`;

  html += `<div class="meta-info">
    <span class="meta-item"><span class="meta-key">Host</span><span class="meta-val mono">${esc(res.host)}:${res.port}</span></span>
    <span class="meta-item"><span class="meta-key">IP</span><span class="meta-val mono">${esc(res.ip_address || '—')}</span></span>
    <span class="meta-item"><span class="meta-key">Protocol</span><span class="meta-val mono">${esc(res.negotiated_protocol || '—')}</span></span>
    <span class="meta-item"><span class="meta-key">Cipher</span><span class="meta-val mono">${esc(res.negotiated_cipher || '—')}</span></span>
    ${res.negotiated_kx_group ? `<span class="meta-item"><span class="meta-key">Key Exchange</span><span class="meta-val mono">${esc(res.negotiated_kx_group)}</span></span>` : ''}
    <span class="meta-item"><span class="meta-key">ALPN</span><span class="meta-val mono">${esc(res.alpn || 'None')}</span></span>
    <span class="meta-item"><span class="meta-key">HSTS</span><span class="meta-val mono">${esc(hsts.present ? 'Enabled' : (hsts.checked ? 'Missing' : 'N/A'))}</span></span>
  </div>`;

  // All TLS Telemetry table + <> Raw Data toggle (unified with All Response Headers)
  const offeredProtos = (res.protocols || []).filter(p => p.supported).map(p => p.protocol);
  const telemetryRows = [
    { key: 'endpoint', val: `${res.host}:${res.port} (${res.ip_address})`, chips: [`${res.host}:${res.port}`, res.ip_address], status: 'info', desc: 'Resolved TCP socket endpoint probed by the native TLS engine.' },
    { key: 'strict-transport-security', val: hsts.present ? hsts.value : `Missing (${hsts.note})`, chips: hsts.present ? [hsts.value] : ['Missing HSTS Header', hsts.status_code ? `HTTP ${hsts.status_code}` : 'Not Set'], status: !hsts.checked ? 'info' : hsts.status || 'insecure', desc: hsts.note || 'HTTP Strict Transport Security (HSTS) header check over HTTPS.' },
    { key: 'negotiated-protocol', val: res.negotiated_protocol, chips: [res.negotiated_protocol], status: protoModern ? 'secure' : 'insecure', desc: 'Highest TLS protocol version selected during standard handshake negotiation.' },
    { key: 'negotiated-cipher', val: res.negotiated_cipher, chips: [res.negotiated_cipher, ...(res.negotiated_kx_group ? [`KX: ${res.negotiated_kx_group}`] : []), `ALPN: ${res.alpn}`], status: (res.cipher_checks || []).find(c => c.label === 'Negotiated Cipher Suite')?.status || 'info', desc: 'Active AEAD/symmetric cipher suite, key exchange group, and ALPN protocol negotiated with the server.' },
    { key: 'offered-protocols', val: offeredProtos.join(', ') || 'None', chips: offeredProtos.length ? offeredProtos : ['None'], status: offeredProtos.some(p => /^(SSLv?[23]|TLSv?1\.[01])$/.test(p.replace(/ /g, ''))) ? 'warning' : 'secure', desc: 'All SSL/TLS protocol versions accepted by the target across individual ClientHello probes.' },
    { key: 'accepted-ciphers', val: `${(res.accepted_ciphers || []).length} cipher suites enumerated`, chips: [`${(res.accepted_ciphers || []).length} total suites`], status: 'info', desc: 'Total distinct cipher suites accepted across all supported SSL/TLS versions.' },
  ];
  if (rating) {
    telemetryRows.push({
      key: 'ssllabs-rating',
      val: `${score}/100 (Grade ${grade}) — Protocol ${rating.protocol_weighted}/30 + KX ${rating.key_exchange_weighted}/30 + Cipher ${rating.cipher_strength_weighted}/40`,
      chips: [`Grade ${grade} (${score}/100)`, `Proto ${rating.protocol_weighted}`, `KX ${rating.key_exchange_weighted}`, `Cipher ${rating.cipher_strength_weighted}`],
      status: grade.startsWith('A') ? 'secure' : grade === 'B' ? 'warning' : 'insecure',
      desc: `${rating.spec}${rating.grade_cap_reason ? ` — Cap: ${rating.grade_cap_reason}` : ''}`,
    });
  }
  if (cert) {
    telemetryRows.push(
      { key: 'cert-subject', val: cert.common_name, chips: [cert.common_name, `${(cert.sans || []).length} SANs`], status: cert.san_match ? 'secure' : 'insecure', desc: `Leaf X.509 Subject (${cert.subject}).` },
      ...(cert.common_name_wo_sni ? [{ key: 'cert-cn-without-sni', val: cert.common_name_wo_sni, chips: [cert.common_name_wo_sni], status: 'info', desc: 'Default certificate Common Name returned when TLS Server Name Indication (SNI) is omitted.' }] : []),
      { key: 'cert-issuer', val: `${cert.issuer}${cert.issuer_org ? ` (${cert.issuer_org})` : ''}`, chips: [cert.is_self_signed ? 'Self-Signed' : cert.issuer, cert.issuer_org].filter(Boolean), status: cert.trusted && !cert.is_self_signed ? 'secure' : 'insecure', desc: 'Issuing Certificate Authority (CA) that signed the server leaf certificate.' },
      { key: 'cert-validity', val: `${cert.not_before} -> ${cert.not_after} (Lifespan: ${cert.validity_days}d, ${cert.days_remaining}d left)`, chips: [`Lifespan: ${cert.validity_days}d`, `${cert.days_remaining}d left`], status: (cert.is_expired || cert.is_not_yet_valid) ? 'insecure' : (cert.exceeds_398_days || cert.days_remaining < 30) ? 'warning' : 'secure', desc: `Certificate validity window: ${cert.not_before} to ${cert.not_after} (${cert.validity_days} days total, max recommended <= 398 days).` },
      { key: 'cert-chain', val: cert.chain_complete ? `Complete (${primaryChain.length} certs)` : cert.chain_issue, chips: [cert.chain_complete ? `Complete (${primaryChain.length} certs)` : 'Incomplete Chain'], status: cert.chain_complete ? 'secure' : 'warning', desc: cert.chain_issue || 'Full X.509 Chain of Trust verification.' },
      { key: 'cert-public-key', val: `${cert.key_algorithm} ${cert.key_bits}-bit (${cert.signature_algorithm})`, chips: [`${cert.key_algorithm} ${cert.key_bits}-bit`, cert.signature_algorithm], status: ((cert.key_algorithm === 'RSA' && cert.key_bits > 0 && cert.key_bits < 2048) || /sha1|md5/i.test(cert.signature_algorithm || '')) ? 'insecure' : 'secure', desc: 'Leaf certificate public key algorithm, bit strength, and CA signature hash algorithm.' },
      { key: 'cert-ocsp-caa', val: `OCSP Stapling: ${cert.ocsp_stapling ? 'offered' : 'not offered'} | DNS CAA: ${(cert.dns_caa && cert.dns_caa.length) ? cert.dns_caa.join(', ') : '--'}`, chips: [`OCSP Stapling: ${cert.ocsp_stapling ? 'offered' : 'not offered'}`, `DNS CAA: ${(cert.dns_caa && cert.dns_caa.length) ? `${cert.dns_caa.length} record(s)` : 'none'}`], status: cert.ocsp_stapling ? 'secure' : 'info', desc: 'OCSP Stapling status during TLS handshake and DNS Certification Authority Authorization (CAA, RFC 8659) records.' },
      { key: 'cert-sha256', val: cert.sha256_fingerprint, chips: [(cert.sha256_fingerprint || '').slice(0, 47) + '…'], status: 'info', desc: 'Cryptographic SHA-256 digest of the DER-encoded leaf X.509 certificate.' }
    );
  }

  html += renderSection('blue', 'list', `All TLS Telemetry (${telemetryRows.length})`,
    [
      `<div class="table-scroll"><table class="headers-table"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${telemetryRows.map(r => {
        const chipCls = tlsStatusChipClass(r.status);
        const chipsHTML = r.chips.map((c, idx) => `<span class="csp-mini-chip${idx === 0 && chipCls ? ' ' + chipCls : ''}">${esc(c)}</span>`).join('');
        return `<tr class="csp-clickable-row" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(r.key)}" data-inspect-value="${esc(r.val)}" data-inspect-extra="${esc(r.status)}||Telemetry Summary||${esc(r.desc)}" title="Click to inspect ${esc(r.key)}">
          <td>${esc(r.key)}</td>
          <td data-raw-value="${esc(r.val)}">
            <div class="raw-cell-wrap">
              <div class="csp-summary-chips">${chipsHTML}</div>
              <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
            </div>
          </td>
        </tr>`;
      }).join('')}</tbody></table></div>`,
      `<div class="raw-http-scroll hidden" data-raw-http="${esc(res.raw_summary || '')}">${renderRawTlsSyntax(res.raw_summary || '')}</div>`,
    ],
    `<div class="section-actions">
      <button type="button" class="btn-small toggle-raw-headers-btn" aria-pressed="false">${ICONS.code}<span class="raw-btn-label">Raw Data</span></button>
      <button type="button" class="btn-small copy-headers-btn">${ICONS.copy}<span class="copy-label">Copy</span></button>
    </div>`
  );

  // 0. 12-Point Security Best Practice & VA Compliance Checklist
  if (bpList.length > 0) {
    const bpSecColor = bpFailed === 0 ? 'green' : bpList.some(b => !b.passed && b.severity === 'critical') ? 'red' : 'yellow';
    html += renderSection(bpSecColor, 'shield', `Security Best Practices & VA Audit (${bpPassed}/${bpList.length} Passed)`, bpList.map(bp => {
      const iconCls = bp.passed ? 'ok' : 'bad';
      const iconSvg = bp.passed ? ICONS.check : (bp.severity === 'critical' ? ICONS.xCircle : ICONS.zap);
      const stateCls = bp.passed ? 'is-good' : (bp.severity === 'critical' ? 'is-danger' : 'is-risk');
      const evList = bp.evidence || [];

      let weakBadge = '';
      let rowWeakCls = '';
      if (!bp.passed) {
        if (bp.id === 'BP-03-WEAK-CIPHER') {
          weakBadge = `<span class="weak-mark is-cipher">${ICONS.alert} WEAK CIPHER</span>`;
          rowWeakCls = ' is-weak-cipher';
        } else if (['BP-02-LEGACY-TLS', 'BP-04-CBC-MODE', 'BP-05-SHA1-MAC', 'BP-06-DHE-2048', 'BP-10-PFS-RSA'].includes(bp.id)) {
          weakBadge = `<span class="weak-mark is-alg">${ICONS.zap} WEAK ALGORITHM</span>`;
          rowWeakCls = bp.severity === 'critical' ? ' is-weak-cipher' : ' is-weak-alg';
        }
      }

      const payloadJson = JSON.stringify(bp);
      return `<div class="result-item csp-clickable-row${rowWeakCls}" tabindex="0" role="button" data-inspect-kind="tls-bp" data-inspect-name="${esc(bp.title)}" data-inspect-value="${esc(bp.finding)}" data-inspect-extra="${esc(payloadJson)}" title="Click for the full VA description, evidence and remediation">
        <div class="item-head">
          <span class="item-title">
            <span class="item-icon ${iconCls}">${iconSvg}</span>
            <span class="result-label">${esc(bp.title)}</span>
          </span>
          <span class="csp-inspect-chip">${ICONS.search} Inspect${!bp.passed && evList.length > 1 ? ` (${evList.length})` : ''}</span>
        </div>
        <div class="result-value csp-summary-chips">
          <span class="csp-mini-chip ${stateCls}">${bp.passed ? 'PASS' : 'FAIL'}</span>
          ${weakBadge}
          ${renderTlsPracticeChips(bp)}
        </div>
      </div>`;
    }));
  }

  // 1. HTTP Strict Transport Security (HSTS) Card in TLS/SSL Tab
  const hstsSectionColor = !hsts.checked ? 'blue' : hsts.present && hsts.status === 'secure' ? 'green' : hsts.present ? 'yellow' : 'red';
  let hstsRowHTML = '';
  if (!hsts.checked) {
    hstsRowHTML = `<div class="section-empty">${ICONS.shield}<span>${esc(hsts.note || 'HSTS check not applicable for non-HTTP TLS service')}</span></div>`;
  } else if (hsts.present) {
    const { chipsHTML, count } = buildInlineChipsForHeader('strict-transport-security', hsts.value);
    hstsRowHTML = `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="present" data-inspect-name="strict-transport-security" data-inspect-value="${esc(hsts.value)}" title="Click to inspect HSTS directives">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ok">${ICONS.check}</span>
          <span class="result-label mono header-present">strict-transport-security</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect${count > 1 ? ` (${count})` : ''}</span>
      </div>
      <div class="result-value csp-summary-chips">${chipsHTML}</div>
    </div>`;
  } else {
    hstsRowHTML = `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="missing" data-inspect-name="strict-transport-security" data-inspect-value="" data-inspect-extra="${esc(hsts.note)}" title="Click to view HSTS explanation &amp; recommended header">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon bad">${ICONS.xCircle}</span>
          <span class="result-label mono header-missing">strict-transport-security</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        <span class="csp-mini-chip is-danger">Not Set (HTTP ${hsts.status_code || '—'})</span>
        <span class="csp-mini-chip is-rec">Recommended: max-age=31536000; includeSubDomains; preload</span>
      </div>
    </div>`;
  }
  html += renderSection(hstsSectionColor, 'shield', 'HTTP Strict Transport Security (HSTS)', [hstsRowHTML]);

  // 2. Protocol Support (SSLv2 / SSLv3 - TLS 1.3)
  html += renderSection('blue', 'lock', `Protocol Support (${(res.protocols || []).length})`, (res.protocols || []).map(p => {
    const chipCls = tlsStatusChipClass(p.status);
    const stateLabel = p.supported ? 'Offered' : 'Not Offered';
    const iconCls = p.status === 'secure' ? 'ok' : p.status === 'insecure' ? 'bad' : '';
    const iconSvg = p.status === 'secure' ? ICONS.check : p.status === 'insecure' ? ICONS.xCircle : ICONS.shield;
    const isWeakProto = p.supported && ['SSLv2', 'SSLv3', 'TLS 1.0', 'TLS 1.1'].includes(p.protocol);
    const protoWeakMark = isWeakProto
      ? `<span class="weak-mark ${p.protocol.startsWith('SSL') ? 'is-cipher' : 'is-alg'}">${ICONS.zap} WEAK PROTOCOL</span>`
      : '';
    const rowWeakCls = isWeakProto ? (p.protocol.startsWith('SSL') ? ' is-weak-cipher' : ' is-weak-alg') : '';
    const rawVal = `${stateLabel}${p.cipher ? ` · ${p.cipher}` : ''}`;
    return `<div class="result-item csp-clickable-row${rowWeakCls}" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(p.protocol)}" data-inspect-value="${esc(rawVal)}" data-inspect-extra="${esc(p.status)}||Protocol Version Audit||${esc(p.note)}" title="Click to inspect ${esc(p.protocol)}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${iconCls}">${iconSvg}</span>
          <span class="result-label mono">${esc(p.protocol)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        <span class="csp-mini-chip ${chipCls}">${esc(stateLabel)}</span>
        ${protoWeakMark}
        ${p.cipher ? `<span class="csp-mini-chip">${esc(p.cipher)}</span>` : ''}
        <span class="csp-mini-chip is-rec">${esc(p.note)}</span>
      </div>
    </div>`;
  }));

  // 2b. Standard Cipher Categories (testssl.sh 8-bucket breakdown)
  const cipherCats = res.cipher_categories || [];
  if (cipherCats.length > 0) {
    const catSecColor = cipherCats.some(c => c.status === 'insecure')
      ? 'red'
      : cipherCats.some(c => c.status === 'warning')
        ? 'yellow'
        : 'green';
    html += renderSection(catSecColor, 'key', `Standard Cipher Categories (${cipherCats.length})`, renderTlsGenericChecks(cipherCats, 'Standard Cipher Category (testssl.sh)'));
  }

  // 2c. Post-Quantum Cryptography (PQC) & Forward Secrecy, Curves, Cipher Order
  const fsDetails = res.fs_details || [];
  const pqcRe = /Post-Quantum|ML-KEM|ML-DSA|SLH-DSA|^PQC\b|Negotiated Key Exchange Group/i;
  const pqcDetails = fsDetails.filter(item => pqcRe.test(item.label || ''));
  const classicalFsDetails = fsDetails.filter(item => !pqcRe.test(item.label || ''));
  if (pqcDetails.length > 0) {
    const pqcColor = pqcDetails.some(item => item.status === 'warning')
      ? 'amber'
      : pqcDetails.some(item => item.status === 'secure')
        ? 'green'
        : 'cyan';
    html += renderSection(pqcColor, 'shield', `Post-Quantum Cryptography (PQC) (${pqcDetails.length})`, renderTlsGenericChecks(pqcDetails, 'Post-Quantum Cryptography (PQC)'));
  }
  if (classicalFsDetails.length > 0) {
    html += renderSection('cyan', 'lock', `Forward Secrecy, Curves & Cipher Order (${classicalFsDetails.length})`, renderTlsGenericChecks(classicalFsDetails, 'Forward Secrecy, Curves & Signature Schemes'));
  }

  // 2d. Server Defaults & TLS Extensions
  const serverDefaults = res.server_defaults || [];
  if (serverDefaults.length > 0) {
    html += renderSection('blue', 'globe', `Server Defaults & TLS Extensions (${serverDefaults.length})`, renderTlsGenericChecks(serverDefaults, 'Server Defaults & TLS Extensions'));
  }

  // 3. Cipher Suites & Handshake Hardening Summary
  const handshakeChecks = (res.cipher_checks || []).filter(c => !c.label.startsWith('HSTS Header'));
  html += renderSection('cyan', 'key', `Cipher & Key Exchange Summary (${handshakeChecks.length})`, handshakeChecks.map(original => {
    const bp = practiceFor(original.label);
    const c = bp ? { ...original, value: bp.finding, status: tlsPracticeStatus(bp) } : original;
    const chipCls = tlsStatusChipClass(c.status);
    const iconCls = c.status === 'secure' ? 'ok' : 'bad';
    const iconSvg = c.status === 'secure' ? ICONS.check : c.status === 'insecure' ? ICONS.xCircle : ICONS.zap;
    let weakMark = '';
    let rowWeakCls = '';
    if (c.status === 'insecure' || c.status === 'warning') {
      if (c.label.includes('Weak Encryption')) {
        weakMark = `<span class="weak-mark is-cipher">${ICONS.alert} WEAK CIPHER</span>`;
        rowWeakCls = ' is-weak-cipher';
      } else if (c.label.includes('CBC') || c.label.includes('MAC') || c.label.includes('Diffie-Hellman') || c.label.includes('Forward Secrecy')) {
        weakMark = `<span class="weak-mark is-alg">${ICONS.zap} WEAK ALGORITHM</span>`;
        rowWeakCls = c.status === 'insecure' ? ' is-weak-cipher' : ' is-weak-alg';
      }
    }
    const cipherNames = bp ? (bp.passed ? [] : [...new Set(bp.evidence || [])]) : [...new Set((c.detail || '').match(/\b(?:TLS|SSL)_[A-Z0-9_]+\b/g) || [])]
      .filter(cipher => !c.value.includes(cipher));
    const cipherChips = cipherNames.slice(0, 4).map(cipher =>
      `<span class="csp-mini-chip ${chipCls}">${esc(cipher)}</span>`
    ).join('') + (cipherNames.length > 4 ? `<span class="csp-mini-chip is-more">+${cipherNames.length - 4} more</span>` : '');
    return `<div class="result-item csp-clickable-row${rowWeakCls}" tabindex="0" role="button" data-inspect-kind="${bp ? 'tls-bp' : 'tls'}" data-inspect-name="${esc(c.label)}" data-inspect-value="${esc(c.value)}" data-inspect-extra="${bp ? tlsPracticePayload(bp) : `${esc(c.status)}||Cipher &amp; Key Exchange Audit||${esc(c.detail)}`}" title="Click to inspect ${esc(c.label)}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${iconCls}">${iconSvg}</span>
          <span class="result-label">${esc(c.label)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect${cipherNames.length > 1 ? ` (${cipherNames.length})` : ''}</span>
      </div>
      <div class="result-value csp-summary-chips">
        ${weakMark}
        ${bp ? renderTlsPracticeChips(bp) : `<span class="csp-mini-chip ${chipCls}">${esc(c.value)}</span>${cipherChips}`}
      </div>
    </div>`;
  }));

  // 4. Enumerated Accepted Cipher Suites (with explicit WEAK CIPHER / WEAK ALGORITHM marks + OpenSSL names & bits)
  const ciphers = res.accepted_ciphers || [];
  if (ciphers.length > 0) {
    const strongCount = ciphers.filter(c => c.status === 'secure').length;
    const weakCipherCount = ciphers.filter(c => c.is_weak_enc).length;
    const weakAlgCount = ciphers.filter(c => !c.is_weak_enc && (!c.is_pfs || c.is_cbc || c.is_sha1_mac)).length;

    const cipherHeaderBadges = `<div class="section-actions">
      ${strongCount > 0 ? `<span class="weak-mark is-strong">${strongCount} STRONG</span>` : ''}
      ${weakAlgCount > 0 ? `<span class="weak-mark is-alg">${weakAlgCount} WEAK ALG</span>` : ''}
      ${weakCipherCount > 0 ? `<span class="weak-mark is-cipher">${weakCipherCount} WEAK CIPHER</span>` : ''}
    </div>`;

    html += renderSection('cyan', 'list', `Enumerated Cipher Suites (${ciphers.length})`, ciphers.map(cs => {
      const iconCls = cs.status === 'secure' ? 'ok' : cs.status === 'insecure' ? 'bad' : '';
      const iconSvg = cs.status === 'secure' ? ICONS.check : cs.status === 'insecure' ? ICONS.xCircle : ICONS.zap;
      const kxCls = cs.is_pfs ? 'is-good' : 'is-risk';
      const encCls = cs.is_weak_enc ? 'is-danger' : cs.is_cbc ? 'is-risk' : 'is-good';
      const macCls = cs.is_sha1_mac ? 'is-risk' : cs.mac === 'AEAD' ? 'is-good' : '';

      const marks = [];
      const flags = [];
      if (cs.is_weak_enc) {
        marks.push(`<span class="weak-mark is-cipher">${ICONS.alert} WEAK CIPHER · ${esc(cs.enc)}</span>`);
        flags.push(`Weak cipher (${cs.enc})`);
      }
      if (!cs.is_pfs) {
        marks.push(`<span class="weak-mark is-alg">${ICONS.zap} WEAK KX · ${esc(cs.kx)} (No PFS)</span>`);
        flags.push('No Forward Secrecy (Static RSA)');
      }
      if (cs.is_cbc) {
        marks.push(`<span class="weak-mark is-alg">${ICONS.zap} WEAK ALG · CBC</span>`);
        flags.push('Insecure CBC block mode');
      }
      if (cs.is_sha1_mac) {
        marks.push(`<span class="weak-mark is-alg">${ICONS.zap} WEAK ALG · ${esc(cs.mac)} MAC</span>`);
        flags.push(`Weak ${cs.mac} MAC algorithm`);
      }
      if (!marks.length) {
        marks.push(`<span class="weak-mark is-strong">${ICONS.check} STRONG · AEAD + PFS</span>`);
      }

      const rowWeakCls = cs.is_weak_enc
        ? ' is-weak-cipher'
        : (!cs.is_pfs || cs.is_cbc || cs.is_sha1_mac)
          ? ' is-weak-alg'
          : '';

      const osslChip = (cs.openssl_name && cs.openssl_name !== cs.name)
        ? `<span class="csp-mini-chip">${esc(cs.openssl_name)}</span>`
        : '';
      const bitsLabel = cs.bits ? ` (${cs.bits}-bit)` : '';
      const detail = flags.length
        ? `Cipher ${cs.name}${cs.openssl_name ? ` / ${cs.openssl_name}` : ''} (${cs.id_hex}) accepted on ${cs.protocols.join(', ')}. Detected Weaknesses: ${flags.join('; ')}.`
        : `Modern hardened cipher suite ${cs.name}${cs.openssl_name ? ` / ${cs.openssl_name}` : ''} (${cs.id_hex}) with ephemeral Forward Secrecy and AEAD encryption on ${cs.protocols.join(', ')}.`;
      const valStr = `ID: ${cs.id_hex}${cs.openssl_name ? ` | OpenSSL: ${cs.openssl_name}` : ''} | KX: ${cs.kx} | Enc: ${cs.enc}${bitsLabel} | MAC: ${cs.mac} | Protocols: ${cs.protocols.join(', ')}${flags.length ? ` | Weaknesses: ${flags.join(', ')}` : ''}`;

      return `<div class="result-item csp-clickable-row${rowWeakCls}" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(cs.name)}" data-inspect-value="${esc(valStr)}" data-inspect-extra="${esc(cs.status)}||Enumerated Cipher Suite (${esc(cs.id_hex)})||${esc(detail)}" title="Click to inspect ${esc(cs.name)}">
        <div class="item-head">
          <span class="item-title">
            <span class="item-icon ${iconCls}">${iconSvg}</span>
            <span class="result-label mono">${esc(cs.name)}</span>
          </span>
          <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
        </div>
        <div class="result-value csp-summary-chips">
          ${marks.join('')}
          ${osslChip}
          <span class="csp-mini-chip ${kxCls}">KX: ${esc(cs.kx)}</span>
          <span class="csp-mini-chip ${encCls}">Enc: ${esc(cs.enc)}${esc(bitsLabel)}</span>
          <span class="csp-mini-chip ${macCls}">MAC: ${esc(cs.mac)}</span>
          <span class="csp-mini-chip is-rec">${esc(cs.protocols.join(', '))}</span>
        </div>
      </div>`;
    }), cipherHeaderBadges);
  }

  // 5. Vulnerability Checks (full 18-check testssl.sh suite with CVE & CWE badges)
  const vulnColor = criticalVulns > 0 ? 'red' : (vulnFindings.length > 0 || potentialWarnings.length > 0) ? 'yellow' : uncertainVulns > 0 ? 'cyan' : 'green';
  html += renderSection(vulnColor, 'shield', `Cryptographic Vulnerability Checks (${vulnList.length})`, vulnList.map(v => {
    const status = tlsVulnStatus(v);
    const meta = tlsVulnStatusMeta(status, v.severity);
    const cveChips = (v.cve || '').split(/\s+/).filter(Boolean).map(cve => `<span class="csp-mini-chip">${esc(cve)}</span>`).join('');
    const cweChip = v.cwe ? `<span class="csp-mini-chip is-rec">${esc(v.cwe)}</span>` : '';
    const evidence = Array.isArray(v.evidence) ? v.evidence.filter(Boolean) : [];
    const evidenceChips = evidence.map(ev => `<span class="csp-mini-chip">${esc(ev)}</span>`).join('');
    const methodChip = v.method ? `<span class="csp-mini-chip is-rec">${esc(v.method)}</span>` : '';
    const refMeta = [v.cve, v.cwe].filter(Boolean).join(' · ');
    const valWithRefs = [meta.label, v.summary, refMeta, v.scope ? `Scope: ${v.scope}` : '', v.probe_outcome ? `Outcome: ${v.probe_outcome}` : '', v.probe_error ? `Error: ${v.probe_error}` : '', evidence.length ? `Evidence: ${evidence.join(', ')}` : ''].filter(Boolean).join(' | ');
    const inspectSeverity = status === 'not_vulnerable' ? 'secure' : (v.severity || 'info');
    return `<div class="result-item csp-clickable-row${meta.weakCls}" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(v.name)}" data-inspect-value="${esc(valWithRefs)}" data-inspect-extra="${esc(inspectSeverity)}||TLS Vulnerability Check (${esc(v.id)}${refMeta ? ` · ${esc(refMeta)}` : ''}${v.method ? ` · ${esc(v.method)}` : ''})||${esc(v.description)}" title="Click to inspect ${esc(v.name)}">
      <div class="item-head">
        <span class="item-title">
          <span class="item-icon ${meta.iconCls}">${meta.iconSvg}</span>
          <span class="result-label">${esc(v.name)}</span>
        </span>
        <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
      </div>
      <div class="result-value csp-summary-chips">
        <span class="csp-mini-chip ${meta.chipCls}">${esc(meta.label)}</span>
        <span class="csp-mini-chip ${meta.summaryCls}">${esc(v.summary)}</span>
        ${evidenceChips}
        ${cveChips}
        ${cweChip}
        ${methodChip}
      </div>
    </div>`;
  }));

  // 6. Leaf Certificate(s) (X.509) & SANs + OCSP / CAA / EKU / PEM & 7. Certificate Chain(s)
  if (certs.length > 1) {
    certs.forEach((certItem, idx) => {
      const chain = certChains[idx] || (idx === 0 ? primaryChain : []);
      const labelSuffix = [certItem.key_algorithm, certItem.key_bits ? `${certItem.key_bits}-bit` : ''].filter(Boolean).join(' ');
      const certTitle = `Leaf Certificate #${idx + 1}${labelSuffix ? ` (${labelSuffix})` : ''}`;
      html += renderTlsCertificateSection(certItem, chain, res.host, idx === 0 ? practiceFor : () => null, certTitle);
      if (chain.length > 0) {
        html += renderTlsCertChainSection(chain, `Certificate Chain #${idx + 1}${labelSuffix ? ` (${labelSuffix})` : ''} (${chain.length})`);
      }
    });
  } else if (certs.length === 1) {
    html += renderTlsCertificateSection(certs[0], primaryChain, res.host, practiceFor, 'Leaf Certificate (X.509)');
    if (primaryChain.length > 0) {
      html += renderTlsCertChainSection(primaryChain, `Certificate Chain (${primaryChain.length})`);
    }
  } else {
    html += renderSection('red', 'alert', 'Leaf Certificate (X.509)', [
      `<div class="section-empty">${ICONS.alert}<span>No X.509 certificate could be retrieved from this endpoint</span></div>`,
    ]);
  }

  // 8. HTTP & Application Metadata (testssl.sh HTTP header & clock-skew audit)
  const httpSummary = res.http_summary || [];
  if (httpSummary.length > 0) {
    html += renderSection('blue', 'globe', `HTTP & Application Metadata (${httpSummary.length})`, renderTlsGenericChecks(httpSummary, 'HTTPS Response & Application Metadata'));
  }

  // 9. Versioned protocol/cipher intersection estimates (modeled predictions, not actual per-profile handshakes)
  const clientSims = res.client_simulations || [];
  if (clientSims.length > 0) {
    // Fall back to the deprecated `connected` field for older, unmigrated reports.
    const matched = sim => sim.model_matched ?? sim.connected;
    const predictedProtocol = sim => sim.predicted_protocol || sim.protocol;
    const predictedCipher = sim => sim.predicted_cipher || sim.cipher;
    const predictedOpensslCipher = sim => sim.predicted_openssl_cipher || sim.openssl_cipher;
    const matchedCount = clientSims.filter(matched).length;
    const noMatchCount = clientSims.length - matchedCount;
    const simHeaderBadges = `<div class="section-actions">
      <span class="weak-mark is-strong">${matchedCount} MODELED MATCH</span>
      ${noMatchCount > 0 ? `<span class="csp-mini-chip is-rec">${noMatchCount} NO MODELED MATCH</span>` : ''}
    </div>`;
    html += renderSection('cyan', 'globe', `Client Model Predictions (${clientSims.length})`, clientSims.map(sim => {
      const isMatch = matched(sim);
      const protocol = predictedProtocol(sim);
      const cipher = predictedCipher(sim);
      const opensslCipher = predictedOpensslCipher(sim);
      const iconCls = isMatch ? (sim.status === 'warning' ? 'bad' : 'ok') : '';
      const iconSvg = isMatch ? (sim.status === 'warning' ? ICONS.zap : ICONS.check) : ICONS.shield;
      const protoChipCls = !isMatch
        ? 'is-rec'
        : protocol === 'TLSv1.3' || protocol === 'TLSv1.2'
          ? 'is-good'
          : 'is-risk';
      const valStr = isMatch
        ? `Predicted protocol: ${protocol} | OpenSSL Cipher: ${opensslCipher || cipher} | IANA Suite: ${cipher}${sim.forward_secrecy ? ' | Forward Secrecy: Yes' : ' | Forward Secrecy: No'} — modeled, not an actual handshake`
        : 'No modeled protocol/cipher intersection';
      const desc = isMatch
        ? `Modeled protocol/cipher intersection prediction for ${sim.client}: ${protocol} with ${opensslCipher || cipher} (${cipher}). ${sim.comparison_reason || ''} This is a prediction against the real connection's negotiated set, not a per-profile wire handshake.`
        : `${sim.client} has no modeled protocol/cipher intersection — ${sim.comparison_reason || 'incompatible legacy protocol or cipher list (expected for hardened TLS 1.2+ servers)'}.`;
      return `<div class="result-item csp-clickable-row" tabindex="0" role="button" data-inspect-kind="tls" data-inspect-name="${esc(sim.client)}" data-inspect-value="${esc(valStr)}" data-inspect-extra="${esc(sim.status || 'info')}||Client Model Prediction (${esc(sim.id)})||${esc(desc)}" title="Click to inspect ${esc(sim.client)} prediction">
        <div class="item-head">
          <span class="item-title">
            <span class="item-icon ${iconCls}">${iconSvg}</span>
            <span class="result-label">${esc(sim.client)}</span>
          </span>
          <span class="csp-inspect-chip">${ICONS.search} Inspect</span>
        </div>
        <div class="result-value csp-summary-chips">
          ${sim.comparison_status ? `<span class="csp-mini-chip client-sim-status" title="${esc(sim.comparison_reason || '')}">${esc(sim.comparison_status)}</span>` : ''}
          ${isMatch
            ? `<span class="csp-mini-chip ${protoChipCls}">${esc(protocol)}</span>
               <span class="csp-mini-chip">${esc(opensslCipher || cipher)}</span>
               ${opensslCipher && opensslCipher !== cipher ? `<span class="csp-mini-chip is-rec">${esc(cipher)}</span>` : ''}`
            : `<span class="csp-mini-chip is-rec">No modeled match</span>`}
        </div>
      </div>`;
    }), simHeaderBadges);
  }

  return html;
}

function highlightHttpValueSyntax(val) {
  const str = String(val ?? '');
  // Single-pass tokenizer so HTML escaping is 100% safe and never re-parses generated tags
  const tokenRe = /(https?:\/\/[^\s;,"']+)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b[a-zA-Z][a-zA-Z0-9_-]*=)|([;,])/g;
  let out = '';
  let last = 0;
  let m;
  while ((m = tokenRe.exec(str)) !== null) {
    if (m.index > last) out += esc(str.slice(last, m.index));
    if (m[1]) out += `<span class="hl-url">${esc(m[1])}</span>`;
    else if (m[2]) out += `<span class="hl-str">${esc(m[2])}</span>`;
    else if (m[3]) out += `<span class="hl-param">${esc(m[3])}</span>`;
    else if (m[4]) out += `<span class="hl-punct">${esc(m[4])}</span>`;
    last = tokenRe.lastIndex;
  }
  if (last < str.length) out += esc(str.slice(last));
  return out;
}

function renderRawHttpSyntax(result, headerEntries) {
  const lines = [];
  let ln = 1;
  if (result.http_version || result.status_code) {
    const code = Number(result.status_code) || 0;
    const sCls = code >= 200 && code < 300
      ? 'hl-status-ok'
      : code >= 300 && code < 400
        ? 'hl-status-redir'
        : code >= 400
          ? 'hl-status-err'
          : '';
    lines.push(
      `<div class="raw-http-line is-status"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-proto">${esc(result.http_version || 'HTTP')}</span>${code ? ` <span class="hl-status ${sCls}">${code}</span>` : ''}</span></div>`
    );
  }
  for (const [k, v] of headerEntries) {
    lines.push(
      `<div class="raw-http-line"><span class="raw-ln">${ln++}</span><span class="raw-code"><span class="hl-key">${esc(k)}</span><span class="hl-colon">: </span><span class="hl-val">${highlightHttpValueSyntax(v)}</span></span></div>`
    );
  }
  return lines.join('');
}

function renderSection(color, iconName, title, items, actions = '') {
  return `<div class="result-section">
    <div class="section-head">
      <h3><span class="section-icon ${color}">${ICONS[iconName]}</span>${title}</h3>
      ${actions}
    </div>
    <div class="section-body">${items.join('')}</div>
  </div>`;
}

function scoreToChipClass(score, hasError) {
  if (hasError) return 'is-danger';
  return score >= 70 ? 'is-good' : score >= 40 ? 'is-risk' : 'is-danger';
}

function buildResultOverviewChips(res) {
  if (res.error) {
    const shortErr = res.error.length > 72 ? res.error.slice(0, 69) + '…' : res.error;
    return `<span class="csp-mini-chip is-danger">${esc(shortErr)}</span>`;
  }
  const chips = [
    `<span class="csp-mini-chip is-good">${res.present_headers.length} Present</span>`,
    `<span class="csp-mini-chip ${res.missing_headers.length ? 'is-danger' : 'is-good'}">${res.missing_headers.length} Missing</span>`,
    `<span class="csp-mini-chip ${res.warnings.length ? 'is-risk' : 'is-good'}">${res.warnings.length} Warning${res.warnings.length === 1 ? '' : 's'}</span>`,
  ];
  const presentNames = res.present_headers.slice(0, 4).map(h => `<span class="csp-mini-chip">${esc(h.name)}</span>`);
  chips.push(...presentNames);
  if (res.present_headers.length > 4) {
    chips.push(`<span class="csp-mini-chip is-more">+${res.present_headers.length - 4} more</span>`);
  }
  return chips.join('');
}

function renderBatchTlsBadge(tls) {
  if (!tls) return '';
  return tls.error
    ? '<span class="csp-mini-chip is-danger">TLS / SSL: Error</span>'
    : `<span class="csp-mini-chip ${tlsStatusChipClass(tls.grade === 'F' ? 'insecure' : tls.score >= 85 ? 'secure' : 'warning')}">TLS / SSL ${tls.score} · ${esc(tls.grade)}</span>`;
}

function renderBatchTls(tls) {
  if (!tls) return '';
  const body = tls.error
    ? `<div class="error-message">${ICONS.alert}<span>${esc(tls.error)}</span></div>`
    : renderTlsResult(tls);
  return `<div class="scan-tls-divider"><span class="scan-tls-divider-title">${ICONS.lock} TLS / SSL Audit</span></div>${body}`;
}

function renderBatchHTML(entries) {
  let dualCount = 0;
  let errorCount = 0;
  const primaryScores = [];

  entries.forEach(item => {
    if (item.kind === 'tls') return;
    if (item.kind === 'dual') {
      dualCount++;
      if (item.http.error && item.https.error) errorCount++;
      else if (!item.https.error) primaryScores.push(calculateScore(item.https));
      else primaryScores.push(calculateScore(item.http));
    } else {
      const r = item.result || item;
      if (r.error) errorCount++;
      else primaryScores.push(calculateScore(r));
    }
  });

  const avgScore = primaryScores.length
    ? Math.round(primaryScores.reduce((a, b) => a + b, 0) / primaryScores.length)
    : 0;
  const avgCls = avgScore >= 70 ? 'mp-green' : avgScore >= 40 ? 'mp-yellow' : 'mp-red';

  let html = `
    <div class="batch-summary-bar">
      <div class="batch-summary-pills">
        <span class="metric-pill mp-neutral">${ICONS.globe} ${entries.length} Target${entries.length === 1 ? '' : 's'}</span>
        ${entries.some(item => item.tls) ? `<span class="metric-pill mp-neutral">${ICONS.lock} ${entries.filter(item => item.tls && !item.tls.error).length}/${entries.filter(item => item.tls).length} TLS / SSL completed</span>` : ''}
        ${dualCount > 0 ? `<span class="metric-pill mp-neutral">${ICONS.shield} ${dualCount} HTTP vs HTTPS</span>` : ''}
        ${primaryScores.length > 0 ? `<span class="metric-pill ${avgCls}">${ICONS.activity} Avg HTTP Score: ${avgScore}/100</span>` : ''}
        ${errorCount > 0 ? `<span class="metric-pill mp-red">${ICONS.xCircle} ${errorCount} HTTP Failed</span>` : ''}
      </div>
      <button type="button" class="btn-small" id="batch-expand-all-btn">Expand All</button>
    </div>`;

  entries.forEach((item, i) => {
    if (item.kind === 'tls') {
      const tls = item.tls || {};
      const scheme = (item.target.match(/^([a-z0-9]+):\/\//i)?.[1] || 'TLS').toUpperCase();
      const chips = tls.error
        ? `<span class="csp-mini-chip is-danger">${esc(String(tls.error).slice(0, 80))}</span>`
        : [
            tls.negotiated_protocol ? `<span class="csp-mini-chip">${esc(tls.negotiated_protocol)}</span>` : '',
            tls.negotiated_cipher ? `<span class="csp-mini-chip">${esc(tls.negotiated_cipher)}</span>` : '',
            tls.negotiated_kx_group ? `<span class="csp-mini-chip">${esc(tls.negotiated_kx_group)}</span>` : '',
          ].filter(Boolean).join('');
      html += `
        <div class="batch-result-header" data-batch-idx="${i}">
          <div class="batch-head-top">
            <div class="batch-head-left">
              <span class="proto-badge proto-https">${esc(scheme)}</span>
              <span class="batch-url">${esc(item.target)}</span>
            </div>
            <div class="batch-head-right">
              ${renderBatchTlsBadge(tls)}
              <span class="chevron">${ICONS.chevron}</span>
            </div>
          </div>
          ${chips ? `<div class="batch-head-chips">${chips}</div>` : ''}
        </div>
        <div class="batch-result-body" id="batch-${i}">
          ${renderBatchTls(tls)}
        </div>`;
    } else if (item.kind === 'dual') {
      const { target, http: resHttp, https: resHttps } = item;
      const sHttp = resHttp.error ? 0 : calculateScore(resHttp);
      const sHttps = resHttps.error ? 0 : calculateScore(resHttps);
      const chipHttp = scoreToChipClass(sHttp, Boolean(resHttp.error));
      const chipHttps = scoreToChipClass(sHttps, Boolean(resHttps.error));
      const diff = sHttps - sHttp;
      const diffLabel = resHttp.error && resHttps.error
        ? 'Both Failed'
        : resHttp.error
          ? 'HTTPS Only'
          : resHttps.error
            ? 'HTTP Only'
            : diff > 0
              ? `HTTPS +${diff}`
              : diff < 0
                ? `HTTP +${Math.abs(diff)}`
                : 'Equal';

      const httpStatusChip = resHttp.error
        ? `<span class="csp-mini-chip is-danger">HTTP: Unreachable</span>`
        : (resHttp.status_code >= 300 && resHttp.status_code < 400)
          ? `<span class="csp-mini-chip is-good">HTTP ${resHttp.status_code} Redirect</span>`
          : `<span class="csp-mini-chip is-risk">HTTP ${resHttp.status_code}</span>`;

      const httpsSummaryChips = resHttps.error
        ? `<span class="csp-mini-chip is-danger">HTTPS: ${esc(resHttps.error.slice(0, 60))}</span>`
        : [
            `<span class="csp-mini-chip is-good">HTTPS ${resHttps.status_code} · ${resHttps.present_headers.length}/11 Present</span>`,
            resHttps.missing_headers.length
              ? `<span class="csp-mini-chip is-danger">${resHttps.missing_headers.length} Missing</span>`
              : `<span class="csp-mini-chip is-good">0 Missing</span>`,
            resHttps.warnings.length
              ? `<span class="csp-mini-chip is-risk">${resHttps.warnings.length} Warning${resHttps.warnings.length === 1 ? '' : 's'}</span>`
              : '',
            ...resHttps.present_headers.slice(0, 3).map(h => `<span class="csp-mini-chip">${esc(h.name)}</span>`),
            resHttps.present_headers.length > 3
              ? `<span class="csp-mini-chip is-more">+${resHttps.present_headers.length - 3} more</span>`
              : '',
          ].filter(Boolean).join('');

      html += `
        <div class="batch-result-header" data-batch-idx="${i}" data-batch-dual="1">
          <div class="batch-head-top">
            <div class="batch-head-left">
              <span class="proto-badge proto-dual">HTTP + HTTPS</span>
              <span class="batch-url">${esc(target)}</span>
            </div>
            <div class="batch-head-right">
              <span class="csp-mini-chip ${chipHttp}">HTTP ${resHttp.error ? 'ERR' : `${sHttp} · ${scoreGrade(sHttp)}`}</span>
              <span class="csp-mini-chip ${chipHttps}">HTTPS ${resHttps.error ? 'ERR' : `${sHttps} · ${scoreGrade(sHttps)}`}</span>
              <span class="csp-mini-chip is-more">${esc(diffLabel)}</span>
              ${renderBatchTlsBadge(item.tls)}
              <span class="chevron">${ICONS.chevron}</span>
            </div>
          </div>
          <div class="batch-head-chips">${httpStatusChip}${httpsSummaryChips}</div>
        </div>
        <div class="batch-result-body" id="batch-${i}">
          ${resHttp.error && resHttps.error
            ? `<div class="error-message">${ICONS.alert}<span>HTTP: ${esc(resHttp.error)} | HTTPS: ${esc(resHttps.error)}</span></div>`
            : renderDualProtocolComparison(item, `batch-split-${i}`)}
          ${renderBatchTls(item.tls)}
        </div>`;
    } else {
      const result = item.result || item;
      const urlLabel = item.target || result.url;
      const isHttps = /^https:\/\//i.test(urlLabel);
      const score = result.error ? 0 : calculateScore(result);
      const chipCls = scoreToChipClass(score, Boolean(result.error));

      html += `
        <div class="batch-result-header" data-batch-idx="${i}">
          <div class="batch-head-top">
            <div class="batch-head-left">
              <span class="proto-badge ${isHttps ? 'proto-https' : 'proto-http'}">${isHttps ? 'HTTPS' : 'HTTP'}</span>
              <span class="batch-url">${esc(urlLabel)}</span>
            </div>
            <div class="batch-head-right">
              ${result.error
                ? '<span class="csp-mini-chip is-danger">Error</span>'
                : `<span class="csp-mini-chip">HTTP ${result.status_code}</span>`}
              <span class="csp-mini-chip ${chipCls}">Score ${score} · ${scoreGrade(score)}</span>
              ${renderBatchTlsBadge(item.tls)}
              <span class="chevron">${ICONS.chevron}</span>
            </div>
          </div>
          <div class="batch-head-chips">${buildResultOverviewChips(result)}</div>
        </div>
        <div class="batch-result-body" id="batch-${i}">
          ${result.error
            ? `<div class="error-message">${ICONS.alert}<span>${esc(result.error)}</span></div>`
            : renderSingleResult(result)}
          ${renderBatchTls(item.tls)}
        </div>`;
    }
  });

  setTimeout(() => {
    const headers = document.querySelectorAll('#tab-batch .batch-result-header');
    headers.forEach(el => {
      el.addEventListener('click', () => {
        el.classList.toggle('open');
        const body = el.nextElementSibling;
        body.classList.toggle('open');
        if (body.classList.contains('open') && el.dataset.batchDual === '1') {
          const idx = el.dataset.batchIdx;
          requestAnimationFrame(() => {
            alignPanelElements(
              document.getElementById(`batch-split-${idx}-http`),
              document.getElementById(`batch-split-${idx}-https`)
            );
          });
        }
      });
    });

    const expandAllBtn = document.getElementById('batch-expand-all-btn');
    if (expandAllBtn) {
      expandAllBtn.addEventListener('click', () => {
        const anyClosed = Array.from(headers).some(h => !h.classList.contains('open'));
        headers.forEach(h => {
          h.classList.toggle('open', anyClosed);
          h.nextElementSibling.classList.toggle('open', anyClosed);
          if (anyClosed && h.dataset.batchDual === '1') {
            const idx = h.dataset.batchIdx;
            requestAnimationFrame(() => {
              alignPanelElements(
                document.getElementById(`batch-split-${idx}-http`),
                document.getElementById(`batch-split-${idx}-https`)
              );
            });
          }
        });
        expandAllBtn.textContent = anyClosed ? 'Collapse All' : 'Expand All';
      });
    }
  }, 0);

  return html;
}

// --- Universal Header & Check Inspector (Block Chips, Knowledge Base & Native <dialog>) ---

const CSP_DIRECTIVE_DOCS = {
  'default-src': 'Fallback policy for fetch directives (scripts, styles, images, fonts, connections) that do not define their own rule.',
  'script-src': 'Defines allowed sources for JavaScript execution (external scripts, inline blocks, hashes, and nonces).',
  'script-src-elem': 'Defines allowed sources specifically for <script> elements and script requests.',
  'script-src-attr': 'Defines allowed sources for inline JavaScript event handlers (e.g., onclick, onload attributes).',
  'style-src': 'Defines allowed sources for stylesheets (CSS files and inline styles).',
  'style-src-elem': 'Defines allowed sources specifically for <style> elements and <link rel="stylesheet"> requests.',
  'style-src-attr': 'Defines allowed sources for inline style="..." attributes on individual HTML elements.',
  'img-src': 'Defines valid origins and schemes (such as https:, data:, blob:) from which images and favicons can be loaded.',
  'font-src': 'Defines valid sources for web fonts loaded via @font-face rules.',
  'connect-src': 'Restricts URLs that scripts can connect to via fetch(), XMLHttpRequest, WebSocket, and EventSource.',
  'media-src': 'Defines valid sources for loading audio and video media (<audio>, <video>, <track>).',
  'object-src': 'Controls legacy plugin objects (<object>, <embed>, <applet>). Setting to \'none\' is strongly recommended.',
  'frame-src': 'Defines valid URLs that this page is allowed to embed inside <frame> and <iframe> elements.',
  'child-src': 'Defines valid sources for web workers and nested browsing contexts such as frames.',
  'worker-src': 'Restricts valid URLs for Worker, SharedWorker, and ServiceWorker scripts.',
  'manifest-src': 'Specifies valid sources for web application manifest files.',
  'prefetch-src': 'Specifies valid resources that may be prefetched or prerendered.',
  'fenced-frame-src': 'Defines valid sources for nested browsing contexts loaded into <fencedframe> elements.',
  'base-uri': 'Restricts URLs permitted in the document\'s <base> element, preventing base-tag hijacking of relative URLs.',
  'form-action': 'Restricts target URLs to which HTML <form> submissions can be sent.',
  'frame-ancestors': 'Specifies which parent origins may embed this page in <frame>, <iframe>, or <object> (protects against Clickjacking).',
  'navigate-to': 'Restricts the destinations to which the document can initiate navigations.',
  'sandbox': 'Enables an iframe-style sandbox for the document, restricting scripts, forms, or popups unless explicitly allowed.',
  'upgrade-insecure-requests': 'Instructs the browser to automatically upgrade all plain HTTP resource URLs to HTTPS before fetching.',
  'block-all-mixed-content': 'Prevents loading any HTTP subresources when the page is loaded over HTTPS (superseded by upgrade-insecure-requests).',
  'require-trusted-types-for': 'Enforces Trusted Types for DOM XSS sinks (e.g., innerHTML) so raw strings cannot be injected.',
  'trusted-types': 'Restricts which Trusted Types policy names are allowed to be created in JavaScript.',
  'report-uri': 'Legacy directive specifying an endpoint where the browser sends CSP violation reports.',
  'report-to': 'Specifies a Reporting API endpoint group to receive CSP violation telemetry.',
  'plugin-types': 'Legacy directive restricting MIME types of plugins that can be invoked via <object> or <embed>.',
};

const CSP_TOKEN_HINTS = {
  "'none'": { cls: 'tok-strict', note: 'blocks all' },
  "'self'": { cls: 'tok-self', note: 'same origin' },
  "'strict-dynamic'": { cls: 'tok-strict', note: 'trust propagated' },
  "'unsafe-inline'": { cls: 'tok-risk', note: 'allows inline code' },
  "'unsafe-eval'": { cls: 'tok-danger', note: 'allows eval()' },
  "'wasm-unsafe-eval'": { cls: 'tok-risk', note: 'allows Wasm compile' },
  "'unsafe-hashes'": { cls: 'tok-risk', note: 'inline handler hashes' },
  "'report-sample'": { cls: 'tok-self', note: 'include code sample' },
  '*': { cls: 'tok-danger', note: 'wildcard any origin' },
};

const HEADER_DOCS = {
  'strict-transport-security': {
    overview: 'HTTP Strict Transport Security (HSTS) instructs browsers to connect to this domain exclusively over encrypted HTTPS, preventing SSL-stripping and downgrade attacks.',
    shortRec: 'max-age=63072000; includeSubDomains; preload',
    recommended: 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
  },
  'content-security-policy': {
    overview: 'Content Security Policy (CSP) restricts where scripts, styles, frames, images, and network connections can originate, acting as a primary defense against Cross-Site Scripting (XSS) and Clickjacking.',
    shortRec: "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    recommended: "Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'",
  },
  'content-security-policy-report-only': {
    overview: 'Runs a Content Security Policy in monitoring-only mode: violations are reported without blocking page resources, ideal for testing policy changes safely.',
    shortRec: "default-src 'self'; report-to csp-endpoint",
    recommended: "Content-Security-Policy-Report-Only: default-src 'self'; report-to csp-endpoint",
  },
  'x-frame-options': {
    overview: 'Controls whether browsers are allowed to embed this page inside <frame>, <iframe>, <embed>, or <object>, protecting users from UI-redressing (Clickjacking) attacks.',
    shortRec: 'DENY or SAMEORIGIN',
    recommended: 'X-Frame-Options: DENY',
  },
  'x-content-type-options': {
    overview: 'Prevents browsers from MIME-sniffing a response away from its declared Content-Type, blocking attacks where user-uploaded files are misinterpreted as executable HTML or JavaScript.',
    shortRec: 'nosniff',
    recommended: 'X-Content-Type-Options: nosniff',
  },
  'referrer-policy': {
    overview: 'Controls how much URL path and query-string information is sent in the Referer header when navigating away or fetching subresources, preventing sensitive URL token leaks.',
    shortRec: 'strict-origin-when-cross-origin',
    recommended: 'Referrer-Policy: strict-origin-when-cross-origin',
  },
  'permissions-policy': {
    overview: 'Explicitly enables or disables sensitive browser APIs and hardware sensors (camera, microphone, geolocation, USB, payment) for the document and any embedded iframes.',
    shortRec: 'camera=(), microphone=(), geolocation=()',
    recommended: 'Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  },
  'cache-control': {
    overview: 'Defines how browsers, CDNs, and shared proxies cache the HTTP response. Dynamic or authenticated endpoints should include no-store so private data is never persisted to disk.',
    shortRec: 'no-store, max-age=0',
    recommended: 'Cache-Control: no-store, max-age=0',
  },
  'cross-origin-opener-policy': {
    overview: 'Isolates the top-level browsing context from cross-origin popups and openers, preventing window.opener manipulation and cross-origin XS-Leak / Spectre side-channel attacks.',
    shortRec: 'same-origin',
    recommended: 'Cross-Origin-Opener-Policy: same-origin',
  },
  'cross-origin-embedder-policy': {
    overview: 'Prevents a document from loading cross-origin subresources unless they explicitly grant permission via CORP or CORS, required alongside COOP for crossOriginIsolated.',
    shortRec: 'require-corp',
    recommended: 'Cross-Origin-Embedder-Policy: require-corp',
  },
  'cross-origin-resource-policy': {
    overview: 'Tells browsers which origins are allowed to load this specific resource (images, scripts, JSON), defending against cross-site script inclusion (XSSI) and Spectre.',
    shortRec: 'same-origin',
    recommended: 'Cross-Origin-Resource-Policy: same-origin',
  },
  'x-xss-protection': {
    overview: 'Legacy header for older browser XSS filters. Modern security guidance recommends setting X-XSS-Protection: 0 (to avoid filter-induced side-channel bugs) and relying on CSP instead.',
    shortRec: '0',
    recommended: 'X-XSS-Protection: 0',
  },
  'access-control-allow-origin': {
    overview: 'Specifies which external origin is permitted to read responses in cross-origin fetch/XHR requests. Avoid "*" on authenticated endpoints.',
    shortRec: 'https://trusted.example.com',
    recommended: 'Access-Control-Allow-Origin: https://trusted.example.com',
  },
  'access-control-allow-credentials': {
    overview: 'Indicates whether browsers may expose the response when requests include cookies, Authorization headers, or TLS client certificates.',
  },
  'access-control-allow-methods': {
    overview: 'Lists HTTP methods permitted when accessing the resource in response to a CORS preflight request.',
  },
  'access-control-allow-headers': {
    overview: 'Lists custom HTTP request headers permitted during an actual CORS request following preflight.',
  },
  'access-control-expose-headers': {
    overview: 'Whitelists response headers that JavaScript in cross-origin browsers is allowed to read via response.headers.',
  },
  'access-control-max-age': {
    overview: 'Defines how many seconds the results of a CORS preflight OPTIONS check can be cached by the browser.',
  },
  'vary': {
    overview: 'Instructs caches which request headers affect the response content. Dynamic CORS origins must include Vary: Origin to prevent cache poisoning.',
  },
  'set-cookie': {
    overview: 'Sets HTTP cookies on the client browser. Session and sensitive cookies should always include Secure, HttpOnly, and SameSite=Lax or Strict.',
    recommended: 'Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Path=/',
  },
  'server': {
    overview: 'Identifies the origin web server software. Exposing exact version numbers helps attackers fingerprint known CVEs — strip or genericize server banners.',
    recommended: 'Remove version numbers or omit the Server header where possible.',
  },
  'x-powered-by': {
    overview: 'Non-standard header disclosing the backend runtime or framework (e.g., Express, PHP, ASP.NET). Remove to reduce technology fingerprinting.',
    recommended: 'Disable X-Powered-By in framework settings (e.g., app.disable("x-powered-by")).',
  },
  'x-aspnet-version': { overview: 'Discloses the exact Microsoft ASP.NET runtime version. Disable via <httpRuntime enableVersionHeader="false" />.' },
  'x-generator': { overview: 'Discloses the CMS or static site generator used to build the page.' },
  'x-runtime': { overview: 'Reports server-side request execution duration, potentially aiding timing side-channel attacks.' },
  'via': { overview: 'Added by reverse proxies and gateways, sometimes revealing internal proxy topology or software versions.' },
  'x-cache': { overview: 'Indicates whether the response was served as a HIT or MISS by an upstream CDN or caching proxy.' },
  'cf-ray': { overview: 'Cloudflare request trace identifier indicating the edge datacenter that handled the connection.' },
  'server-timing': { overview: 'Communicates backend performance metrics to browser DevTools; avoid exposing internal service names in production.' },
  'content-type': { overview: 'Declares the media MIME type and character encoding (e.g., charset=utf-8) of the response body.' },
  'location': { overview: 'Target URL used in 3xx HTTP redirects (such as upgrading plain HTTP to HTTPS).' },
  'alt-svc': { overview: 'Advertises alternative network protocols/ports such as HTTP/3 (QUIC, h3=":443") available for this origin.' },
  'etag': { overview: 'Opaque validator token representing a specific version of a resource for conditional cache validation.' },
  'nel': { overview: 'Network Error Logging configuration enabling browsers to report connection/TLS/DNS failures.' },
  'report-to': { overview: 'Configures Reporting API endpoint groups for CSP, NEL, and deprecation telemetry.' },
  'reporting-endpoints': { overview: 'Modern Reporting API v1 header defining named endpoint URLs for security violation reports.' },
  'timing-allow-origin': { overview: 'Specifies origins allowed to view detailed Resource Timing API metrics for cross-origin resources.' },
};

const PERMISSIONS_FEATURE_DOCS = {
  'accelerometer': 'Access to device motion/acceleration sensors.',
  'ambient-light-sensor': 'Access to ambient light level sensors.',
  'autoplay': 'Automatic playback of audio/video media without user interaction.',
  'browsing-topics': 'Google Topics API for interest-based advertising.',
  'camera': 'Access to video input / webcam devices.',
  'display-capture': 'Screen sharing via getDisplayMedia().',
  'encrypted-media': 'Encrypted Media Extensions (EME / DRM) playback.',
  'fullscreen': 'Entering fullscreen mode via requestFullscreen().',
  'geolocation': 'Access to user physical location coordinates.',
  'gyroscope': 'Access to device orientation/gyroscope sensors.',
  'hid': 'WebHID access to human interface hardware devices.',
  'idle-detection': 'Detecting when the user is idle or screen is locked.',
  'interest-cohort': 'Legacy FLoC cohort tracking (set to () to opt out).',
  'local-fonts': 'Enumeration of locally installed system fonts.',
  'magnetometer': 'Access to compass/magnetometer sensors.',
  'microphone': 'Access to audio input / microphone devices.',
  'midi': 'WebMIDI access to musical instrument devices.',
  'bluetooth': 'Web Bluetooth access to nearby BLE peripherals.',
  'payment': 'Payment Request API usage in embedded contexts.',
  'picture-in-picture': 'Floating Picture-in-Picture video mode.',
  'publickey-credentials-get': 'WebAuthn / Passkey authentication assertions.',
  'publickey-credentials-create': 'WebAuthn / Passkey credential registration.',
  'screen-wake-lock': 'Preventing the device screen from dimming or locking.',
  'serial': 'Web Serial API access to serial/COM ports.',
  'sync-xhr': 'Synchronous XMLHttpRequest calls on the main thread.',
  'usb': 'WebUSB direct access to USB peripherals.',
  'web-share': 'Sharing content via native OS share sheet.',
  'xr-spatial-tracking': 'WebXR virtual/augmented reality spatial tracking.',
};

const CACHE_DIRECTIVE_DOCS = {
  'no-store': { desc: 'Prevents browsers and intermediate caches from storing any copy of the response on disk or memory (best for sensitive data).', cls: 'is-good' },
  'no-cache': { desc: 'Allows caching, but forces revalidation with the origin server before reusing the cached response.', cls: '' },
  'private': { desc: 'Response may be stored only by a user\'s private browser cache, never by shared CDN/proxy caches.', cls: 'is-good' },
  'public': { desc: 'Allows any shared proxy or CDN cache along the path to store the response.', cls: 'is-risk' },
  'must-revalidate': { desc: 'Once stale, caches must not use the response without successful validation with the origin server.', cls: '' },
  'proxy-revalidate': { desc: 'Same as must-revalidate, but applies strictly to shared proxy/CDN caches.', cls: '' },
  'immutable': { desc: 'Indicates the response body will never change while fresh, skipping conditional revalidation on reload.', cls: '' },
  'no-transform': { desc: 'Forbids intermediaries/proxies from modifying or recompressing the response payload.', cls: '' },
};

const REFERRER_DOCS = {
  'no-referrer': { desc: 'Omits the Referer header completely on every request (maximum privacy).', cls: 'is-good' },
  'same-origin': { desc: 'Sends full URL on same-origin requests, and omits Referer completely on cross-origin requests.', cls: 'is-good' },
  'strict-origin': { desc: 'Sends only the origin (no path/query) when security level stays equal (HTTPS→HTTPS), omits on downgrade.', cls: 'is-good' },
  'strict-origin-when-cross-origin': { desc: 'Sends full URL on same-origin, only the origin on cross-origin HTTPS→HTTPS, and nothing on HTTPS→HTTP downgrade (modern default & recommended).', cls: 'is-good' },
  'origin': { desc: 'Always sends only the origin (scheme + host) without URL path or query parameters, even on HTTP downgrades.', cls: '' },
  'origin-when-cross-origin': { desc: 'Sends full URL on same-origin and origin-only cross-origin, including over unencrypted HTTP downgrades.', cls: 'is-risk' },
  'no-referrer-when-downgrade': { desc: 'Sends the full URL (including path & query string!) to any HTTPS third party, omitting only on HTTPS→HTTP.', cls: 'is-risk' },
  'unsafe-url': { desc: 'Always leaks the full URL (including sensitive paths & query tokens) to all origins, even plain HTTP.', cls: 'is-danger' },
};

function getHeaderDoc(name) {
  const key = (name || '').toLowerCase().trim();
  return HEADER_DOCS[key] || {
    overview: 'HTTP response header returned by the server or intermediate proxy.',
  };
}

function isCspHeader(name) {
  const n = (name || '').toLowerCase().trim();
  return n === 'content-security-policy' || n === 'content-security-policy-report-only';
}

function parseCspDirectives(raw) {
  if (!raw) return [];
  return raw
    .split(';')
    .map(chunk => chunk.trim())
    .filter(Boolean)
    .map(chunk => {
      const parts = chunk.split(/\s+/);
      const name = parts[0].toLowerCase();
      const values = parts.slice(1);
      return { name, values, raw: chunk };
    });
}

// Split comma-separated lists while keeping commas inside parentheses/quotes intact
function splitTopLevelCommas(str) {
  const out = [];
  let cur = '';
  let depth = 0;
  let inQuote = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '"' && str[i - 1] !== '\\') inQuote = !inQuote;
    else if (!inQuote && ch === '(') depth++;
    else if (!inQuote && ch === ')') depth = Math.max(0, depth - 1);
    if (!inQuote && depth === 0 && ch === ',') {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function parseHeaderIntoBlocks(name, value) {
  const key = (name || '').toLowerCase().trim();
  const val = String(value ?? '').trim();
  if (!val) return [];

  if (isCspHeader(key)) {
    return parseCspDirectives(val).map(d => {
      const desc = CSP_DIRECTIVE_DOCS[d.name] || 'Custom or browser-specific Content Security Policy directive.';
      const tokens = d.values.map(v => ({ token: v, ...classifyCspToken(v) }));
      const hasDanger = tokens.some(t => t.cls === 'tok-danger');
      const hasRisk = tokens.some(t => t.cls === 'tok-risk');
      const isStrict = d.values.length === 1 && d.values[0].toLowerCase() === "'none'";
      const chipCls = hasDanger ? 'is-danger' : hasRisk ? 'is-risk' : isStrict ? 'is-good' : '';
      return {
        label: d.name,
        chipText: d.name,
        chipCls,
        desc,
        tokens: tokens.length ? tokens : [{ token: '(enabled)', cls: 'tok-self', note: 'boolean directive' }],
        status: hasDanger || hasRisk ? 'warning' : isStrict ? 'secure' : '',
      };
    });
  }

  if (key === 'strict-transport-security') {
    return val.split(';').map(s => s.trim()).filter(Boolean).map(part => {
      const lower = part.toLowerCase();
      if (lower.startsWith('max-age')) {
        const secs = parseInt((part.split('=')[1] || '').trim(), 10);
        const days = Number.isFinite(secs) ? Math.round(secs / 86400) : null;
        const ok = Number.isFinite(secs) && secs >= 31536000;
        const zero = secs === 0;
        return {
          label: part,
          chipText: part,
          chipCls: zero ? 'is-danger' : ok ? 'is-good' : 'is-risk',
          desc: Number.isFinite(secs)
            ? `Enforces HTTPS-only connections for ${secs.toLocaleString()} seconds (~${days} days). Recommended minimum is 31,536,000s (1 year).`
            : 'Specifies how long (in seconds) browsers remember to force HTTPS.',
          tokens: [{ token: part, cls: zero ? 'tok-danger' : ok ? 'tok-strict' : 'tok-risk', note: days !== null ? `${days} days` : '' }],
          status: zero || !ok ? 'warning' : 'secure',
        };
      }
      if (lower === 'includesubdomains') {
        return {
          label: 'includeSubDomains',
          chipText: 'includeSubDomains',
          chipCls: 'is-good',
          desc: 'Extends HSTS protection to every subdomain under this domain.',
          tokens: [{ token: 'includeSubDomains', cls: 'tok-strict', note: 'all subdomains covered' }],
          status: 'secure',
        };
      }
      if (lower === 'preload') {
        return {
          label: 'preload',
          chipText: 'preload',
          chipCls: 'is-good',
          desc: 'Indicates consent to bake this domain into browser HSTS preload lists so even first-time visits never use HTTP.',
          tokens: [{ token: 'preload', cls: 'tok-strict', note: 'preload list eligible' }],
          status: 'secure',
        };
      }
      return { label: part, chipText: part, chipCls: '', desc: 'HSTS directive parameter.', tokens: [{ token: part, cls: '', note: '' }] };
    });
  }

  if (key === 'permissions-policy' || key === 'feature-policy') {
    const sep = val.includes(',') || val.includes('=(') ? splitTopLevelCommas(val) : val.split(';').map(s => s.trim()).filter(Boolean);
    return sep.map(item => {
      const eqIdx = item.indexOf('=');
      const feat = (eqIdx >= 0 ? item.slice(0, eqIdx) : item).trim().toLowerCase();
      const allowRaw = (eqIdx >= 0 ? item.slice(eqIdx + 1) : '').trim();
      const isDisabled = allowRaw === '()' || allowRaw.includes("'none'");
      const isWildcard = allowRaw === '*' || allowRaw === '(*)';
      const inner = allowRaw.startsWith('(') && allowRaw.endsWith(')') ? allowRaw.slice(1, -1).trim() : allowRaw;
      const allowTokens = inner ? inner.split(/\s+/) : ['() — disabled'];
      return {
        label: feat,
        chipText: isDisabled ? `${feat}=()` : item.length <= 28 ? item : `${feat}=(...)`,
        chipCls: isWildcard ? 'is-risk' : isDisabled ? 'is-good' : '',
        desc: PERMISSIONS_FEATURE_DOCS[feat] || `Controls browser access to the "${feat}" feature in this document and nested iframes.`,
        tokens: allowTokens.map(t => ({
          token: t,
          cls: isDisabled ? 'tok-strict' : isWildcard ? 'tok-risk' : 'tok-self',
          note: isDisabled ? 'blocked everywhere' : t === 'self' ? 'same origin only' : isWildcard ? 'all origins' : '',
        })),
        status: isWildcard ? 'warning' : isDisabled ? 'secure' : '',
      };
    });
  }

  if (key === 'cache-control') {
    return splitTopLevelCommas(val).map(part => {
      const [kRaw, vRaw] = part.split('=');
      const dKey = kRaw.trim().toLowerCase();
      const known = CACHE_DIRECTIVE_DOCS[dKey];
      let desc = known ? known.desc : 'HTTP caching directive.';
      let chipCls = known ? known.cls : '';
      if (dKey === 'max-age' || dKey === 's-maxage') {
        const s = parseInt((vRaw || '').trim(), 10);
        desc = dKey === 's-maxage'
          ? `Shared CDN/proxy cache freshness lifetime: ${Number.isFinite(s) ? s.toLocaleString() + 's' : part}.`
          : `Browser cache freshness lifetime: ${Number.isFinite(s) ? s.toLocaleString() + 's' : part}.`;
        if (s === 0) chipCls = 'is-good';
      }
      return {
        label: part,
        chipText: part,
        chipCls,
        desc,
        tokens: [{ token: part, cls: chipCls === 'is-good' ? 'tok-strict' : chipCls === 'is-risk' ? 'tok-risk' : '', note: '' }],
        status: chipCls === 'is-good' ? 'secure' : chipCls === 'is-risk' ? 'warning' : '',
      };
    });
  }

  if (key === 'referrer-policy') {
    return splitTopLevelCommas(val).map(part => {
      const k = part.toLowerCase();
      const info = REFERRER_DOCS[k] || { desc: 'Referrer policy token.', cls: '' };
      return {
        label: part,
        chipText: part,
        chipCls: info.cls,
        desc: info.desc,
        tokens: [{ token: part, cls: info.cls === 'is-good' ? 'tok-strict' : info.cls === 'is-danger' ? 'tok-danger' : info.cls === 'is-risk' ? 'tok-risk' : '', note: '' }],
        status: info.cls === 'is-good' ? 'secure' : info.cls ? 'warning' : '',
      };
    });
  }

  if (key === 'x-frame-options') {
    const upper = val.toUpperCase();
    const ok = upper === 'DENY' || upper === 'SAMEORIGIN';
    const desc = upper === 'DENY'
      ? 'Completely forbids any site (even the same origin) from framing this page.'
      : upper === 'SAMEORIGIN'
        ? 'Allows framing only by pages on the exact same origin; blocks all third-party framing.'
        : 'Non-standard or deprecated X-Frame-Options value. Prefer DENY, SAMEORIGIN, or CSP frame-ancestors.';
    return [{
      label: val,
      chipText: val,
      chipCls: ok ? 'is-good' : 'is-risk',
      desc,
      tokens: [{ token: val, cls: ok ? 'tok-strict' : 'tok-risk', note: ok ? 'anti-clickjacking' : 'invalid/legacy' }],
      status: ok ? 'secure' : 'warning',
    }];
  }

  if (key === 'x-content-type-options') {
    const ok = val.toLowerCase() === 'nosniff';
    return [{
      label: val,
      chipText: val,
      chipCls: ok ? 'is-good' : 'is-risk',
      desc: ok
        ? 'Strictly enforces declared MIME types on scripts and stylesheets, blocking MIME-confusion attacks.'
        : 'Unrecognized value — X-Content-Type-Options only accepts "nosniff".',
      tokens: [{ token: val, cls: ok ? 'tok-strict' : 'tok-risk', note: ok ? 'enforced' : 'expected nosniff' }],
      status: ok ? 'secure' : 'warning',
    }];
  }

  if (key === 'cross-origin-opener-policy' || key === 'cross-origin-embedder-policy' || key === 'cross-origin-resource-policy') {
    return val.split(';').map(s => s.trim()).filter(Boolean).map(part => {
      const lower = part.toLowerCase();
      const good = ['same-origin', 'same-site', 'require-corp', 'credentialless'].includes(lower);
      const risky = ['unsafe-none', 'cross-origin'].includes(lower);
      const descMap = {
        'same-origin': 'Strictly restricts sharing/loading exclusively to the exact same origin.',
        'same-origin-allow-popups': 'Isolates from cross-origin openers while retaining references to popups opened by this page.',
        'same-site': 'Permits loading from subdomains belonging to the same registrable site.',
        'require-corp': 'Requires cross-origin subresources to explicitly opt in via CORP or CORS.',
        'credentialless': 'Loads cross-origin no-cors resources without cookies/credentials to achieve isolation.',
        'unsafe-none': 'Default browser behavior — no cross-origin isolation enforced.',
        'cross-origin': 'Explicitly allows any cross-origin website to embed or fetch this resource.',
      };
      return {
        label: part,
        chipText: part,
        chipCls: good ? 'is-good' : risky ? 'is-risk' : '',
        desc: descMap[lower] || 'Cross-origin isolation parameter.',
        tokens: [{ token: part, cls: good ? 'tok-strict' : risky ? 'tok-risk' : '', note: '' }],
        status: good ? 'secure' : risky ? 'warning' : '',
      };
    });
  }

  if (key === 'x-xss-protection') {
    return val.split(';').map(s => s.trim()).filter(Boolean).map(part => {
      const lower = part.toLowerCase();
      const desc = lower === '0'
        ? 'Disables the legacy browser XSS Auditor (modern OWASP recommendation to prevent auditor side-channel leaks).'
        : lower === '1'
          ? 'Enables legacy browser XSS filtering in older pre-Chromium/IE browsers.'
          : lower === 'mode=block'
            ? 'Instructs legacy XSS filters to block rendering the entire page rather than sanitizing inline scripts.'
            : 'X-XSS-Protection parameter.';
      return {
        label: part,
        chipText: part,
        chipCls: lower === '0' || lower === 'mode=block' ? 'is-good' : '',
        desc,
        tokens: [{ token: part, cls: lower === '0' ? 'tok-strict' : 'tok-self', note: '' }],
      };
    });
  }

  if (key.startsWith('access-control-') || key === 'vary') {
    return splitTopLevelCommas(val).map(part => {
      const lower = part.toLowerCase();
      const danger = part === '*' || lower === 'null';
      let desc = 'Configured header value.';
      if (key === 'access-control-allow-origin') {
        desc = part === '*'
          ? 'Wildcard allows JavaScript on ANY website to read responses (unsafe if sensitive data is returned).'
          : lower === 'null'
            ? 'Allows "null" origin — dangerous because sandboxed iframes can forge null-origin requests.'
            : `Explicitly trusts cross-origin requests from ${part}.`;
      } else if (key === 'access-control-allow-credentials') {
        desc = lower === 'true'
          ? 'Allows cross-origin requests to include cookies and Authorization headers.'
          : 'Credentials disabled for cross-origin requests.';
      }
      return {
        label: part,
        chipText: part,
        chipCls: danger ? 'is-risk' : '',
        desc,
        tokens: [{ token: part, cls: danger ? 'tok-risk' : 'tok-self', note: '' }],
        status: danger ? 'warning' : '',
      };
    });
  }

  // Generic semicolon or comma parameter splitting for other HTTP headers (content-type, set-cookie, alt-svc, etc.)
  const semiParts = val.includes(';') ? val.split(';').map(s => s.trim()).filter(Boolean) : [val];
  if (semiParts.length > 1) {
    return semiParts.map((part, idx) => ({
      label: idx === 0 ? 'Primary Value' : (part.split('=')[0] || `Param ${idx}`),
      chipText: part.length > 48 ? part.slice(0, 45) + '…' : part,
      chipCls: '',
      desc: idx === 0 ? 'Primary header value.' : 'Header attribute / parameter.',
      tokens: [{ token: part, cls: '', note: '' }],
    }));
  }

  return [{
    label: 'Value',
    chipText: val.length > 68 ? val.slice(0, 65) + '…' : val,
    chipCls: '',
    desc: getHeaderDoc(key).overview,
    tokens: [{ token: val, cls: '', note: '' }],
  }];
}

function buildInlineChipsForHeader(name, value) {
  const blocks = parseHeaderIntoBlocks(name, value);
  if (!blocks.length) {
    return { chipsHTML: '<span class="csp-mini-chip">(empty)</span>', count: 0 };
  }
  const maxVisible = 7;
  const shown = blocks.slice(0, maxVisible).map(b =>
    `<span class="csp-mini-chip${b.chipCls ? ' ' + b.chipCls : ''}">${esc(b.chipText)}</span>`
  );
  if (blocks.length > maxVisible) {
    shown.push(`<span class="csp-mini-chip is-more">+${blocks.length - maxVisible} more</span>`);
  }
  return { chipsHTML: shown.join(''), count: blocks.length };
}

function classifyCspToken(token) {
  const lower = token.toLowerCase();
  if (CSP_TOKEN_HINTS[lower]) return CSP_TOKEN_HINTS[lower];
  if (/^'(sha256|sha384|sha512)-/i.test(token)) return { cls: 'tok-hash', note: 'hash' };
  if (/^'nonce-/i.test(token)) return { cls: 'tok-hash', note: 'nonce' };
  if (lower === 'http:' || lower === 'ws:') return { cls: 'tok-danger', note: 'unencrypted scheme' };
  if (/^[a-z][a-z0-9+.-]*:$/i.test(token)) return { cls: 'tok-scheme', note: 'scheme' };
  if (token.includes('*')) return { cls: 'tok-risk', note: 'wildcard host' };
  return { cls: '', note: '' };
}

let currentCopyPayload = '';
let currentCopyLabelDefault = 'Copy Header';

function bindDialogBackdropClose(dialog) {
  if (!dialog || ('closedBy' in HTMLDialogElement.prototype)) return;
  const isOutside = (e) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener('pointerdown', (e) => {
    pressedOutside = e.target === dialog && isOutside(e);
  });
  dialog.addEventListener('pointerup', (e) => {
    if (pressedOutside && e.target === dialog && isOutside(e)) dialog.close();
    pressedOutside = false;
  });
}

(function initCspDialog() {
  const dialog = document.getElementById('csp-dialog');
  if (!dialog) return;

  const iconSlot = document.getElementById('csp-dialog-icon');
  if (iconSlot) iconSlot.innerHTML = ICONS.shield;

  bindDialogBackdropClose(dialog);

  const copyBtn = document.getElementById('csp-copy-formatted-btn');
  if (copyBtn) {
    copyBtn.insertAdjacentHTML('afterbegin', ICONS.copy);
    copyBtn.addEventListener('click', async () => {
      if (!currentCopyPayload) return;
      await copyText(currentCopyPayload);
      const label = copyBtn.querySelector('.copy-label');
      if (label) {
        label.textContent = 'Copied';
        copyBtn.classList.add('copied');
        setTimeout(() => {
          label.textContent = currentCopyLabelDefault;
          copyBtn.classList.remove('copied');
        }, 1400);
      }
    });
  }
})();

function openInspectorFromEl(el) {
  const kind = el.dataset.inspectKind || 'raw';
  const name = el.dataset.inspectName || el.dataset.cspHeader || 'Header';
  const value = el.dataset.inspectValue !== undefined ? el.dataset.inspectValue : (el.dataset.cspValue || '');
  const extra = el.dataset.inspectExtra || '';
  openHeaderModal({ kind, name, value, extra });
}

function setDialogAccent(color, iconName) {
  const iconSlot = document.getElementById('csp-dialog-icon');
  if (!iconSlot) return;
  iconSlot.className = `section-icon ${color}`;
  iconSlot.innerHTML = ICONS[iconName] || ICONS.shield;
}

function renderBreakdownCards(cards) {
  return cards.map((c, idx) => {
    const cardCls = c.status === 'warning' ? ' has-risk' : c.status === 'secure' ? ' has-strict' : '';
    const badge = c.status === 'warning'
      ? `<span class="pill pill-warning">Review</span>`
      : c.status === 'secure'
        ? `<span class="pill pill-secure">Good</span>`
        : c.status === 'critical'
          ? `<span class="pill pill-critical">Critical</span>`
          : '';
    const tokensHTML = (c.tokens || []).map(t =>
      `<span class="csp-token ${t.cls || ''}">${esc(t.token)}${t.note ? `<span class="csp-token-note">· ${esc(t.note)}</span>` : ''}</span>`
    ).join('');
    return `
      <div class="csp-directive-card${cardCls}">
        <div class="csp-dir-top">
          <div class="csp-dir-title">
            <span class="csp-dir-idx">${String(idx + 1).padStart(2, '0')}</span>
            <span class="csp-dir-name">${esc(c.label)}</span>
          </div>
          ${badge}
        </div>
        <div class="csp-dir-desc">${esc(c.desc)}</div>
        ${tokensHTML ? `<div class="csp-tokens">${tokensHTML}</div>` : ''}
      </div>`;
  }).join('');
}

function renderTlsExplanation(text, tokenClass) {
  // Escape prose and cipher names separately; never interpret scanner text as HTML.
  return text.split(/(\b(?:TLS|SSL)_[A-Z0-9_]+\b)/g).map(part =>
    /^(?:TLS|SSL)_[A-Z0-9_]+$/.test(part)
      ? `<span class="csp-token tls-explanation-token ${tokenClass}">${esc(part)}</span>`
      : esc(part)
  ).join('');
}

function openHeaderModal({ kind, name, value, extra }) {
  const dialog = document.getElementById('csp-dialog');
  if (!dialog) return;

  const titleEl = document.getElementById('csp-dialog-title');
  const subEl = document.getElementById('csp-dialog-sub');
  const summaryEl = document.getElementById('csp-dialog-summary');
  const bodyEl = document.getElementById('csp-dialog-body');
  const copyLabelEl = document.getElementById('csp-copy-btn-label');

  const doc = getHeaderDoc(name);
  titleEl.textContent = name;

  if (kind === 'missing') {
    setDialogAccent('red', 'alert');
    subEl.textContent = 'Missing Security Header — Risk & Recommended Configuration';
    currentCopyLabelDefault = 'Copy Recommended';
    currentCopyPayload = doc.recommended || `${name}: `;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    summaryEl.innerHTML = `
      <span class="metric-pill mp-red">${ICONS.xCircle} Missing from Response</span>
      <span class="metric-pill mp-neutral">${ICONS.shield} Recommended Hardening</span>`;

    const recValue = (doc.recommended || '').split(':').slice(1).join(':').trim();
    const recBlocks = recValue ? parseHeaderIntoBlocks(name, recValue) : [];

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">What this header does</div>
        <div class="inspector-overview-text">${esc(doc.overview || extra)}</div>
        ${doc.recommended ? `<div class="inspector-rec-box"><div class="inspector-rec-title">Recommended Header</div>${esc(doc.recommended)}</div>` : ''}
      </div>
      ${recBlocks.length ? renderBreakdownCards(recBlocks) : ''}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'cookie') {
    setDialogAccent('magenta', 'cookie');
    titleEl.textContent = `Cookie: ${name}`;
    subEl.textContent = 'Set-Cookie Security Hardening Breakdown';
    currentCopyLabelDefault = 'Copy Example';
    currentCopyPayload = `Set-Cookie: ${name}=<value>; Secure; HttpOnly; SameSite=Lax; Path=/`;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    const missingList = value.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    const cookieFlags = [
      {
        flag: 'Secure',
        missing: missingList.some(m => m.includes('secure')),
        desc: 'Ensures the browser transmits this cookie exclusively over encrypted HTTPS connections, preventing plaintext interception on public networks.',
      },
      {
        flag: 'HttpOnly',
        missing: missingList.some(m => m.includes('httponly')),
        desc: 'Hides the cookie from client-side JavaScript (document.cookie), preventing session theft if an XSS vulnerability occurs.',
      },
      {
        flag: 'SameSite=Lax / Strict',
        missing: missingList.some(m => m.includes('samesite')),
        desc: 'Controls whether the cookie is sent with cross-site requests, defending authenticated endpoints against Cross-Site Request Forgery (CSRF).',
      },
    ];

    summaryEl.innerHTML = `
      <span class="metric-pill mp-yellow">${ICONS.zap} ${missingList.length} Missing Flag${missingList.length === 1 ? '' : 's'}</span>
      <span class="metric-pill mp-neutral">${ICONS.cookie} Set-Cookie Audit</span>`;

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">Cookie Security Overview</div>
        <div class="inspector-overview-text">${esc(HEADER_DOCS['set-cookie'].overview)}</div>
        <div class="inspector-rec-box"><div class="inspector-rec-title">Hardened Set-Cookie Template</div>${esc(currentCopyPayload)}</div>
      </div>
      ${renderBreakdownCards(cookieFlags.map(f => ({
        label: f.flag,
        desc: f.desc,
        status: f.missing ? 'warning' : 'secure',
        tokens: [{
          token: f.missing ? `Missing ${f.flag}` : `${f.flag} present`,
          cls: f.missing ? 'tok-danger' : 'tok-strict',
          note: f.missing ? 'add to Set-Cookie' : 'configured',
        }],
      })))}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'transport') {
    const status = extra || 'info';
    const color = status === 'secure' ? 'green' : status === 'insecure' ? 'red' : status === 'warning' ? 'yellow' : 'blue';
    setDialogAccent(color, 'shield');
    subEl.textContent = 'Transport & TLS Encryption Check';
    currentCopyLabelDefault = 'Copy Status';
    currentCopyPayload = `${name}: ${value}`;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    const transportDocs = {
      'Connection Status': 'Verifies whether the final HTTP response was delivered over an encrypted TLS/HTTPS channel with a valid certificate.',
      'Plain HTTP Upgrade': 'Tests port 80 (http://) to verify that plain HTTP visitors are immediately redirected (301/308) to HTTPS rather than served unencrypted content.',
      'HTTPS Availability': 'Checks whether the server also listens on HTTPS (port 443) when a plain HTTP URL was scanned.',
      'Redirection': 'Tracks whether an initial plain HTTP request automatically upgraded to an encrypted HTTPS endpoint.',
      'Certificate Error': 'Details TLS certificate validation failures (expired, self-signed, or hostname mismatch).',
      'Source': 'Indicates how response headers were loaded for offline analysis.',
    };

    const pillCls = status === 'secure' ? 'mp-green' : status === 'insecure' ? 'mp-red' : status === 'warning' ? 'mp-yellow' : 'mp-neutral';
    summaryEl.innerHTML = `<span class="metric-pill ${pillCls}">${ICONS.shield} ${esc(STATUS_LABELS[status] || 'Info')}</span>`;
    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">What this check verifies</div>
        <div class="inspector-overview-text">${esc(transportDocs[name] || 'Evaluates transport-layer encryption and redirect posture.')}</div>
      </div>
      ${renderBreakdownCards([{
        label: name,
        desc: 'Observed transport state during scan.',
        status: status === 'secure' ? 'secure' : status === 'insecure' ? 'critical' : status === 'warning' ? 'warning' : '',
        tokens: [{ token: value, cls: status === 'secure' ? 'tok-strict' : status === 'insecure' ? 'tok-danger' : status === 'warning' ? 'tok-risk' : 'tok-self', note: '' }],
      }])}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'tls-bp') {
    let bp = {};
    try { bp = JSON.parse(extra || '{}'); } catch {}
    const passed = Boolean(bp.passed);
    const sev = bp.severity || (passed ? 'secure' : 'warning');
    const color = passed ? 'green' : sev === 'critical' ? 'red' : 'yellow';
    const iconName = passed ? 'checkCircle' : 'zap';
    setDialogAccent(color, iconName);
    subEl.textContent = `Security Best Practice Check (${bp.id || 'TLS'})`;

    const evList = Array.isArray(bp.evidence) ? bp.evidence : [];
    currentCopyLabelDefault = passed ? 'Copy Status' : 'Copy Finding';
    currentCopyPayload = passed
      ? `${name}: PASS — ${value}`
      : `• ${bp.description || name}${evList.length ? `\n  Detected: ${evList.join(', ')}` : ''}\n  Remediation: ${bp.remediation || ''}`;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    const pillCls = passed ? 'mp-green' : sev === 'critical' ? 'mp-red' : 'mp-yellow';
    summaryEl.innerHTML = `
      <span class="metric-pill ${pillCls}">${ICONS[iconName]} ${passed ? 'PASS — Compliant' : (sev === 'critical' ? 'FAIL — Critical' : 'FAIL — Best Practice Gap')}</span>
      ${evList.length ? `<span class="metric-pill mp-neutral">${ICONS.list} ${evList.length} Evidence Item${evList.length === 1 ? '' : 's'}</span>` : ''}`;

    const tokCls = passed ? 'tok-strict' : sev === 'critical' ? 'tok-danger' : 'tok-risk';
    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">Security Best Practice / VA Finding details</div>
        <div class="inspector-overview-text">${esc(bp.description || value)}</div>
        ${bp.remediation ? `<div class="inspector-rec-box"><div class="inspector-rec-title">Recommended Remediation</div>${esc(bp.remediation)}</div>` : ''}
      </div>
      ${renderBreakdownCards([{
        label: value,
        desc: evList.length ? 'Observed on the server:' : 'Result:',
        status: passed ? 'secure' : sev === 'critical' ? 'critical' : 'warning',
        tokens: (evList.length ? evList : [value]).map(item => ({ token: item, cls: tokCls, note: '' })),
      }])}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'tls-sans') {
    setDialogAccent('cyan', 'globe');
    subEl.textContent = 'X.509 Subject Alternative Names (RFC 5280 / RFC 6125)';
    const sanList = value.split(',').map(s => s.trim()).filter(Boolean);
    currentCopyLabelDefault = 'Copy SANs';
    currentCopyPayload = sanList.join('\n');
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    summaryEl.innerHTML = `
      <span class="metric-pill mp-green">${ICONS.globe} ${sanList.length} DNS / IP Identit${sanList.length === 1 ? 'y' : 'ies'}</span>
      ${extra ? `<span class="metric-pill mp-neutral">${ICONS.lock} Scanned Host: ${esc(extra)}</span>` : ''}`;

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">What Subject Alternative Names (SANs) Do</div>
        <div class="inspector-overview-text">Modern browsers validate HTTPS hostnames exclusively against the X.509 Subject Alternative Name (SAN) extension rather than the legacy Common Name (CN). Wildcard entries (such as *.example.com) cover a single subdomain label only.</div>
      </div>
      ${renderBreakdownCards([{
        label: `Authorized Identities (${sanList.length})`,
        desc: 'All DNS names and IP addresses bound to this certificate.',
        status: 'secure',
        tokens: sanList.map(s => ({
          token: s,
          cls: s.startsWith('*.') ? 'tok-scheme' : 'tok-strict',
          note: s.startsWith('*.') ? 'wildcard' : '',
        })),
      }])}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'tls-pem') {
    setDialogAccent('magenta', 'code');
    subEl.textContent = 'X.509 PEM-Encoded Certificate (RFC 7468)';
    const [sha256Fp = '', chainMeta = ''] = extra.split('||');
    currentCopyLabelDefault = 'Copy PEM';
    currentCopyPayload = value;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    summaryEl.innerHTML = `
      <span class="metric-pill mp-green">${ICONS.checkCircle} Base64 DER · PEM</span>
      ${sha256Fp ? `<span class="metric-pill mp-neutral">SHA-256: ${esc(sha256Fp.slice(0, 29))}…</span>` : ''}`;

    const metaTokens = chainMeta
      ? chainMeta.split(' | ').map(s => s.trim()).filter(Boolean)
      : (sha256Fp ? [`SHA-256: ${sha256Fp}`] : []);

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">PEM Certificate Export</div>
        <div class="inspector-overview-text">Click <strong>Copy PEM</strong> in the top-right corner to copy the full Base64-encoded X.509 certificate for offline inspection with <code>openssl x509 -in cert.pem -text -noout</code> or trust-store verification.</div>
        <pre class="tls-pem-pre">${esc(value)}</pre>
      </div>
      ${metaTokens.length ? renderBreakdownCards([{
        label: 'Certificate Metadata',
        desc: 'Parsed X.509 certificate attributes and digest.',
        status: 'secure',
        tokens: metaTokens.map(t => ({ token: t, cls: 'tok-strict', note: '' })),
      }]) : ''}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'tls') {
    const parts = extra.split('||');
    const status = parts[0] || 'info';
    const category = parts[1] || 'TLS / SSL Security Check';
    const explanation = parts.slice(2).join('||') || 'Evaluates TLS protocol, cipher strength, certificate validity, and known cryptographic vulnerabilities.';

    const color = status === 'secure'
      ? 'green'
      : (status === 'insecure' || status === 'critical')
        ? 'red'
        : status === 'warning'
          ? 'yellow'
          : 'cyan';
    const iconName = (status === 'insecure' || status === 'critical' || status === 'warning') ? 'zap' : 'lock';
    setDialogAccent(color, iconName);
    subEl.textContent = category;
    currentCopyLabelDefault = 'Copy Value';
    currentCopyPayload = `${name}: ${value}`;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    const pillCls = status === 'secure'
      ? 'mp-green'
      : (status === 'insecure' || status === 'critical')
        ? 'mp-red'
        : status === 'warning'
          ? 'mp-yellow'
          : 'mp-neutral';
    const pillText = status === 'secure'
      ? 'Secure'
      : status === 'critical'
        ? 'Critical'
        : status === 'insecure'
          ? 'Insecure'
          : status === 'warning'
            ? 'Review'
            : 'Telemetry';

    summaryEl.innerHTML = `<span class="metric-pill ${pillCls}">${ICONS[iconName]} ${pillText}</span>`;

    let valueParts = [value];
    if (value.includes(' | ')) {
      valueParts = value.split(' | ').map(s => s.trim()).filter(Boolean);
    } else if (value.includes(' — ')) {
      const dashIdx = value.indexOf(' — ');
      const head = value.slice(0, dashIdx).trim();
      const rest = value.slice(dashIdx + 3).trim();
      const tail = rest.includes(', ')
        ? rest.split(', ').map(s => s.trim()).filter(Boolean)
        : rest.split(/\s+/).filter(Boolean);
      valueParts = [head, ...tail];
    } else if (value.includes(', ')) {
      valueParts = value.split(', ').map(s => s.trim()).filter(Boolean);
    }
    const observedCiphers = [...new Set(explanation.match(/\b(?:TLS|SSL)_[A-Z0-9_]+\b/g) || [])];
    const detailTokens = [...new Set([...valueParts, ...observedCiphers])];
    if (observedCiphers.length) {
      currentCopyPayload = `${name}: ${value}\n${observedCiphers.join('\n')}`;
    }


    const tokCls = status === 'secure'
      ? 'tok-strict'
      : (status === 'insecure' || status === 'critical')
        ? 'tok-danger'
        : status === 'warning'
          ? 'tok-risk'
          : 'tok-self';

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">Technical Explanation</div>
        <div class="inspector-overview-text">${renderTlsExplanation(explanation, tokCls)}</div>
      </div>
      ${renderBreakdownCards([{
        label: name,
        desc: 'Observed cryptographic or certificate state during active TLS probing.',
        status: status === 'secure' ? 'secure' : (status === 'insecure' || status === 'critical') ? 'critical' : status === 'warning' ? 'warning' : '',
        tokens: detailTokens.map(vp => ({ token: vp, cls: tokCls, note: '' })),
      }])}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  if (kind === 'warning') {
    const [sev = 'warning', rawVal = ''] = extra.split('||');
    setDialogAccent(sev === 'critical' ? 'red' : 'yellow', 'zap');
    subEl.textContent = `${SEVERITY_LABELS[sev] || 'Warning'} — Finding & Remediation`;
    currentCopyLabelDefault = doc.recommended ? 'Copy Fix' : 'Copy Finding';
    currentCopyPayload = doc.recommended || `${name}: ${value}`;
    if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

    const pillCls = sev === 'critical' ? 'mp-red' : sev === 'warning' ? 'mp-yellow' : 'mp-neutral';
    summaryEl.innerHTML = `<span class="metric-pill ${pillCls}">${ICONS.zap} ${esc(SEVERITY_LABELS[sev] || 'Info')}</span>`;

    const cards = [{
      label: 'Detected Issue',
      desc: value,
      status: sev === 'critical' ? 'critical' : 'warning',
      tokens: rawVal ? [{ token: `${name}: ${rawVal}`, cls: 'tok-risk', note: 'observed value' }] : [{ token: name, cls: 'tok-risk', note: '' }],
    }];
    if (rawVal) {
      const parsed = parseHeaderIntoBlocks(name, rawVal);
      if (parsed.length > 1) cards.push(...parsed);
    }

    bodyEl.innerHTML = `
      <div class="inspector-overview">
        <div class="inspector-overview-label">Background & Remediation</div>
        <div class="inspector-overview-text">${esc(doc.overview)}</div>
        ${doc.recommended ? `<div class="inspector-rec-box"><div class="inspector-rec-title">Recommended Action</div>${esc(doc.recommended)}</div>` : ''}
      </div>
      ${renderBreakdownCards(cards)}`;

    if (!dialog.open) dialog.showModal();
    return;
  }

  // Present Security Header, CORS Header, or Raw Response Header
  const blocks = parseHeaderIntoBlocks(name, value);
  const isCsp = isCspHeader(name);

  if (isCsp) {
    setDialogAccent('cyan', 'shield');
    const isReportOnly = name.toLowerCase().includes('report-only');
    subEl.textContent = isReportOnly
      ? 'Report-Only CSP — violations are logged without blocking resources'
      : 'Enforced Content Security Policy — directive-by-directive breakdown';
    currentCopyLabelDefault = 'Copy Formatted';
    const directives = parseCspDirectives(value);
    currentCopyPayload = directives.map(d => `${d.name}${d.values.length ? ' ' + d.values.join(' ') : ''};`).join('\n');
  } else {
    setDialogAccent(kind === 'present' ? 'green' : 'cyan', kind === 'cors' ? 'globe' : 'checkCircle');
    subEl.textContent = kind === 'present'
      ? 'Present Security Header — directive & parameter breakdown'
      : kind === 'cors'
        ? 'Cross-Origin Resource Sharing (CORS) Header'
        : 'HTTP Response Header Breakdown';
    currentCopyLabelDefault = 'Copy Header';
    currentCopyPayload = `${name}: ${value}`;
  }
  if (copyLabelEl) copyLabelEl.textContent = currentCopyLabelDefault;

  const riskBlocks = blocks.filter(b => b.status === 'warning' || b.status === 'critical').length;
  let summaryPills = [
    `<span class="metric-pill mp-neutral">${ICONS.list} ${blocks.length} ${blocks.length === 1 ? 'Directive / Value' : 'Directives / Parts'}</span>`,
    riskBlocks > 0
      ? `<span class="metric-pill mp-yellow">${ICONS.zap} ${riskBlocks} Needs Review</span>`
      : `<span class="metric-pill mp-green">${ICONS.checkCircle} Clean Configuration</span>`,
  ];

  if (isCsp) {
    const dirs = parseCspDirectives(value);
    const hasFA = dirs.some(d => d.name === 'frame-ancestors');
    const hasObjNone = dirs.some(d => d.name === 'object-src' && d.values.some(v => v.toLowerCase() === "'none'"));
    summaryPills.push(
      hasFA
        ? `<span class="metric-pill mp-green">${ICONS.checkCircle} frame-ancestors set</span>`
        : `<span class="metric-pill mp-red">${ICONS.xCircle} Missing frame-ancestors</span>`
    );
    if (hasObjNone) {
      summaryPills.push(`<span class="metric-pill mp-green">${ICONS.checkCircle} object-src 'none'</span>`);
    }
  }

  summaryEl.innerHTML = summaryPills.join('');
  bodyEl.innerHTML = `
    <div class="inspector-overview">
      <div class="inspector-overview-label">Header Purpose</div>
      <div class="inspector-overview-text">${esc(doc.overview)}</div>
      ${doc.recommended && riskBlocks > 0 ? `<div class="inspector-rec-box"><div class="inspector-rec-title">Recommended Baseline</div>${esc(doc.recommended)}</div>` : ''}
    </div>
    ${renderBreakdownCards(blocks)}`;

  if (!dialog.open) dialog.showModal();
}

(function initGuideDialog() {
  const btn = document.getElementById('guide-btn');
  const dialog = document.getElementById('guide-dialog');
  if (!btn || !dialog) return;

  bindDialogBackdropClose(dialog);

  btn.addEventListener('click', () => {
    if (!dialog.open) dialog.showModal();
  });

  const closeBtn = document.getElementById('guide-close-btn');
  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      if (dialog.open) dialog.close();
    });
  }
})();
