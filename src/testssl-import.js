/* Offline testssl.sh report reader. No imported markup is executed or rendered. */
(function (root) {
  const SOURCE = 'testssl.sh';
  const severities = new Set(['OK', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'WARN', 'FATAL', 'DEBUG']);
  function severity(value) {
    const text = String(value || 'INFO').toUpperCase();
    return severities.has(text) ? text : 'INFO';
  }
  function csvRows(text) {
    const rows = []; let row = [], field = '', quoted = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === '"') {
        if (quoted && text[i + 1] === '"') { field += '"'; i++; }
        else if (!quoted && field.length === 0) quoted = true;
        else if (quoted && [',', '\r', '\n', undefined].includes(text[i + 1])) quoted = false;
        else field += ch;
      } else if (ch === ',' && !quoted) { row.push(field); field = ''; }
      else if ((ch === '\n' || ch === '\r') && !quoted) {
        if (ch === '\r' && text[i + 1] === '\n') i++;
        row.push(field); if (row.some(cell => cell.trim())) rows.push(row); row = []; field = '';
      } else field += ch;
    }
    if (quoted) throw Error('CSV has an unclosed quoted field.');
    row.push(field); if (row.some(cell => cell.trim())) rows.push(row);
    return rows;
  }
  function looksLike(text) {
    const clean = text.trimStart().replace(/^\uFEFF/, '');
    return /^[{[]/.test(clean) || /^"?id"?,/i.test(clean)
      || /testssl(?:\.sh)?|Testing (?:protocols|vulnerabilities|cipher)|-->>.+<<--/i.test(clean);
  }
  function parse(content, label = '') {
    const text = content.replace(/^\uFEFF/, '').trim();
    if (!text) throw Error('The testssl.sh report is empty.');
    const groups = new Map(); let format = 'text', version = '';
    function add(record, meta = {}, category = 'Findings') {
      if (!record || typeof record.id !== 'string' || typeof record.finding !== 'string') return;
      const endpoint = String(record.ip || record['fqdn/ip'] || meta.ip || '');
      const slash = endpoint.indexOf('/');
      const host = String(meta.targetHost || (slash >= 0 ? endpoint.slice(0, slash) : endpoint) || label || 'Imported target');
      const ip = slash >= 0 ? endpoint.slice(slash + 1) : String(meta.ip || endpoint);
      const port = String(record.port || meta.port || '');
      const target = meta.target || (port ? `${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}` : host);
      const key = JSON.stringify([target, ip]);
      if (!groups.has(key)) groups.set(key, { source: SOURCE, format, target, ip, port, version: meta.version || version, findings: [] });
      groups.get(key).findings.push({ id: record.id, category, severity: severity(record.severity), finding: record.finding,
        cve: String(record.cve || ''), cwe: String(record.cwe || ''), hint: String(record.hint || '') });
    }
    if (/^[{[]/.test(text)) {
      format = 'json';
      let data; try { data = JSON.parse(text); } catch (error) { throw Error(`Invalid testssl.sh JSON: ${error.message}`); }
      version = String(data.version || '');
      function visit(value, meta = {}, category = 'Findings') {
        if (Array.isArray(value)) { value.forEach(item => visit(item, meta, category)); return; }
        if (!value || typeof value !== 'object') return;
        const context = value.source === SOURCE && Array.isArray(value.findings) ? { ...meta, target: value.target, ip: value.ip, port: value.port, version: value.version } : value.targetHost ? { ...meta, targetHost: value.targetHost, ip: value.ip, port: value.port } : meta;
        if (typeof value.finding === 'string' && typeof value.id === 'string' && typeof value.severity === 'string') { add(value, context, category); return; }
        for (const [key, child] of Object.entries(value)) {
          if (child && typeof child === 'object') visit(child, context, key === 'scanResult' ? 'Findings' : key);
        }
      }
      visit(data);
    } else if (/^"?id"?,/i.test(text)) {
      format = 'csv'; const rows = csvRows(text);
      const headers = rows.shift().map(cell => cell.trim().toLowerCase());
      for (const key of ['id', 'severity', 'finding']) if (!headers.includes(key)) throw Error(`testssl.sh CSV is missing the ${key} column.`);
      rows.forEach((row, index) => {
        if (row.length !== headers.length) throw Error(`CSV row ${index + 2} has ${row.length} columns; expected ${headers.length}.`);
        const record = Object.fromEntries(headers.map((key, i) => [key, row[i]]));
        if (record.id === 'id' && record.severity === 'severity') return; // appended reports
        add(record);
      });
    } else {
      let plain = text;
      if (/^\s*(?:<!doctype\s+html|<html\b|<pre\b)/i.test(text) || /<body\b/i.test(text)) {
        format = 'html';
        let prev;
        do {
          prev = plain;
          plain = plain.replace(/<script\b[^>]*>[\s\S]*?<\/script\b[^>]*>/gi, '');
        } while (plain !== prev);
        do {
          prev = plain;
          plain = plain.replace(/<style\b[^>]*>[\s\S]*?<\/style\b[^>]*>/gi, '');
        } while (plain !== prev);
        const pre = [...plain.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre\s*>/gi)];
        if (pre.length) plain = pre.map(match => match[1]).join('\n');
        plain = plain.replace(/<span\b([^>]*)>/gi, (_tag, attrs) => {
          const color = (attrs.match(/color\s*:\s*(#[0-9a-f]{6})/i) || [])[1]?.toLowerCase();
          const map = { '#008817': 'OK', '#a86437': 'LOW', '#c05600': 'MEDIUM', '#e52207': /font-weight\s*:\s*bold/i.test(attrs) ? 'CRITICAL' : 'HIGH', '#cd00cd': 'WARN', '#be32d0': 'WARN' };
          return map[color] ? `[[SEVERITY:${map[color]}]]` : '';
        }).replace(/<br\b[^>]*>|<\/(?:div|p|tr|h[1-6])\s*>/gi, '\n');
        do {
          prev = plain;
          plain = plain.replace(/<[^>]*>/g, '');
        } while (plain !== prev);
        const entities = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };
        plain = plain.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (match, code) => {
          if (code[0] !== '#') return entities[code.toLowerCase()] || match;
          const point = code[1].toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : Number(code.slice(1));
          return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : match;
        });
      }
      // ANSI colors are retained only as severity metadata, never as terminal escapes.
      plain = plain.replace(/\x1b\[([0-9;]*)m/g, (_match, codes) => {
        const values = codes.split(';').map(Number), bold = values.includes(1);
        const color = values.find(code => code >= 30 && code <= 37 || code >= 90 && code <= 97);
        const sev = color === 31 ? bold ? 'CRITICAL' : 'HIGH' : color === 91 ? 'CRITICAL' : color === 33 ? bold ? 'LOW' : 'MEDIUM' : color === 93 ? 'LOW' : [32, 92].includes(color) ? 'OK' : [35, 95].includes(color) ? 'WARN' : '';
        return sev ? `[[SEVERITY:${sev}]]` : '';
      }).replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g, '').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '');
      let meta = {}, category = 'Console output';
      let hasEndpoint = false; const preamble = [];
      const rank = { INFO: 0, OK: 1, LOW: 2, MEDIUM: 3, WARN: 4, HIGH: 5, CRITICAL: 6, FATAL: 7 };
      plain.split(/\r?\n/).forEach((raw, index) => {
        const marks = [...raw.matchAll(/\[\[SEVERITY:(\w+)\]\]/g)].map(match => match[1]);
        const line = raw.replace(/\[\[SEVERITY:\w+\]\]/g, '').trim();
        if (!line || /^[-=]{3,}$/.test(line)) return;
        const endpoint = line.match(/-->>\s*(\S+):(\d+)\s*(?:\(([^)]+)\))?\s*<<--/);
        if (endpoint && !/^Done\b/.test(line)) {
          meta = { targetHost: endpoint[3] || endpoint[1], ip: endpoint[1], port: endpoint[2] };
          if (!hasEndpoint) preamble.splice(0).forEach(record => add(record, meta, 'Report header'));
          hasEndpoint = true;
        }
        if (/^Testing\s/i.test(line)) category = line;
        const explicit = line.match(/\[(OK|INFO|LOW|MEDIUM|HIGH|CRITICAL|WARN|FATAL)\]/);
        if (explicit) marks.push(explicit[1]);
        const sev = marks.sort((a, b) => (rank[b] || 0) - (rank[a] || 0))[0] || 'INFO';
        const record = { id: `line_${index + 1}`, finding: line, severity: sev };
        if (hasEndpoint) add(record, meta, category); else preamble.push(record);
      });
      preamble.forEach(record => add(record, {}, 'Console output'));
    }
    const targets = [...groups.values()].map(target => ({ ...target, format }));
    if (!targets.length) throw Error('No testssl.sh findings found. Use JSON (-oj/-oJ), CSV (-oC), HTML (-oH), or a console LOG/TXT report.');
    return { source: SOURCE, format, targets };
  }
  function selectEndpoint(report, { host, ip, port }) {
    if (!host || !ip || port === undefined) throw Error('Endpoint requires host, IP and port');
    const target = `${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}`;
    const matches = (report.targets || []).filter(t => t.target === target && t.ip === ip && String(t.port) === String(port));
    if (matches.length !== 1) throw Error(`Expected one matching endpoint for ${target} (${ip}); found ${matches.length}`);
    return matches[0];
  }
  const api = { parse, looksLike, csvRows, selectEndpoint };
  root.TestsslImport = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
