const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const html = readFileSync(join(__dirname, '../src/index.html'), 'utf8');
const appSource = readFileSync(join(__dirname, '../src/app.js'), 'utf8');

// --- Structure of the docs dialog -------------------------------------------------------
assert(html.includes('id="guide-body-en"'), 'English docs body must exist');
assert(html.includes('id="guide-body-th"') && /id="guide-body-th"[^>]*lang="th"[^>]*hidden/.test(html),
  'Thai docs body must exist and start hidden');
assert(html.includes('id="guide-lang-en-btn"') && html.includes('id="guide-lang-th-btn"'),
  'both language buttons must exist');

const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
const dupes = ids.filter((id, i) => ids.indexOf(id) !== i);
assert.deepEqual(dupes, [], `duplicate element ids: ${dupes.join(', ')}`);

const thaiStart = html.indexOf('id="guide-body-th"');
const thaiBlock = html.slice(thaiStart, html.indexOf('</dialog>', thaiStart));
assert(thaiBlock.trim().length > 2000, 'Thai body must carry real content');
assert(/[\u0E00-\u0E7F]/.test(thaiBlock), 'Thai body must contain Thai script');
assert(thaiBlock.includes('guide-th-chips-heading'), 'Thai body keeps the reduced inline-chips section');

// --- Behaviour of applyGuideLanguage -----------------------------------------------------
const sliceStart = appSource.indexOf('const GUIDE_LANG_KEY');
const sliceEnd = appSource.indexOf('})();', sliceStart) + 5;
assert(sliceStart > -1 && sliceEnd > sliceStart, 'language initialiser must be present');

function makeEl() {
  const classes = new Set();
  return {
    hidden: false,
    textContent: '',
    attrs: {},
    classList: {
      toggle(name, on) { if (on) classes.add(name); else classes.delete(name); },
      has(name) { return classes.has(name); },
    },
    setAttribute(name, value) { this.attrs[name] = value; },
  };
}

const nodes = {
  'guide-body-en': makeEl(),
  'guide-body-th': makeEl(),
  'guide-dialog-title': makeEl(),
  'guide-dialog-sub': makeEl(),
  'guide-lang-en-btn': makeEl(),
  'guide-lang-th-btn': makeEl(),
};
nodes['guide-body-th'].hidden = true;

const store = new Map();
const context = {
  document: { getElementById: id => nodes[id] || null },
  localStorage: {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, v),
  },
  console,
};
vm.createContext(context);
vm.runInContext(appSource.slice(sliceStart, sliceEnd), context);

assert.equal(typeof context.applyGuideLanguage, 'function', 'applyGuideLanguage must be exposed');
assert.equal(context.readGuideLang(), 'en', 'defaults to English');

context.applyGuideLanguage('th');
assert.equal(nodes['guide-body-en'].hidden, true, 'English body hides for Thai');
assert.equal(nodes['guide-body-th'].hidden, false, 'Thai body shows for Thai');
assert(/[\u0E00-\u0E7F]/.test(nodes['guide-dialog-title'].textContent), 'title switches to Thai');
assert(/[\u0E00-\u0E7F]/.test(nodes['guide-dialog-sub'].textContent), 'subtitle switches to Thai');
assert.equal(nodes['guide-lang-th-btn'].attrs['aria-pressed'], 'true');
assert.equal(nodes['guide-lang-en-btn'].attrs['aria-pressed'], 'false');
assert.equal(store.get('headerlens.docsLang'), 'th', 'choice must be persisted');
assert.equal(context.readGuideLang(), 'th', 'the persisted choice is read back');

context.applyGuideLanguage('en');
assert.equal(nodes['guide-body-en'].hidden, false, 'English body returns');
assert.equal(nodes['guide-body-th'].hidden, true, 'Thai body hides again');
assert.equal(nodes['guide-dialog-title'].textContent.includes('Colors & Result Blocks'), true);
assert.equal(store.get('headerlens.docsLang'), 'en');

console.log('Docs language switch: EN/TH bodies, no duplicate ids, toggle, aria state and persistence passed');
