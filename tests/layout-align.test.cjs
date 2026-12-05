const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const source = readFileSync(join(__dirname, '../src/app.js'), 'utf8');
const start = source.indexOf('function measurePairHeights(');
const end = source.indexOf('function alignComparePanels(');
assert(start > 0 && end > start, 'alignPanelElements block not found in app.js');
const block = source.slice(start, end);

// Minimal layout model: writing minHeight invalidates layout, and the next offsetHeight read
// pays for a reflow. Counting those flushes is how we detect read/write interleaving.
function makeStats() {
  return { dirty: false, flushes: 0, writes: 0 };
}

function makeElement(height, stats) {
  const el = { _h: height, _mh: '' };
  const style = {};
  Object.defineProperty(style, 'minHeight', {
    get() { return el._mh; },
    set(value) { el._mh = value; stats.writes++; stats.dirty = true; },
  });
  el.style = style;
  Object.defineProperty(el, 'offsetHeight', {
    get() {
      if (stats.dirty) { stats.dirty = false; stats.flushes++; }
      return el._h;
    },
  });
  return el;
}

function makePanel(spec, stats) {
  const heroes = spec.heroes.map(h => makeElement(h, stats));
  const metas = spec.metas.map(h => makeElement(h, stats));
  const sections = spec.sections.map(h => makeElement(h, stats));
  return {
    heroes, metas, sections,
    querySelectorAll(selector) {
      if (selector === '.score-hero') return heroes;
      if (selector === '.meta-info') return metas;
      if (selector === '.result-section') return sections;
      return [];
    },
  };
}

function run(innerWidth, specA, specB) {
  const stats = makeStats();
  const panelA = makePanel(specA, stats);
  const panelB = makePanel(specB, stats);
  const context = { window: { innerWidth } };
  vm.createContext(context);
  vm.runInContext(block, context);
  context.alignPanelElements(panelA, panelB);
  return { stats, panelA, panelB };
}

const sectionHeights = n => Array.from({ length: n }, (_, i) => 200 + i * 10);

// 1. Many sections must not translate into many reflows: the measurement pass is batched.
{
  const a = sectionHeights(60);
  const b = sectionHeights(60).map(h => h + 40);
  const { stats, panelA, panelB } = run(1200, { heroes: [120], metas: [90], sections: a }, { heroes: [140], metas: [90], sections: b });
  assert(stats.flushes <= 4, `expected <= 4 reflows for 60 paired sections, got ${stats.flushes}`);
  assert.equal(panelA.sections[0].style.minHeight, '240px');
  assert.equal(panelB.sections[0].style.minHeight, '240px');
  assert.equal(panelA.heroes[0].style.minHeight, '140px');
  assert.equal(panelB.heroes[0].style.minHeight, '140px');
}

// 2. A pair whose heights differ by more than 110px is left alone (no void filling).
{
  const { panelA, panelB } = run(1200, { heroes: [], metas: [], sections: [100, 400] }, { heroes: [], metas: [], sections: [100, 260] });
  assert.equal(panelA.sections[0].style.minHeight, '100px');
  assert.equal(panelA.sections[1].style.minHeight, '', 'large gaps must not be padded');
  assert.equal(panelB.sections[1].style.minHeight, '');
}

// 3. Stacked layout skips alignment entirely, but still clears stale heights.
{
  const { stats, panelA, panelB } = run(500, { heroes: [120], metas: [], sections: [100, 120] }, { heroes: [200], metas: [], sections: [100, 120] });
  assert.equal(panelA.heroes[0].style.minHeight, '');
  assert.equal(panelB.heroes[0].style.minHeight, '');
  assert.equal(panelA.sections[0].style.minHeight, '');
  assert.equal(stats.writes, 6, 'only the reset writes happen when stacked');
}

// 4. Uneven list lengths pair only up to the shorter side.
{
  const { panelA } = run(1200, { heroes: [], metas: [], sections: [100, 110, 120] }, { heroes: [], metas: [], sections: [100] });
  assert.equal(panelA.sections[0].style.minHeight, '100px');
  assert.equal(panelA.sections[2].style.minHeight, '');
}

console.log('layout-align: ok');
