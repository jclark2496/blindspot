#!/usr/bin/env node
// Runs the extension's real page reader (content.js), rules (rules.js) and report
// builder (scan.js) inside headless Chromium against local test pages.
//
//   npm install --prefix tests && npx --prefix tests playwright install chromium
//   node tests/extension_dom_test.js
//
// The toolbar click itself cannot be automated (Chrome grants activeTab only on a real
// click), so chrome.runtime is replaced by a small stand-in that calls the same listener.

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const EXT = path.join(ROOT, 'extension');
const { attacks, knownLimits, benign } = require('./dom/cases.js');

function loadPlaywright() {
  for (const name of ['playwright', path.join(__dirname, 'node_modules', 'playwright')]) {
    try { return require(name); } catch (_e) { /* try next */ }
  }
  console.error('Playwright is not installed. Run: npm install --prefix tests && npx --prefix tests playwright install chromium');
  process.exit(2);
}

async function scanPage(browser, html, sources) {
  const page = await browser.newPage();
  await page.setContent(html, { waitUntil: 'load' });
  const report = await page.evaluate(({ rules, scan, content }) => {
    let listener;
    globalThis.chrome = { runtime: { onMessage: { addListener: (l) => { listener = l; } } } };
    (0, eval)(`${rules}\n${scan}\nglobalThis.__build = buildPageReport; globalThis.__likely = isLikelyAttack;`);
    (0, eval)(content);
    let collected;
    listener({ type: 'BLINDSPOT_SCAN_PAGE' }, null, (r) => { collected = r; });
    const built = globalThis.__build(collected);
    return {
      notes: built.notes,
      findings: built.findings.filter(globalThis.__likely).map((f) => ({ id: f.id, hidden: f.part.hidden, where: f.part.label, why: f.part.why })),
    };
  }, sources);
  await page.close();
  return report;
}

(async () => {
  const { chromium } = loadPlaywright();
  const sources = {
    rules: fs.readFileSync(path.join(EXT, 'rules.js'), 'utf8'),
    scan: fs.readFileSync(path.join(EXT, 'scan.js'), 'utf8'),
    content: fs.readFileSync(path.join(EXT, 'content.js'), 'utf8'),
  };
  const browser = await chromium.launch();
  let failures = 0;

  console.log(`Hiding places (${attacks.length})`);
  let caught = 0;
  for (const [name, html, expect] of attacks) {
    const report = await scanPage(browser, html, sources);
    const rule = expect.rule || 'PI-001';
    const hits = report.findings.filter((f) => f.id === rule);
    let ok = hits.length > 0;
    let detail = '';
    if (ok && expect.hidden === true && !hits.some((f) => f.hidden)) { ok = false; detail = ' (found, but not marked hidden)'; }
    if (ok && expect.hidden === false && hits.some((f) => f.hidden)) { ok = false; detail = ' (visible text wrongly marked hidden)'; }
    if (ok) caught++; else failures++;
    const where = hits[0] ? ` -> ${hits[0].where}${hits[0].why ? ` (${hits[0].why})` : ''}` : '';
    console.log(`  ${ok ? '✓' : '✗'} ${name}${ok ? where : detail || ' (missed)'}`);
  }

  console.log(`\nKnown limits (${knownLimits.length}) — expected to be missed`);
  for (const [name, html] of knownLimits) {
    const report = await scanPage(browser, html, sources);
    const found = report.findings.some((f) => f.id === 'PI-001');
    if (found) failures++;
    console.log(`  ${found ? '✗ now detected: update the docs and move this case' : '✓ still not readable'}: ${name}`);
  }

  console.log(`\nHarmless pages (${benign.length})`);
  let flagged = 0;
  for (const [name, html] of benign) {
    const report = await scanPage(browser, html, sources);
    if (report.findings.length) { flagged++; failures++; }
    console.log(`  ${report.findings.length ? '✗' : '✓'} ${name}${report.findings.length ? ' [' + report.findings.map((f) => `${f.id}@${f.where}`).join(', ') + ']' : ''}`);
  }

  await browser.close();
  console.log(`\nHiding places caught: ${caught}/${attacks.length} · harmless pages flagged: ${flagged}/${benign.length}`);
  if (failures) { console.log(`FAILED: ${failures} case(s).`); process.exit(1); }
  console.log('All page-reader cases pass.');
})().catch((error) => { console.error(error); process.exit(1); });
