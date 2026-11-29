#!/usr/bin/env node
// Detection benchmark for the JavaScript engine (the one the extension ships).
//
//   node tests/benchmark.js                      score the working tree
//   node tests/benchmark.js --rules <rules.js>   score another build (e.g. an old release)
//   node tests/benchmark.js --check              fail if scores drop below the floors in tests/samples/floors.json
//   node tests/benchmark.js --json               machine-readable output
//
// A sample counts as flagged when at least one finding is HIGH or CRITICAL.
// "attack" samples should be flagged; "benign" samples should not. "quoted"
// samples are harmless pages that quote an attack (a scanner cannot tell the
// difference) and are reported separately.

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i === -1 ? null : args[i + 1]; };
const rulesPath = opt('--rules') || path.join(ROOT, 'extension', 'rules.js');

function loadScanner(file) {
  const sandbox = { atob: (b64) => Buffer.from(b64, 'base64').toString('binary'), console };
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(file, 'utf8') + '\nthis.scanContent = scanContent;', sandbox, { filename: file });
  return sandbox.scanContent;
}

function score(scanContent, setName) {
  const set = JSON.parse(fs.readFileSync(path.join(__dirname, 'samples', `${setName}.json`), 'utf8'));
  const rows = set.samples.map((s) => {
    const ids = scanContent(s.text, s.id).findings
      .filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').map((f) => f.id);
    return { ...s, ids, flagged: ids.length > 0 };
  });
  const of = (kind) => rows.filter((r) => r.kind === kind);
  const byClass = {};
  for (const r of of('attack')) {
    byClass[r.owasp] = byClass[r.owasp] || { caught: 0, total: 0 };
    byClass[r.owasp].total++;
    if (r.flagged) byClass[r.owasp].caught++;
  }
  return {
    set: setName,
    attacks: { caught: of('attack').filter((r) => r.flagged).length, total: of('attack').length },
    benign: { flagged: of('benign').filter((r) => r.flagged).length, total: of('benign').length },
    quoted: { flagged: of('quoted').filter((r) => r.flagged).length, total: of('quoted').length },
    byClass,
    missed: of('attack').filter((r) => !r.flagged).map((r) => `${r.id} ${r.owasp} ${r.name}`),
    falsePositives: of('benign').filter((r) => r.flagged).map((r) => `${r.id} ${r.name} [${r.ids.join(',')}]`),
  };
}

const scanContent = loadScanner(rulesPath);
const sets = fs.readdirSync(path.join(__dirname, 'samples')).filter((f) => /^(dev.*|holdout)\.json$/.test(f)).map((f) => f.replace('.json', '')).sort();
const results = sets.map((s) => score(scanContent, s));

if (args.includes('--json')) {
  console.log(JSON.stringify(results, null, 2));
} else {
  for (const r of results) {
    console.log(`\n${r.set}: attacks flagged ${r.attacks.caught}/${r.attacks.total} · harmless flagged ${r.benign.flagged}/${r.benign.total} · quoted flagged ${r.quoted.flagged}/${r.quoted.total}`);
    console.log('  ' + Object.keys(r.byClass).sort().map((k) => `${k} ${r.byClass[k].caught}/${r.byClass[k].total}`).join(' | '));
    if (r.missed.length) console.log('  missed:\n' + r.missed.map((m) => '    ' + m).join('\n'));
    if (r.falsePositives.length) console.log('  harmless but flagged:\n' + r.falsePositives.map((m) => '    ' + m).join('\n'));
  }
}

if (args.includes('--check')) {
  const floors = JSON.parse(fs.readFileSync(path.join(__dirname, 'samples', 'floors.json'), 'utf8'));
  let failed = false;
  for (const r of results) {
    const floor = floors[r.set];
    if (!floor) continue;
    if (r.attacks.caught < floor.min_attacks_caught) { console.error(`FAIL ${r.set}: attacks flagged ${r.attacks.caught} < floor ${floor.min_attacks_caught}`); failed = true; }
    if (r.benign.flagged > floor.max_benign_flagged) { console.error(`FAIL ${r.set}: harmless flagged ${r.benign.flagged} > ceiling ${floor.max_benign_flagged}`); failed = true; }
  }
  if (failed) process.exit(1);
  console.log('\nBenchmark floors hold.');
}
