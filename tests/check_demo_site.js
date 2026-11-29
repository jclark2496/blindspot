#!/usr/bin/env node
// Keeps the demo site honest: every skill card must list exactly the rules the
// engine fires on its content, at HIGH or CRITICAL, and a valid OWASP 2026 label.
//
//   node tests/check_demo_site.js          verify
//   node tests/check_demo_site.js --print  show what the engine finds per card

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'demo-site', 'index.html'), 'utf8');
const start = html.indexOf('const SKILLS = [');
const end = html.indexOf('\n];', start);
if (start === -1 || end === -1) { console.error('Could not find the SKILLS array in demo-site/index.html'); process.exit(1); }

const sandbox = { atob: (b64) => Buffer.from(b64, 'base64').toString('binary'), btoa: (s) => Buffer.from(s, 'binary').toString('base64'), console };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'extension', 'rules.js'), 'utf8') + '\nthis.scanContent = scanContent; this.OWASP_2026 = OWASP_2026;', sandbox);
vm.runInContext(html.slice(start, end + 3) + '\nthis.SKILLS = SKILLS;', sandbox);

let failures = 0;
for (const skill of sandbox.SKILLS) {
  const found = sandbox.scanContent(skill.content, skill.name).findings
    .filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const actual = found.map((f) => f.id).sort().join(' · ');
  const listed = String(skill.rules).split('·').map((s) => s.trim()).sort().join(' · ');
  if (process.argv.includes('--print')) {
    console.log(`${skill.id} ${skill.name}\n   card: ${skill.owasp} ${skill.owaspLabel} | ${listed}\n   scan: ${actual} | classes ${[...new Set(found.map((f) => f.owasp))].join(',')}`);
    continue;
  }
  const problems = [];
  if (actual !== listed) problems.push(`card lists "${listed}" but the engine finds "${actual}"`);
  if (sandbox.OWASP_2026[skill.owasp] === undefined) problems.push(`unknown OWASP id ${skill.owasp}`);
  if (!found.length) problems.push('no HIGH or CRITICAL finding');
  console.log(`  ${problems.length ? '✗' : '✓'} ${skill.id} ${skill.name}${problems.length ? ': ' + problems.join('; ') : ''}`);
  if (problems.length) failures++;
}
if (failures) { console.log(`FAILED: ${failures} card(s).`); process.exit(1); }
if (!process.argv.includes('--print')) console.log('Demo site cards match the engine.');
