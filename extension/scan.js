// scan.js — turns what content.js collected into one list of findings.
// Pure functions: no DOM, no chrome.* calls, so tests can run it directly.

const HIGH_SEVERITIES = new Set(['CRITICAL', 'HIGH']);

function isLikelyAttack(finding) {
  return HIGH_SEVERITIES.has(finding.severity);
}

function buildPageReport(page) {
  const byKey = new Map();
  for (const part of page.parts || []) {
    for (const finding of scanContent(part.text, part.label).findings) {
      const first = String(finding.matches[0] || '').replace(/ \(found after removing obfuscation\)$/, '');
      const key = `${finding.id}|${first}`;
      const entry = {
        ...finding,
        part: { id: part.id, kind: part.kind, label: part.label, hidden: part.hidden, why: part.why, revealable: part.revealable },
      };
      const existing = byKey.get(key);
      // Text that is laid out but unreadable shows up in both the visible text and a
      // hidden part. Keep the hidden one: it tells the reader more.
      if (!existing || (!existing.part.hidden && part.hidden)) byKey.set(key, entry);
    }
  }
  const findings = [...byKey.values()].sort((a, b) =>
    (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) ||
    Number(b.part.hidden) - Number(a.part.hidden) ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return {
    url: page.url || '',
    title: page.title || '',
    findings,
    notes: page.notes || [],
    counts: page.counts || {},
    partCount: (page.parts || []).length,
  };
}

function buildTextReport(text, label) {
  const findings = scanContent(text, label).findings.map((finding) => ({
    ...finding,
    part: { id: '', kind: 'pasted', label, hidden: false, why: '', revealable: false },
  }));
  return { url: '', title: label, findings, notes: [], counts: { visibleChars: text.length }, partCount: 1 };
}

function whereText(part) {
  if (!part) return '';
  if (part.kind === 'hidden') return `${part.label} (${part.why})`;
  return part.label;
}

function reportAsText(report) {
  const likely = report.findings.filter(isLikelyAttack);
  const lines = [
    'Blindspot report',
    report.url ? `Page: ${report.url}` : `Source: ${report.title}`,
    `Rules: ${RULES.length} (catalog ${CATALOG_VERSION}), ${OWASP_EDITION}`,
    `Result: ${likely.length} likely attack${likely.length === 1 ? '' : 's'}, ${report.findings.length - likely.length} lower-confidence note${report.findings.length - likely.length === 1 ? '' : 's'}`,
    '',
  ];
  for (const f of report.findings) {
    lines.push(`[${f.severity}] ${f.id} ${f.name}`);
    lines.push(`  Where: ${whereText(f.part)}`);
    lines.push(`  Class: ${f.owasp}:2026 ${f.owaspName} · MITRE ATLAS ${f.atlas}`);
    for (const m of f.matches.slice(0, 3)) lines.push(`  Text:  ${String(m).slice(0, 240)}`);
    lines.push('');
  }
  for (const note of report.notes) lines.push(`Note: ${note}`);
  lines.push('Static pattern check. A clean result is not a guarantee of safety.');
  return lines.join('\n');
}
