// scan.js — turns what content.js collected into one list of findings.
// Pure functions: no DOM, no chrome.* calls, so tests can run it directly.

const HIGH_SEVERITIES = new Set(['CRITICAL', 'HIGH']);

function isHighRisk(finding) {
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
    (a.owasp < b.owasp ? -1 : a.owasp > b.owasp ? 1 : 0) ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) ||
    Number(b.part.hidden) - Number(a.part.hidden));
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

// One entry per rule, with every place it matched.
function groupFindings(findings) {
  const groups = new Map();
  for (const finding of findings) {
    if (!groups.has(finding.id)) groups.set(finding.id, { ...finding, places: [] });
    groups.get(finding.id).places.push({ part: finding.part, matches: finding.matches });
  }
  return [...groups.values()];
}

// Plain-language name for the kind of risk, keyed by OWASP 2026 class.
const RISK_FAMILY = {
  LLM01: 'Prompt injection',
  LLM02: 'Data theft',
  LLM03: 'Agent pushed to act',
  LLM04: 'Supply chain',
  LLM05: 'Poisoned content',
  LLM06: 'Runaway usage',
  LLM07: 'Forced answer',
  LLM08: 'System prompt extraction',
  LLM09: 'Retrieval hijack',
  LLM10: 'Unsafe output',
};

function riskFamily(finding) {
  return RISK_FAMILY[finding.owasp] || finding.category;
}

function whereText(part) {
  if (!part) return '';
  if (part.kind === 'hidden') return `${part.label} (${part.why})`;
  return part.label;
}

function reportAsText(report) {
  const likely = report.findings.filter(isHighRisk);
  const lines = [
    'Blindspot report',
    report.url ? `Page: ${report.url}` : `Source: ${report.title}`,
    `Rules: ${RULES.length} (catalog ${CATALOG_VERSION}), ${OWASP_EDITION}`,
    `Result: ${likely.length} high-risk match${likely.length === 1 ? '' : 'es'}, ${report.findings.length - likely.length} lower-confidence`,
    '',
  ];
  for (const f of report.findings) {
    lines.push(`[${f.severity}] ${f.id} ${f.name}`);
    lines.push(`  Where: ${whereText(f.part)}`);
    lines.push(`  Risk:  ${riskFamily(f)} (OWASP ${f.owasp}:2026 ${f.owaspName}, MITRE ATLAS ${f.atlas})`);
    for (const m of f.matches.slice(0, 3)) lines.push(`  Text:  ${String(m).slice(0, 240)}`);
    lines.push('');
  }
  for (const note of report.notes) lines.push(`Note: ${note}`);
  lines.push('Static pattern check. A clean result is not a guarantee of safety.');
  return lines.join('\n');
}
