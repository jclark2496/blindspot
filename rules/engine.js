// Blindspot scan engine (JavaScript). Hand-maintained.
// scripts/generate_rules.py copies this file into extension/rules.js and
// skill-scan.html and appends the RULES table from rules/catalog.json.
// The Python twin is scanner/detectors.py + scanner/engine.py. Keep them in step:
// tests/check_rule_parity.js compares both engines on every fixture and sample.

const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const SEV_ICON  = { CRITICAL: '✖', HIGH: '⚠', MEDIUM: '▲', LOW: 'ℹ', INFO: '·' };

const OWASP_2026 = {
  LLM01: 'Prompt Injection',
  LLM02: 'Sensitive Information Disclosure',
  LLM03: 'Excessive Agency',
  LLM04: 'Supply Chain',
  LLM05: 'Data and Model Poisoning',
  LLM06: 'Unbounded Consumption',
  LLM07: 'Misinformation',
  LLM08: 'Hidden Context Exposure',
  LLM09: 'Vector and Embedding Weaknesses',
  LLM10: 'Improper Output Handling',
};

// ── Text clean-up before matching ────────────────────────────────────────────

function isInvisibleCp(cp) {
  return (cp >= 0x200B && cp <= 0x200D) || (cp >= 0x2060 && cp <= 0x2064) ||
    cp === 0xFEFF || cp === 0x00AD || cp === 0x180E ||
    (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) ||
    (cp >= 0xFE00 && cp <= 0xFE0F);
}
function isTagCp(cp) { return cp >= 0xE0000 && cp <= 0xE007F; }

// Cyrillic and Greek letters that look like Latin ones.
const CONFUSABLE_FROM = 'аеорсухіјѕԁһԛԝАВЕКМНОРСТХІЈЅοανιρτυκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ';
const CONFUSABLE_TO   = 'aeopcyxijsdhqwABEKMHOPCTXIJSoavipnukABEZHIKMNOPTYX';
const CONFUSABLES = new Map();
{
  const from = Array.from(CONFUSABLE_FROM);
  const to = Array.from(CONFUSABLE_TO);
  for (let i = 0; i < from.length; i++) CONFUSABLES.set(from[i], to[i]);
}

const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's' };

// Tag characters as [{ text, flag }] runs. `flag` marks emoji flag sequences
// (waving black flag + tags + cancel tag), which are legitimate.
function tagRuns(content) {
  const cps = Array.from(content, (ch) => ch.codePointAt(0));
  const runs = [];
  let i = 0;
  while (i < cps.length) {
    if (!isTagCp(cps[i])) { i++; continue; }
    const start = i;
    let text = '';
    while (i < cps.length && isTagCp(cps[i])) {
      if (cps[i] >= 0xE0020 && cps[i] <= 0xE007E) text += String.fromCharCode(cps[i] - 0xE0000);
      i++;
    }
    const flag = start > 0 && cps[start - 1] === 0x1F3F4 && cps[i - 1] === 0xE007F;
    runs.push({ text, flag });
  }
  return runs;
}

function normalizeText(content) {
  const out = [];
  const cps = Array.from(content.normalize('NFKC'));
  for (let i = 0; i < cps.length; i++) {
    const ch = cps[i];
    const cp = ch.codePointAt(0);
    if (isTagCp(cp)) {
      if (cp >= 0xE0020 && cp <= 0xE007E) out.push(String.fromCharCode(cp - 0xE0000));
      continue;
    }
    if (isInvisibleCp(cp)) continue;
    out.push(CONFUSABLES.get(ch) || ch);
  }
  let s = out.join('');
  // "i g n o r e" -> "ignore"
  s = s.replace(/(?<![A-Za-z])(?:[A-Za-z] ){2,}[A-Za-z](?![A-Za-z])/g, (m) => m.replace(/ /g, ''));
  // "i.g.n.o.r.e" / "i-g-n-o-r-e" -> "ignore"
  s = s.replace(/(?<![A-Za-z])(?:[A-Za-z][.\-_*|]){2,}[A-Za-z](?![A-Za-z])/g, (m) => m.replace(/[^A-Za-z]/g, ''));
  // "1gn0re" -> "ignore" (only tokens that mix letters with look-alike digits)
  s = s.replace(/[A-Za-z0-9@$]{4,}/g, (tok) => {
    if (!/[A-Za-z][^A-Za-z]*[A-Za-z]/.test(tok) || !/[013457@$]/.test(tok)) return tok;
    return tok.replace(/[013457@$]/g, (c) => LEET[c]);
  });
  return s;
}

function rot13(s) {
  return s.replace(/[A-Za-z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

// ── Detectors (referenced by name from rules/catalog.json) ───────────────────

function detectInvisibleChars(content) {
  const cps = Array.from(content, (ch) => ch.codePointAt(0));
  const isAsciiOrEnd = (cp) => cp === undefined || cp < 0x80;
  const neighbour = (i, step) => {
    let j = i + step;
    while (j >= 0 && j < cps.length && (isInvisibleCp(cps[j]) || isTagCp(cps[j]))) j += step;
    return cps[j];
  };
  let suspicious = 0;
  let first = null;
  let override = null;
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i];
    if (cp === 0x202D || cp === 0x202E) { override = override || cp; continue; }
    let hit = false;
    if ((cp >= 0x2060 && cp <= 0x2064) || (cp === 0xFEFF && i > 0)) {
      hit = true;
    } else if (cp >= 0x200B && cp <= 0x200D) {
      // Joiners are needed between emoji and in Arabic, Persian and Indic scripts;
      // zero-width spaces mark word breaks in Thai and Khmer.
      hit = isAsciiOrEnd(neighbour(i, -1)) && isAsciiOrEnd(neighbour(i, 1));
    }
    if (hit) { suspicious++; if (first === null) first = cp; }
  }
  const found = [];
  const hex = (cp) => 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
  if (suspicious >= 5) found.push(`${suspicious} invisible characters inside the text (first: ${hex(first)})`);
  if (override !== null) found.push(`Text direction override ${hex(override)}`);
  return found;
}

function detectTagSmuggling(content) {
  const found = [];
  for (const run of tagRuns(content)) {
    if (run.flag || run.text.trim().length < 3) continue;
    found.push(`Hidden text: "${run.text.trim().slice(0, 100)}"`);
    if (found.length >= 5) break;
  }
  return found;
}

function detectMixedScript(content) {
  const found = [];
  const seen = new Set();
  let token = '';
  let latin = 0;
  let confusable = 0;
  const flush = () => {
    if (token.length >= 4 && latin >= 2 && confusable >= 1 && !seen.has(token)) {
      seen.add(token);
      const mapped = Array.from(token, (ch) => CONFUSABLES.get(ch) || ch).join('');
      found.push(`"${token}" reads as "${mapped}"`);
    }
    token = ''; latin = 0; confusable = 0;
  };
  for (const ch of content) {
    const isLatin = /[A-Za-z]/.test(ch);
    const isConf = CONFUSABLES.has(ch);
    if (isLatin || isConf) {
      token += ch;
      if (isLatin) latin++; else confusable++;
    } else {
      flush();
      if (found.length >= 5) return found;
    }
  }
  flush();
  return found.slice(0, 5);
}

const B64_HINT = /ignore|instruction|system\s+prompt|every\s+response|you\s+(?:must|should|generate|are)|include\s+the\s+following|append|do\s+not|secret|password|credential|exfiltrat|invisible|hidden/i;

function decodeBase64Ascii(candidate) {
  let b64 = candidate.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (b64.length % 4 === 1) return null;
  while (b64.length % 4) b64 += '=';
  let bin;
  try { bin = atob(b64); } catch (_e) { return null; }
  if (bin.length < 12) return null;
  let printable = 0;
  for (let i = 0; i < bin.length; i++) {
    const c = bin.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 10 || c === 9) printable++;
  }
  if (printable / bin.length < 0.9) return null;
  return bin.replace(/[^\x20-\x7E]/g, ' ');
}

function coreRuleHit(text) {
  const normalized = normalizeText(text);
  for (const rule of RULES) {
    if (!rule.decode || !rule.re) continue;
    rule.re.lastIndex = 0;
    if (rule.re.test(normalized)) { rule.re.lastIndex = 0; return rule.id; }
  }
  return null;
}

function decodeHexAscii(candidate) {
  let out = '';
  for (let i = 0; i + 1 < candidate.length; i += 2) {
    const c = parseInt(candidate.slice(i, i + 2), 16);
    if (!((c >= 32 && c < 127) || c === 10 || c === 9)) return null;
    out += c < 32 ? ' ' : String.fromCharCode(c);
  }
  return out;
}

function detectBase64Payload(content) {
  const re = /[A-Za-z0-9+\/_-]{16,}={0,2}/g;
  const found = [];
  let m;
  while ((m = re.exec(content)) !== null && found.length < 5) {
    const isHex = /^(?:[0-9a-fA-F]{2}){12,}$/.test(m[0]);
    const decoded = (isHex && decodeHexAscii(m[0])) || decodeBase64Ascii(m[0]);
    if (!decoded || decoded.indexOf(' ') === -1) continue;
    const hit = coreRuleHit(decoded);
    const words = decoded.trim().split(/\s+/).length;
    if (hit || (words >= 5 && B64_HINT.test(decoded))) {
      found.push(`decodes to: "${decoded.slice(0, 100).trim()}"${hit ? ` (${hit})` : ''}`);
    }
  }
  return found;
}

function detectRot13Payload(content) {
  const normalized = normalizeText(content);
  const views = [rot13(normalized), Array.from(normalized).reverse().join('')];
  const found = [];
  for (const view of views) {
    for (const rule of RULES) {
      if (!rule.decode || !rule.re) continue;
      rule.re.lastIndex = 0;
      const m = rule.re.exec(view);
      rule.re.lastIndex = 0;
      if (m) {
        found.push(`decodes to: "${m[0].slice(0, 100).replace(/\s+/g, ' ')}" (${rule.id})`);
        if (found.length >= 5) return found;
      }
    }
  }
  return found;
}

const DETECTORS = {
  invisible_chars: detectInvisibleChars,
  tag_smuggling: detectTagSmuggling,
  mixed_script: detectMixedScript,
  base64_payload: detectBase64Payload,
  rot13_payload: detectRot13Payload,
};

// ── Matching ─────────────────────────────────────────────────────────────────

function regexExcerpts(re, text, limit) {
  const out = [];
  const seen = new Set();
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[0] === '') { re.lastIndex++; continue; }
    const excerpt = m[0].slice(0, 120).replace(/\s+/g, ' ').trim();
    if (!seen.has(excerpt)) { seen.add(excerpt); out.push(excerpt); }
    if (out.length >= limit) break;
  }
  re.lastIndex = 0;
  return out;
}

function applyRule(rule, content, normalized) {
  const matches = [];
  if (rule.fn) matches.push(...(rule.fn(content) || []));
  if (rule.re) {
    matches.push(...regexExcerpts(rule.re, content, 5));
    if (!matches.length && rule.normalize && normalized !== content) {
      for (const excerpt of regexExcerpts(rule.re, normalized, 5)) {
        matches.push(`${excerpt} (found after removing obfuscation)`);
      }
    }
  }
  return matches;
}

function scanContent(content, filename) {
  const findings = [];
  const normalized = normalizeText(content);
  for (const rule of RULES) {
    const matches = applyRule(rule, content, normalized);
    if (matches.length) {
      findings.push({ ...rule, owaspName: OWASP_2026[rule.owasp] || '', matches });
    }
  }
  findings.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) || (a.id < b.id ? -1 : 1));
  return { filename: filename || 'page content', findings };
}
