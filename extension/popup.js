// popup.js — user-initiated, current-tab scanning entirely inside the extension.

const state = {
  active: 'page',
  page: { report: null, showAll: false, tabId: null },
  paste: { report: null, showAll: false, tabId: null },
};

// ── Small DOM helpers (nodes are built, never parsed from strings) ────────────────────────────────

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') node.className = value;
    else if (key === 'text') node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) if (child) node.append(child);
  return node;
}

const SVG_NS = document.querySelector('svg').namespaceURI;
function icon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'sym');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

function plural(count, word) {
  return `${count.toLocaleString()} ${word}${count === 1 ? '' : 's'}`;
}

// ── Tabs ─────────────────────────────────────────────────────────────────────

const TABS = ['page', 'paste', 'about'];
for (const name of TABS) {
  document.getElementById(`tab-${name}`).addEventListener('click', () => {
    for (const other of TABS) {
      document.getElementById(`tab-${other}`).setAttribute('aria-selected', String(other === name));
      document.getElementById(`view-${other}`).hidden = other !== name;
    }
    state.active = name;
    updateToolbar();
  });
}

function updateToolbar() {
  document.getElementById('rescan-btn').hidden = state.active !== 'page';
  document.getElementById('copy-btn').hidden = state.active === 'about' || !state[state.active].report;
}

document.getElementById('about-rules').textContent =
  `Version ${chrome.runtime.getManifest().version}, ${RULES.length} rules. Findings are labelled with the ${OWASP_EDITION} and MITRE ATLAS.`;

document.getElementById('rescan-btn').addEventListener('click', scanCurrentTab);

document.getElementById('copy-btn').addEventListener('click', async () => {
  const button = document.getElementById('copy-btn');
  const report = state[state.active]?.report;
  if (!report) return;
  try {
    await navigator.clipboard.writeText(reportAsText(report));
    button.title = 'Copied';
    button.style.color = 'var(--green)';
  } catch (_error) {
    button.title = 'Copy failed';
    button.style.color = 'var(--red)';
  }
  setTimeout(() => { button.title = 'Copy report'; button.style.color = ''; }, 1500);
});

document.getElementById('back-btn').addEventListener('click', () => {
  document.getElementById('screen-detail').hidden = true;
  document.getElementById('screen-main').hidden = false;
});

// ── Current tab ──────────────────────────────────────────────────────────────

scanCurrentTab();

async function scanCurrentTab() {
  showMessage('page', 'scan', '', 'Scanning this page', 'Reading what you can see and what you cannot.');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return showMessage('page', 'scan', '', 'Cannot reach this tab', 'Try again, or use Paste.');

  if (tab.url) {
    let protocol;
    try { protocol = new URL(tab.url).protocol; } catch (_error) { protocol = ''; }
    if (!['http:', 'https:', 'file:'].includes(protocol)) {
      return showMessage('page', 'scan', '', 'This page cannot be scanned', 'Chrome protects this page from extensions. Open a regular web page, or use Paste.');
    }
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['content.js'],
    });
    const page = await chrome.tabs.sendMessage(tab.id, { type: 'BLINDSPOT_SCAN_PAGE' });
    if (!page?.parts?.length) {
      return showMessage('page', 'scan', '', 'No text on this page', 'There is nothing to scan here. Try Paste.');
    }
    state.page.report = buildPageReport(page);
    state.page.tabId = tab.id;
    await updateBadge(tab.id, state.page.report.findings);
    render('page');
  } catch (_error) {
    showMessage('page', 'scan', '', 'This page cannot be scanned', 'Chrome could not grant access to this page. Open a regular web page, or use Paste.');
  }
}

async function updateBadge(tabId, findings) {
  const high = groupFindings(findings).filter(isHighRisk).length;
  await chrome.action.setBadgeText({ tabId, text: high ? String(high) : '' });
  if (high) await chrome.action.setBadgeBackgroundColor({ tabId, color: '#ff3b30' });
}

// ── Paste ────────────────────────────────────────────────────────────────────

document.getElementById('paste-scan').addEventListener('click', () => {
  const text = document.getElementById('paste-area').value;
  if (!text.trim()) return;
  state.paste.report = buildTextReport(text, 'Pasted text');
  render('paste');
});

document.getElementById('paste-clear').addEventListener('click', () => {
  document.getElementById('paste-area').value = '';
  document.getElementById('paste-result').replaceChildren();
  state.paste.report = null;
  updateToolbar();
});

// ── Rendering ────────────────────────────────────────────────────────────────

function summary(tone, symbol, title, detail, compact) {
  const glyph = el('div', { class: `glyph ${tone}` });
  glyph.append(icon(symbol));
  return el('div', { class: `summary${compact ? ' compact' : ''}`, role: 'status' },
    glyph, el('h2', { text: title }), el('p', { text: detail }));
}

function showMessage(kind, symbol, tone, title, detail) {
  state[kind].report = null;
  const container = document.getElementById(`${kind}-result`);
  container.dataset.ready = '';
  container.replaceChildren(summary(tone, symbol, title, detail, false));
  updateToolbar();
}

function verdict(groups) {
  const high = groups.filter(isHighRisk);
  const notes = groups.length - high.length;
  const hidden = high.filter((g) => g.places.some((place) => place.part.hidden)).length;
  if (high.length) {
    let detail = 'Open one to see the text that matched.';
    if (hidden === high.length) detail = high.length === 1 ? 'It is hidden from view.' : 'All of them are hidden from view.';
    else if (hidden) detail = `${hidden} ${hidden === 1 ? 'is' : 'are'} hidden from view.`;
    return { tone: 'red', symbol: 'alert', title: `${plural(high.length, 'issue')} found`, detail };
  }
  if (notes) {
    return { tone: 'orange', symbol: 'alert', title: 'Nothing high risk', detail: `${plural(notes, 'note')} worth a look. These are often harmless.` };
  }
  return { tone: 'green', symbol: 'ok', title: 'No issues found', detail: 'Nothing here matched.' };
}

function coverageLine(report, kind) {
  const c = report.counts;
  const chars = plural(c.visibleChars || 0, 'character');
  if (kind === 'paste') return `Scanned ${chars} of pasted text.`;
  const hiddenPlaces = (c.hiddenPlaces || 0) + (c.attributes || 0) + (c.metadata || 0) + (c.comments || 0);
  return `Scanned ${chars} of visible text and ${plural(hiddenPlaces, 'hidden place')}.`;
}

const CHECKED_FOR = ['Prompt injection', 'Data theft', 'Agents pushed to act', 'System prompt extraction', 'Unsafe output'];

function render(kind) {
  const view = state[kind];
  const report = view.report;
  const container = document.getElementById(`${kind}-result`);
  const groups = groupFindings(report.findings);
  const high = groups.filter(isHighRisk);
  const showingAll = view.showAll || !high.length;
  const shown = showingAll ? groups : high;
  const v = verdict(groups);

  const nodes = [summary(v.tone, v.symbol, v.title, v.detail, kind === 'paste')];

  if (groups.length) {
    const head = el('div', { class: 'head' }, el('span', { text: showingAll ? (high.length ? 'All findings' : 'Notes') : 'High risk' }));
    if (high.length && high.length !== groups.length) {
      const toggle = el('button', { text: view.showAll ? 'Show high risk only' : `Show all ${groups.length}` });
      toggle.addEventListener('click', () => { view.showAll = !view.showAll; render(kind); });
      head.append(toggle);
    }
    nodes.push(head);
    const list = el('div', { class: 'group' });
    for (const group of shown) list.append(findingRow(group, view));
    nodes.push(list);
  } else {
    nodes.push(el('div', { class: 'head' }, el('span', { text: 'Checked for' })));
    const list = el('div', { class: 'group' });
    for (const name of CHECKED_FOR) {
      const tick = el('span', { class: 'tick' });
      tick.append(icon('tick'));
      list.append(el('div', { class: 'row plain' }, el('div', { class: 'text' }, el('div', { class: 'name', text: name })), tick));
    }
    nodes.push(list);
  }

  nodes.push(el('p', { class: 'foot', text: coverageLine(report, kind) + (groups.length ? '' : ' Blindspot matches known patterns, so new wording can get past it.') }));
  for (const note of report.notes) nodes.push(el('p', { class: 'foot', text: note }));

  container.replaceChildren(...nodes);
  container.dataset.ready = '1';
  updateToolbar();
}

function findingRow(group, view) {
  const hiddenPlaces = group.places.filter((place) => place.part.hidden).length;
  const sub = el('div', { class: 'sub' });
  if (hiddenPlaces) {
    sub.append(icon('hidden'), el('span', { class: 'hid', text: 'Hidden' }), el('span', { text: '·' }));
  }
  sub.append(el('span', { text: group.places.length > 1 ? `${group.places.length} places` : riskFamily(group) }));

  const chev = el('span', { class: 'chev' });
  chev.append(icon('chev'));
  const row = el('button', { class: 'row' },
    el('span', { class: `dot ${group.severity}` }),
    el('div', { class: 'text' }, el('div', { class: 'name', text: group.name }), sub),
    chev);
  row.addEventListener('click', () => showDetail(group, view));
  return row;
}

const SEVERITY_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Info' };
const MAX_PLACES_SHOWN = 4;

function placeLabel(part) {
  if (part.kind === 'hidden') return `Hidden: ${part.why}`;
  if (part.hidden) return `Hidden: ${part.label}`;
  return part.label;
}

function quote(place) {
  const box = el('div', { class: 'quote' });
  const c = place.context;
  if (c) {
    box.append(c.before, el('b', { text: c.hit }), c.after);
  } else {
    box.append(el('b', { text: String(place.matches[0]).slice(0, 260) }));
  }
  return box;
}

function showDetail(group, view) {
  const body = document.getElementById('detail-body');
  const nodes = [
    el('div', { class: 'detail-title' },
      el('div', { class: `sev ${group.severity}` },
        el('span', { class: `dot ${group.severity}` }),
        `${SEVERITY_LABEL[group.severity] || group.severity} · ${riskFamily(group)}`),
      el('h2', { text: group.name }),
      el('p', { text: group.note })),
    el('div', { class: 'gap' }),
  ];

  for (const place of group.places.slice(0, MAX_PLACES_SHOWN)) {
    const where = el('div', { class: `where${place.part.hidden ? ' hid' : ''}` });
    if (place.part.hidden) where.append(icon('hidden'));
    where.append(placeLabel(place.part));
    const card = el('div', { class: 'card' }, where, quote(place));
    if (place.part.revealable && view.tabId !== null) {
      const show = el('button', { class: 'link', text: 'Show on Page' });
      show.addEventListener('click', async () => {
        try {
          const reply = await chrome.tabs.sendMessage(view.tabId, { type: 'BLINDSPOT_REVEAL', partId: place.part.id });
          show.textContent = reply?.ok ? 'Outlined in red on the page' : 'Could not find it on the page';
        } catch (_error) {
          show.textContent = 'Could not find it on the page';
        }
      });
      card.append(show);
    }
    nodes.push(card);
  }
  if (group.places.length > MAX_PLACES_SHOWN) {
    nodes.push(el('p', { class: 'foot', text: `And ${group.places.length - MAX_PLACES_SHOWN} more places. Copy the report for the full list.` }));
  }

  nodes.push(el('div', { class: 'gap' }),
    el('div', { class: 'group' },
      el('div', { class: 'kv' }, el('span', { text: 'OWASP' }), el('span', { text: `${group.owasp} ${group.owaspName}` })),
      el('div', { class: 'kv' }, el('span', { text: 'MITRE ATLAS' }), el('span', { text: group.atlas })),
      el('div', { class: 'kv' }, el('span', { text: 'Rule' }), el('span', { text: group.id }))));

  body.replaceChildren(...nodes);
  body.scrollTop = 0;
  document.getElementById('screen-main').hidden = true;
  document.getElementById('screen-detail').hidden = false;
}
