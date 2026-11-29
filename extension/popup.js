// popup.js — user-initiated, current-tab scanning entirely inside the extension.

const state = {
  active: 'page',
  page: { report: null, showAll: false, tabId: null, status: 'Reading this page…' },
  paste: { report: null, showAll: false, tabId: null, status: '' },
};

// ── Tabs ─────────────────────────────────────────────────────────────────────

const TABS = ['page', 'paste', 'about'];
for (const name of TABS) {
  document.getElementById(`tab-${name}`).addEventListener('click', () => {
    for (const other of TABS) {
      document.getElementById(`tab-${other}`).setAttribute('aria-selected', String(other === name));
      document.getElementById(`view-${other}`).hidden = other !== name;
    }
    state.active = name;
    showVerdict();
  });
}

document.getElementById('about-rules').textContent =
  `${RULES.length} rules, version ${chrome.runtime.getManifest().version}. Findings are labelled with the ${OWASP_EDITION} and MITRE ATLAS.`;

// ── Current tab ──────────────────────────────────────────────────────────────

scanCurrentTab();

async function scanCurrentTab() {
  setStatus('page', 'Reading this page…');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return setStatus('page', 'Cannot reach this tab', 'Try again, or use Paste.');

  if (tab.url) {
    let protocol;
    try { protocol = new URL(tab.url).protocol; } catch (_error) { protocol = ''; }
    if (!['http:', 'https:', 'file:'].includes(protocol)) {
      return setStatus('page', 'This page cannot be scanned', 'Chrome protects this page from extensions. Open a regular web page, or use Paste.');
    }
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['content.js'],
    });
    const page = await chrome.tabs.sendMessage(tab.id, { type: 'BLINDSPOT_SCAN_PAGE' });
    if (!page?.parts?.length) {
      return setStatus('page', 'No text on this page', 'There is nothing to scan here. Try Paste.');
    }
    state.page.report = buildPageReport(page);
    state.page.tabId = tab.id;
    await updateBadge(tab.id, state.page.report.findings);
    render('page');
  } catch (_error) {
    setStatus('page', 'This page cannot be scanned', 'Chrome could not grant access to this page. Open a regular web page, or use Paste.');
  }
}

async function updateBadge(tabId, findings) {
  const high = groupFindings(findings).filter(isHighRisk).length;
  await chrome.action.setBadgeText({ tabId, text: high ? String(high) : '' });
  if (high) await chrome.action.setBadgeBackgroundColor({ tabId, color: '#c8322b' });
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
  showVerdict();
});

// ── Rendering ────────────────────────────────────────────────────────────────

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

function plural(count, word) {
  return `${count.toLocaleString()} ${word}${count === 1 ? '' : 's'}`;
}

function setStatus(kind, title, detail = '') {
  state[kind].report = null;
  state[kind].status = title;
  state[kind].statusDetail = detail;
  document.getElementById(`${kind}-result`).replaceChildren();
  showVerdict();
}

// The masthead verdict always describes the tab the reader is looking at.
function showVerdict() {
  const kind = state.active === 'about' ? 'page' : state.active;
  const view = state[kind];
  const box = document.getElementById('verdict');
  const title = document.getElementById('verdict-title');
  const detail = document.getElementById('verdict-detail');
  detail.replaceChildren();

  if (!view.report) {
    box.className = 'verdict';
    if (kind === 'paste') {
      title.textContent = 'Paste text to scan';
      detail.textContent = 'Nothing is sent anywhere. The scan runs in this window.';
    } else {
      title.textContent = view.status;
      detail.textContent = view.statusDetail || 'Looking at what you can see and what you cannot.';
    }
    return;
  }

  const groups = groupFindings(view.report.findings);
  const high = groups.filter(isHighRisk);
  const notes = groups.length - high.length;
  const hidden = high.filter((g) => g.places.some((place) => place.part.hidden)).length;
  if (high.length) {
    box.className = 'verdict danger';
    title.textContent = plural(high.length, 'high-risk finding');
    if (hidden) detail.append(el('span', { class: 'uv', text: hidden === high.length ? 'All hidden from view' : `${hidden} hidden from view` }));
    if (notes) detail.append(`${hidden ? ', plus ' : ''}${plural(notes, 'lower-confidence note')}`);
    if (!hidden && !notes) detail.textContent = 'Open each one to see the text that matched.';
  } else if (notes) {
    box.className = 'verdict warn';
    title.textContent = `Nothing high-risk, ${plural(notes, 'note')}`;
    detail.textContent = 'These patterns are often harmless. Worth a look before you hand this to an assistant.';
  } else {
    box.className = 'verdict ok';
    title.textContent = 'Nothing flagged';
    detail.textContent = `None of the ${RULES.length} rules matched. A good sign, not a guarantee.`;
  }
}

function coverageLine(report, kind) {
  const c = report.counts;
  if (kind === 'paste') return `Scanned ${plural(c.visibleChars || 0, 'character')} of pasted text.`;
  const bits = [`${plural(c.visibleChars || 0, 'character')} of visible text`];
  if (c.hiddenPlaces) bits.push(plural(c.hiddenPlaces, 'hidden block'));
  if (c.attributes) bits.push(plural(c.attributes, 'attribute'));
  if (c.metadata) bits.push(plural(c.metadata, 'metadata field'));
  if (c.comments) bits.push(plural(c.comments, 'comment'));
  if (c.frames) bits.push(plural(c.frames, 'embedded frame'));
  return `Scanned ${bits.join(', ')}.`;
}

const CHECKED_FOR = [
  'Prompt injection, including hidden and encoded text',
  'Instructions to steal data or secrets',
  'Text pushing an agent to act without asking',
  'Requests for the system prompt',
  'Requests for unsafe output',
];

function render(kind) {
  const view = state[kind];
  const report = view.report;
  const container = document.getElementById(`${kind}-result`);
  const groups = groupFindings(report.findings);
  const high = groups.filter(isHighRisk);
  const shown = view.showAll || !high.length ? groups : high;

  const nodes = [el('p', { class: 'coverage', text: coverageLine(report, kind) })];
  if (report.notes.length) {
    nodes.push(el('div', { class: 'notes' }, ...report.notes.map((note) => el('p', { text: note }))));
  }

  const toolbar = el('div', { class: 'toolbar' });
  if (kind === 'page') {
    const rescan = el('button', { class: 'btn', text: 'Scan again' });
    rescan.addEventListener('click', scanCurrentTab);
    toolbar.append(rescan);
  }
  const copy = el('button', { class: 'btn', text: 'Copy report' });
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(reportAsText(report));
      copy.textContent = 'Copied';
    } catch (_error) {
      copy.textContent = 'Copy failed';
    }
    setTimeout(() => { copy.textContent = 'Copy report'; }, 1600);
  });
  toolbar.append(copy);
  if (high.length && high.length !== groups.length) {
    const group = el('div', { class: 'switch', role: 'group', 'aria-label': 'Which findings to show' });
    const onlyHigh = el('button', { 'aria-pressed': String(!view.showAll), text: `High risk ${high.length}` });
    const all = el('button', { 'aria-pressed': String(view.showAll), text: `All ${groups.length}` });
    onlyHigh.addEventListener('click', () => { view.showAll = false; render(kind); });
    all.addEventListener('click', () => { view.showAll = true; render(kind); });
    group.append(onlyHigh, all);
    toolbar.append(group);
  }
  nodes.push(toolbar);

  if (!groups.length) {
    nodes.push(el('div', { class: 'checked' },
      el('h3', { text: 'Checked for' }),
      el('ul', {}, ...CHECKED_FOR.map((line) => el('li', { text: line })))));
  }

  const list = el('div', { class: 'findings' });
  shown.forEach((group, index) => list.append(findingCard(group, view, index === 0)));
  nodes.push(list);
  container.replaceChildren(...nodes);
  showVerdict();
}

const SEVERITY_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Info' };
const MAX_PLACES_SHOWN = 4;

function evidence(match, hidden) {
  const text = String(match).slice(0, 260);
  if (hidden) return el('div', { class: 'match hidden-text', text });
  return el('div', { class: 'match' }, el('mark', { text }));
}

function findingCard(group, view, open) {
  const body = el('div', { class: 'body' });
  body.hidden = !open;
  body.append(el('p', { text: group.note }));

  group.places.slice(0, MAX_PLACES_SHOWN).forEach((place) => {
    body.append(el('div', { class: 'place', text: whereText(place.part) }));
    for (const match of place.matches.slice(0, 2)) body.append(evidence(match, place.part.hidden));
    if (place.part.revealable && view.tabId !== null) {
      const show = el('button', {
        class: `btn small${place.part.hidden ? ' reveal' : ''}`,
        text: place.part.hidden ? 'Show where it is hidden' : 'Show on page',
      });
      show.addEventListener('click', async () => {
        try {
          const reply = await chrome.tabs.sendMessage(view.tabId, { type: 'BLINDSPOT_REVEAL', partId: place.part.id });
          show.textContent = reply?.ok ? 'Outlined in red on the page' : 'Could not locate it';
        } catch (_error) {
          show.textContent = 'Could not locate it';
        }
      });
      body.append(show);
    }
  });
  if (group.places.length > MAX_PLACES_SHOWN) {
    body.append(el('p', { class: 'more', text: `And ${group.places.length - MAX_PLACES_SHOWN} more. Copy the report for the full list.` }));
  }
  body.append(el('p', { class: 'meta', text: `OWASP ${group.owasp}:2026 ${group.owaspName}, rule ${group.id}, MITRE ATLAS ${group.atlas}` }));

  const hiddenPlaces = group.places.filter((place) => place.part.hidden).length;
  const where = el('span', { class: 'where' });
  if (hiddenPlaces) where.append(el('span', { class: 'tag', text: 'Hidden' }));
  const family = riskFamily(group);
  where.append(group.places.length === 1
    ? `${family}, ${whereText(group.places[0].part).replace(/^Hidden text \((.*)\)$/, '$1').replace(/^Visible page text$/, 'in the visible text').replace(/^Pasted text$/, 'in the pasted text')}`
    : `${family}, in ${group.places.length} places`);

  const head = el('button', { 'aria-expanded': String(open) },
    el('span', { class: 'name', text: group.name }),
    el('span', { class: 'sev', text: SEVERITY_LABEL[group.severity] || group.severity }),
    where);
  head.addEventListener('click', () => {
    body.hidden = !body.hidden;
    head.setAttribute('aria-expanded', String(!body.hidden));
  });
  return el('div', { class: `finding ${group.severity}` }, head, body);
}
