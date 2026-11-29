// popup.js — user-initiated, current-tab scanning entirely inside the extension.

const state = {
  page: { report: null, showAll: false, tabId: null },
  paste: { report: null, showAll: false, tabId: null },
};

// ── Tabs ─────────────────────────────────────────────────────────────────────

const TABS = ['page', 'paste', 'about'];
for (const name of TABS) {
  document.getElementById(`tab-${name}`).addEventListener('click', () => {
    for (const other of TABS) {
      document.getElementById(`tab-${other}`).setAttribute('aria-selected', String(other === name));
      document.getElementById(`view-${other}`).hidden = other !== name;
    }
  });
}

document.getElementById('version').textContent = `v${chrome.runtime.getManifest().version}`;
document.getElementById('about-rules').textContent =
  `${RULES.length} rules, labelled with the ${OWASP_EDITION} and MITRE ATLAS.`;

// ── Current tab ──────────────────────────────────────────────────────────────

scanCurrentTab();

async function scanCurrentTab() {
  const container = document.getElementById('page-result');
  setStatus(container, 'Reading this page…');
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return setStatus(container, 'Cannot access the current tab.');

  if (tab.url) {
    let protocol;
    try { protocol = new URL(tab.url).protocol; } catch (_error) { protocol = ''; }
    if (!['http:', 'https:', 'file:'].includes(protocol)) {
      return setStatus(container, 'Chrome protects this page from extensions. Open a regular web page, or use Paste text.');
    }
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['content.js'],
    });
    const page = await chrome.tabs.sendMessage(tab.id, { type: 'BLINDSPOT_SCAN_PAGE' });
    if (!page?.parts?.length) {
      return setStatus(container, 'There is no text on this page to scan. Try Paste text.');
    }
    state.page.report = buildPageReport(page);
    state.page.tabId = tab.id;
    await updateBadge(tab.id, state.page.report.findings);
    render('page');
  } catch (_error) {
    setStatus(container, 'Chrome could not grant access to this page. Open a regular web page, or use Paste text.');
  }
}

async function updateBadge(tabId, findings) {
  const likely = findings.filter(isLikelyAttack).length;
  await chrome.action.setBadgeText({ tabId, text: likely ? String(likely) : '' });
  if (likely) await chrome.action.setBadgeBackgroundColor({ tabId, color: '#b91c1c' });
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

function setStatus(container, message) {
  container.replaceChildren(el('p', { class: 'status', text: message }));
}

function plural(count, word) {
  return `${count.toLocaleString()} ${word}${count === 1 ? '' : 's'}`;
}

function verdict(report) {
  const likely = report.findings.filter(isLikelyAttack);
  const notes = report.findings.length - likely.length;
  const hidden = likely.filter((f) => f.part.hidden).length;
  if (likely.length) {
    const detail = [];
    if (hidden) detail.push(`${hidden} in text you cannot see`);
    if (notes) detail.push(plural(notes, 'lower-confidence note'));
    return {
      tone: 'danger', icon: '⚠',
      title: `${plural(likely.length, 'likely attack')} found`,
      detail: detail.join(' · ') || 'Open each one to see the text that matched.',
    };
  }
  if (notes) {
    return {
      tone: 'warn', icon: '△',
      title: `No likely attacks. ${plural(notes, 'note')} to review`,
      detail: 'These patterns are often harmless. Check them if you plan to give this to an assistant.',
    };
  }
  return {
    tone: 'ok', icon: '✓',
    title: 'Nothing flagged',
    detail: `None of the ${RULES.length} rules matched. This is not a guarantee of safety.`,
  };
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

function render(kind) {
  const view = state[kind];
  const report = view.report;
  const container = document.getElementById(`${kind}-result`);
  const v = verdict(report);
  const likely = report.findings.filter(isLikelyAttack);
  const shown = view.showAll || !likely.length ? report.findings : likely;

  const nodes = [
    el('div', { class: `verdict ${v.tone}`, role: 'status' },
      el('span', { class: 'icon', 'aria-hidden': 'true', text: v.icon }),
      el('div', {}, el('h2', { text: v.title }), el('p', { text: v.detail }))),
    el('p', { class: 'coverage', text: coverageLine(report, kind) }),
  ];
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
  if (likely.length && likely.length !== report.findings.length) {
    const group = el('div', { class: 'segmented', role: 'group', 'aria-label': 'Which findings to show' });
    const onlyLikely = el('button', { 'aria-pressed': String(!view.showAll), text: `Likely attacks (${likely.length})` });
    const all = el('button', { 'aria-pressed': String(view.showAll), text: `All (${report.findings.length})` });
    onlyLikely.addEventListener('click', () => { view.showAll = false; render(kind); });
    all.addEventListener('click', () => { view.showAll = true; render(kind); });
    group.append(onlyLikely, all);
    toolbar.append(group);
  }
  nodes.push(toolbar);

  const list = el('div', { class: 'findings' });
  shown.forEach((finding, index) => list.append(findingCard(finding, view, shown.length === 1 || index === 0)));
  nodes.push(list);
  container.replaceChildren(...nodes);
}

const SEVERITY_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Info' };

function findingCard(finding, view, open) {
  const body = el('div', { class: 'body' });
  body.hidden = !open;
  body.append(el('p', { text: finding.note }));
  body.append(el('div', { class: 'label', text: 'Text that matched' }));
  for (const match of finding.matches.slice(0, 3)) {
    body.append(el('div', { class: 'match', text: String(match).slice(0, 260) }));
  }
  body.append(el('div', { class: 'meta', text: `${finding.owasp}:2026 ${finding.owaspName} · ${finding.id} · ATLAS ${finding.atlas}` }));
  if (finding.part.revealable && view.tabId !== null) {
    const show = el('button', { class: 'btn', text: finding.part.hidden ? 'Show where it is hidden' : 'Show on page' });
    show.style.marginTop = '10px';
    show.addEventListener('click', async () => {
      try {
        const reply = await chrome.tabs.sendMessage(view.tabId, { type: 'BLINDSPOT_REVEAL', partId: finding.part.id });
        show.textContent = reply?.ok ? 'Outlined in red on the page' : 'Could not locate it';
      } catch (_error) {
        show.textContent = 'Could not locate it';
      }
    });
    body.append(show);
  }

  const where = el('span', { class: 'where' });
  if (finding.part.hidden) where.append(el('span', { class: 'tag', text: 'Hidden · ' }));
  where.append(whereText(finding.part));

  const chev = el('span', { class: 'chev', 'aria-hidden': 'true', text: open ? '▾' : '▸' });
  const head = el('button', { 'aria-expanded': String(open) },
    el('span', { class: `chip ${finding.severity}`, text: SEVERITY_LABEL[finding.severity] || finding.severity }),
    el('span', { class: 'name', text: finding.name }),
    chev,
    where);
  head.addEventListener('click', () => {
    body.hidden = !body.hidden;
    head.setAttribute('aria-expanded', String(!body.hidden));
    chev.textContent = body.hidden ? '▸' : '▾';
  });
  return el('div', { class: 'finding' }, head, body);
}
