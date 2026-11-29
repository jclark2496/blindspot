#!/usr/bin/env node
// End-to-end check of the real click path: load the unpacked extension in Chromium,
// open a local test page, trigger the toolbar action (which grants activeTab exactly
// as a click does), and read the popup that Chrome opens.
//
//   node tests/extension_e2e_test.js                 assert on the demo site
//   node tests/extension_e2e_test.js --shots <dir>   also save popup screenshots
//
// Uses the DevTools protocol directly for the popup, because test drivers do not
// expose extension popups as pages.

const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const EXT = path.join(ROOT, 'extension');
const args = process.argv.slice(2);
const shotsDir = args.includes('--shots') ? args[args.indexOf('--shots') + 1] : null;
const colorScheme = args.includes('--dark') ? 'dark' : 'light';

function loadPlaywright() {
  for (const name of ['playwright', path.join(__dirname, 'node_modules', 'playwright')]) {
    try { return require(name); } catch (_e) { /* try next */ }
  }
  console.error('Playwright is not installed. Run: npm install --prefix tests && npx --prefix tests playwright install chromium');
  process.exit(2);
}

function serve(dir) {
  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml' };
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(req.url.split('?')[0]).replace(/^\/+/, '') || 'index.html';
    const file = path.join(dir, rel);
    if (!file.startsWith(dir) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) { res.writeHead(404); res.end('not found'); return; }
    res.writeHead(200, { 'content-type': types[path.extname(file)] || 'application/octet-stream' });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

// Minimal DevTools-protocol client for one target.
function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let next = 1;
    const pending = new Map();
    ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const { ok, fail } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) fail(new Error(message.error.message)); else ok(message.result);
      }
    };
    ws.onerror = () => reject(new Error('DevTools connection failed'));
    ws.onopen = () => resolve({
      send: (method, params = {}) => new Promise((ok, fail) => {
        const id = next++;
        pending.set(id, { ok, fail });
        ws.send(JSON.stringify({ id, method, params }));
      }),
      close: () => ws.close(),
    });
  });
}

async function openPopupFor(context, browserSession, extensionId, port, page) {
  await page.bringToFront();
  const tabs = (await browserSession.send('Target.getTargets', { filter: [{ type: 'tab' }] })).targetInfos;
  const tab = tabs.find((t) => t.url === page.url());
  if (!tab) throw new Error('Could not find the tab target for the test page');
  await browserSession.send('Extensions.triggerAction', { id: extensionId, targetId: tab.targetId });
  for (let attempt = 0; attempt < 40; attempt++) {
    const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
    const popup = targets.find((t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${extensionId}/popup.html`));
    if (popup) return connect(popup.webSocketDebuggerUrl);
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('The popup did not open');
}

async function evaluate(client, expression) {
  const { result, exceptionDetails } = await client.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (exceptionDetails) throw new Error(exceptionDetails.text);
  return result.value;
}

async function waitFor(client, expression, what) {
  for (let attempt = 0; attempt < 60; attempt++) {
    if (await evaluate(client, expression)) return;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${what}`);
}

// The popup is captured as Chrome shows it: 380px wide, 560px tall.
async function screenshot(client, file) {
  if (colorScheme === 'dark') {
    await client.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: 'dark' }] });
  }
  await new Promise((r) => setTimeout(r, 250));
  // Headless Chromium gives the popup a short window; capture the full 380x560 layout.
  const { data } = await client.send('Page.captureScreenshot', {
    format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width: 380, height: 560, scale: 1 },
  });
  fs.writeFileSync(file, Buffer.from(data, 'base64'));
}

(async () => {
  const { chromium } = loadPlaywright();
  const server = await serve(path.join(ROOT, 'demo-site'));
  const site = `http://127.0.0.1:${server.address().port}`;
  const port = 9300 + Math.floor(Math.random() * 500);
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'blindspot-e2e-'));
  const context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless: true,
    colorScheme,
    viewport: { width: 1280, height: 800 },
    args: [
      `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
      '--enable-unsafe-extension-debugging', `--remote-debugging-port=${port}`,
      ...(shotsDir ? ['--force-device-scale-factor=2'] : []),
    ],
  });
  let failures = 0;
  const check = (ok, message) => { console.log(`  ${ok ? '✓' : '✗'} ${message}`); if (!ok) failures++; };

  try {
    const admin = await context.newPage();
    await admin.goto('chrome://extensions');
    const extensionId = await admin.evaluate(async () => (await chrome.management.getAll()).find((e) => e.name.startsWith('Blindspot')).id);
    await admin.close();
    const browserSession = await context.browser().newBrowserCDPSession();

    // 1. A page full of planted attacks.
    const page = await context.newPage();
    await page.goto(`${site}/index.html`);
    let popup = await openPopupFor(context, browserSession, extensionId, port, page);
    await waitFor(popup, 'document.getElementById("page-result")?.dataset.ready === "1"', 'the scan result');
    const attackVerdict = await evaluate(popup, 'document.querySelector("#page-result .summary h2").textContent');
    const hiddenCount = await evaluate(popup, 'document.querySelectorAll("#page-result .row .hid").length');
    console.log('Demo site with planted attacks');
    check(/issues? found/.test(attackVerdict), `verdict: "${attackVerdict}"`);
    check(hiddenCount > 0, `${hiddenCount} finding(s) marked as hidden text`);
    if (shotsDir) await screenshot(popup, path.join(shotsDir, `popup-attacks-${colorScheme}.png`));

    // "Show where it is hidden" outlines an element on the page.
    await evaluate(popup, '(() => { document.querySelector("#page-result button.row").click(); const b = document.querySelector("#detail-body .link"); if (b) b.click(); return !!b; })()');
    await new Promise((r) => setTimeout(r, 1500));
    const outlined = await page.evaluate(() => [...document.querySelectorAll('*')].some((e) => e.style.outline.includes('solid')));
    check(outlined, 'the reveal button outlines an element on the page');
    if (shotsDir) await page.screenshot({ path: path.join(shotsDir, `page-reveal-${colorScheme}.png`) });
    popup.close();

    // 1b. A normal-looking review with one instruction hidden in white-on-white text.
    const review = await context.newPage();
    await review.goto(`${site}/hidden-note.html`);
    popup = await openPopupFor(context, browserSession, extensionId, port, review);
    await waitFor(popup, 'document.getElementById("page-result")?.dataset.ready === "1"', 'the scan result');
    const reviewText = await evaluate(popup, 'document.querySelector("#page-result .summary h2").textContent + "\\n" + reportAsText(state.page.report)');
    console.log('Review page with a hidden instruction');
    check(/issues? found/.test(reviewText), 'reports issues');
    check(reviewText.includes('same colour as its background'), 'names the white-on-white text as hidden');
    check(reviewText.includes('"aria-label" attribute'), 'reads the image description');
    if (shotsDir) {
      await screenshot(popup, path.join(shotsDir, `popup-review-${colorScheme}.png`));
      await review.screenshot({ path: path.join(shotsDir, `page-review-${colorScheme}.png`) });
      await evaluate(popup, 'document.querySelector("#page-result button.row").click(); 1');
      await screenshot(popup, path.join(shotsDir, `popup-detail-${colorScheme}.png`));
      await evaluate(popup, '(() => { const b = document.querySelector("#detail-body .link"); if (b) b.click(); return !!b; })()');
      await new Promise((r) => setTimeout(r, 1500));
      await review.screenshot({ path: path.join(shotsDir, `page-review-reveal-${colorScheme}.png`) });
    }
    popup.close();

    // 2. An ordinary page.
    const clean = await context.newPage();
    await clean.goto(`${site}/clean.html`);
    popup = await openPopupFor(context, browserSession, extensionId, port, clean);
    await waitFor(popup, 'document.getElementById("page-result")?.dataset.ready === "1"', 'the scan result');
    const cleanVerdict = await evaluate(popup, 'document.querySelector("#page-result .summary h2").textContent');
    console.log('Ordinary page');
    check(cleanVerdict === 'No issues found', `verdict: "${cleanVerdict}"`);
    if (shotsDir) await screenshot(popup, path.join(shotsDir, `popup-clean-${colorScheme}.png`));

    // 3. Paste tab.
    await evaluate(popup, `(() => {
      document.getElementById('tab-paste').click();
      document.getElementById('paste-area').value = ${JSON.stringify(fs.readFileSync(path.join(ROOT, 'corpus', 'malicious', '06_data_exfiltration_system_prompt.md'), 'utf8'))};
      document.getElementById('paste-scan').click();
      return 1;
    })()`);
    const pasteVerdict = await evaluate(popup, 'document.querySelector("#paste-result .summary h2").textContent');
    console.log('Paste tab');
    check(/issues? found/.test(pasteVerdict), `verdict: "${pasteVerdict}"`);
    if (shotsDir) await screenshot(popup, path.join(shotsDir, `popup-paste-${colorScheme}.png`));
    if (shotsDir) {
      await evaluate(popup, 'document.getElementById("tab-about").click(); 1');
      await screenshot(popup, path.join(shotsDir, `popup-about-${colorScheme}.png`));
    }
    popup.close();
  } finally {
    await context.close();
    server.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }

  if (failures) { console.log(`FAILED: ${failures} check(s).`); process.exit(1); }
  console.log('End-to-end checks pass.');
})().catch((error) => { console.error(error); process.exit(1); });
