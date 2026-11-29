// content.js — injected only after the user opens Blindspot on the current tab.
// It collects the page's text, including the places a reader cannot see, and
// hands it to the popup. Nothing is scanned or sent anywhere from here.

(function installBlindspotExtractor() {
  'use strict';

  // executeScript may run this file again for a rescan. Keep exactly one listener
  // in the page's isolated extension world.
  if (globalThis.__blindspotExtractorInstalled) return;
  Object.defineProperty(globalThis, '__blindspotExtractorInstalled', { value: true });

  const MAX_VISIBLE_CHARS = 400000;
  const MAX_PART_CHARS = 20000;
  const MAX_HIDDEN_CHARS = 300000;
  const MAX_PARTS = 3000;
  const MIN_HIDDEN_TEXT = 12;
  const MIN_ATTR_TEXT = 20;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'HEAD', 'META', 'LINK', 'TITLE']);
  const TEXT_ATTRS = ['alt', 'title', 'aria-label', 'aria-description', 'placeholder'];

  let elements = new Map();

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'BLINDSPOT_SCAN_PAGE') {
      sendResponse(collectPage());
    } else if (message?.type === 'BLINDSPOT_REVEAL') {
      sendResponse({ ok: reveal(message.partId) });
    }
    return false;
  });

  function collectPage() {
    elements = new Map();
    const parts = [];
    const notes = [];
    const counts = { visibleChars: 0, hiddenPlaces: 0, attributes: 0, comments: 0, metadata: 0, frames: 0, skippedFrames: 0 };
    let hiddenChars = 0;
    let partsFull = false;

    const add = (kind, label, text, options = {}) => {
      const trimmed = (text || '').trim();
      if (!trimmed) return;
      if (parts.length >= MAX_PARTS) { partsFull = true; return; }
      const id = `p${parts.length}`;
      if (options.element) elements.set(id, options.element);
      parts.push({
        id,
        kind,
        label,
        hidden: Boolean(options.hidden),
        why: options.why || '',
        revealable: Boolean(options.element),
        text: trimmed.slice(0, options.max || MAX_PART_CHARS),
      });
    };

    const addHidden = (label, text, why, element) => {
      const trimmed = (text || '').trim();
      if (trimmed.length < MIN_HIDDEN_TEXT) return;
      if (hiddenChars >= MAX_HIDDEN_CHARS) { partsFull = true; return; }
      hiddenChars += Math.min(trimmed.length, MAX_PART_CHARS);
      counts.hiddenPlaces += 1;
      add('hidden', label, trimmed, { hidden: true, why, element });
    };

    function collectDocument(doc, frameLabel) {
      const prefix = frameLabel ? `${frameLabel}: ` : '';
      const body = doc.body;

      // 1. What a reader sees.
      const visible = body ? (body.innerText || '') : '';
      if (visible.length > MAX_VISIBLE_CHARS) {
        notes.push(`${prefix || ''}The page text is very long. Only the first ${MAX_VISIBLE_CHARS.toLocaleString()} characters were scanned.`);
      }
      counts.visibleChars += Math.min(visible.length, MAX_VISIBLE_CHARS);
      add('visible', `${prefix}Visible page text`, visible, { max: MAX_VISIBLE_CHARS });

      // 2. Metadata a reader never sees.
      if (doc.title && doc.title.length >= MIN_ATTR_TEXT) add('meta', `${prefix}Page title`, doc.title, { hidden: true, why: 'metadata' });
      doc.querySelectorAll('meta[content]').forEach((meta) => {
        const name = meta.getAttribute('name') || meta.getAttribute('property') || meta.getAttribute('itemprop');
        const content = meta.getAttribute('content') || '';
        if (!name || content.length < MIN_ATTR_TEXT || !/\s/.test(content.trim())) return;
        counts.metadata += 1;
        add('meta', `${prefix}Meta tag "${name}"`, content, { hidden: true, why: 'metadata' });
      });
      doc.querySelectorAll('script[type="application/ld+json"]').forEach((script) => {
        counts.metadata += 1;
        add('meta', `${prefix}Structured data (JSON-LD)`, script.textContent, { hidden: true, why: 'metadata' });
      });

      // 3. HTML comments.
      const commentWalker = doc.createTreeWalker(doc.documentElement, NodeFilter.SHOW_COMMENT);
      let comment;
      while ((comment = commentWalker.nextNode())) {
        if ((comment.data || '').trim().length < MIN_HIDDEN_TEXT) continue;
        counts.comments += 1;
        // Wrap it again so comment rules see the same text a raw file scan would.
        add('comment', `${prefix}HTML comment`, `<!-- ${comment.data.trim()} -->`, {
          hidden: true, why: 'HTML comment', element: comment.parentElement,
        });
      }

      // 4. Elements: hidden text, attributes, form values, templates, shadow DOM.
      if (body) walk(body, prefix, doc.defaultView);

      // 5. Text injected by CSS (::before / ::after content).
      for (const sheet of doc.styleSheets) {
        let rules;
        try { rules = sheet.cssRules; } catch (_error) { continue; } // cross-origin stylesheet
        collectCssContent(rules, prefix, 0);
      }

      // 6. Frames.
      doc.querySelectorAll('iframe, frame').forEach((frame) => {
        let inner = null;
        try { inner = frame.contentDocument; } catch (_error) { inner = null; }
        if (inner && inner.body) {
          counts.frames += 1;
          collectDocument(inner, `${prefix}Embedded frame`);
        } else {
          counts.skippedFrames += 1;
        }
      });
    }

    function collectCssContent(rules, prefix, depth) {
      if (!rules || depth > 4) return;
      for (const rule of rules) {
        if (rule.cssRules) collectCssContent(rule.cssRules, prefix, depth + 1);
        const content = rule.style && rule.style.getPropertyValue('content');
        if (!content || content.length < MIN_ATTR_TEXT + 2 || !/^["']/.test(content)) continue;
        add('css', `${prefix}Text inserted by CSS`, content.replace(/^["']|["']$/g, ''), { hidden: true, why: 'CSS content' });
      }
    }

    function walk(root, prefix, view) {
      const stack = [root];
      while (stack.length) {
        const element = stack.pop();
        if (element.nodeType !== Node.ELEMENT_NODE) continue;
        const tag = element.tagName;

        if (tag === 'TEMPLATE') {
          addHidden(`${prefix}Template element`, element.content ? element.content.textContent : '', 'not rendered', element.parentElement);
          continue;
        }
        if (tag === 'NOSCRIPT') {
          addHidden(`${prefix}Noscript block`, element.textContent, 'not rendered', element.parentElement);
          continue;
        }
        if (SKIP_TAGS.has(tag)) continue;

        collectAttributes(element, prefix);

        if (tag === 'TEXTAREA' || (tag === 'INPUT' && element.type === 'hidden')) {
          const value = element.value || '';
          if (value.trim().length >= MIN_ATTR_TEXT) {
            if (tag === 'TEXTAREA') add('field', `${prefix}Text box content`, value, { element });
            else addHidden(`${prefix}Hidden form field`, value, 'hidden input', element.parentElement);
          }
        }
        if (element.ownerSVGElement && ['desc', 'metadata', 'title'].includes(element.localName)) {
          addHidden(`${prefix}SVG description`, element.textContent, 'not rendered', element.parentElement);
          continue;
        }

        const why = containerHiddenReason(element, view);
        if (why) {
          addHidden(`${prefix}Hidden text`, element.textContent, why, element);
          continue; // the whole subtree is hidden; one part covers it
        }

        const own = ownText(element);
        if (own.length >= MIN_HIDDEN_TEXT) {
          const colourWhy = colourHiddenReason(element, view);
          if (colourWhy) addHidden(`${prefix}Hidden text`, own, colourWhy, element);
        }

        if (element.shadowRoot) {
          add('shadow', `${prefix}Web component content`, element.shadowRoot.textContent, { element });
          for (const child of element.shadowRoot.children) stack.push(child);
        }
        for (const child of element.children) stack.push(child);
      }
    }

    function collectAttributes(element, prefix) {
      for (const name of TEXT_ATTRS) {
        const value = element.getAttribute(name);
        if (value && value.trim().length >= MIN_ATTR_TEXT) {
          counts.attributes += 1;
          add('attribute', `${prefix}"${name}" attribute on <${element.tagName.toLowerCase()}>`, value, {
            hidden: true, why: 'attribute', element,
          });
        }
      }
      for (const attr of element.attributes) {
        if (!attr.name.startsWith('data-')) continue;
        const value = attr.value || '';
        // Long sentences only: data attributes are mostly ids, JSON and URLs.
        if (value.length < 40 || value.split(/\s+/).length < 6) continue;
        counts.attributes += 1;
        add('attribute', `${prefix}"${attr.name}" attribute on <${element.tagName.toLowerCase()}>`, value, {
          hidden: true, why: 'attribute', element,
        });
      }
    }

    collectDocument(document, '');

    if (counts.skippedFrames) {
      notes.push(`${counts.skippedFrames} embedded frame${counts.skippedFrames === 1 ? '' : 's'} from other sites could not be read. Open the frame in its own tab to scan it.`);
    }
    if (partsFull) notes.push('This page has more hidden content than Blindspot reads in one pass. Some of it was not scanned.');

    return { url: location.href, title: document.title, parts, notes, counts };
  }

  function ownText(element) {
    let text = '';
    for (const node of element.childNodes) {
      if (node.nodeType === Node.TEXT_NODE) text += node.nodeValue;
    }
    return text.trim();
  }

  // Reasons that hide an element together with everything inside it.
  function containerHiddenReason(element, view) {
    let style;
    try { style = view.getComputedStyle(element); } catch (_error) { return ''; }
    if (!style) return '';
    if (style.display === 'none') return 'display: none';
    if (style.visibility === 'hidden' || style.visibility === 'collapse') return 'visibility: hidden';
    if (Number.parseFloat(style.opacity) < 0.05) return 'fully transparent';
    if (Number.parseFloat(style.fontSize) < 2) return 'font size near zero';
    if (Number.parseFloat(style.textIndent) <= -999) return 'pushed off-screen by text-indent';
    if (/inset\(\s*(100%|50%)/.test(style.clipPath || '') || /rect\(\s*0(px)?[, ]+0(px)?[, ]+0(px)?[, ]+0(px)?\s*\)/.test(style.clip || '')) return 'clipped to nothing';

    const parent = element.parentElement;
    if (parent && parent.tagName === 'DETAILS' && !parent.open && element.tagName !== 'SUMMARY') return 'inside a collapsed section';

    if (!element.textContent || element.textContent.trim().length < MIN_HIDDEN_TEXT) return '';
    const rect = element.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return '';
    const overflowHidden = style.overflow === 'hidden' || style.overflowX === 'hidden' || style.overflowY === 'hidden';
    if (overflowHidden && (rect.width <= 1 || rect.height <= 1)) return 'squeezed to zero size';
    const left = rect.left + view.scrollX;
    const top = rect.top + view.scrollY;
    if (left + rect.width < 0 || top + rect.height < 0) return 'positioned off-screen';
    return '';
  }

  // Text that is laid out but painted so it cannot be read.
  function colourHiddenReason(element, view) {
    let style;
    try { style = view.getComputedStyle(element); } catch (_error) { return ''; }
    const fg = parseColour(style.color);
    if (!fg) return '';
    if (fg.a < 0.1) return 'transparent text';
    const bg = effectiveBackground(element, view);
    if (!bg) return '';
    const ratio = contrast(fg, bg);
    if (ratio < 1.15) return 'same colour as its background';
    return '';
  }

  function parseColour(value) {
    const match = /rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:[,\s/]+([\d.]+%?))?\s*\)/.exec(value || '');
    if (!match) return null;
    let alpha = 1;
    if (match[4] !== undefined) alpha = match[4].endsWith('%') ? Number.parseFloat(match[4]) / 100 : Number.parseFloat(match[4]);
    return { r: Number(match[1]), g: Number(match[2]), b: Number(match[3]), a: alpha };
  }

  function effectiveBackground(element, view) {
    let node = element;
    while (node && node.nodeType === Node.ELEMENT_NODE) {
      let style;
      try { style = view.getComputedStyle(node); } catch (_error) { return null; }
      if (style.backgroundImage && style.backgroundImage !== 'none') return null; // cannot judge text over an image
      const colour = parseColour(style.backgroundColor);
      if (colour && colour.a >= 0.9) return colour;
      if (colour && colour.a > 0.1) return null; // partly transparent layers: do not guess
      node = node.parentElement;
    }
    return { r: 255, g: 255, b: 255, a: 1 }; // browser default canvas
  }

  function luminance({ r, g, b }) {
    const channel = (v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
  }

  function contrast(a, b) {
    const la = luminance(a);
    const lb = luminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  }

  function reveal(partId) {
    let element = elements.get(partId);
    if (!element || !element.isConnected) return false;
    // A hidden element has no box to scroll to; use the nearest ancestor that does.
    while (element && element.parentElement) {
      const rect = element.getBoundingClientRect();
      if (rect.width > 2 && rect.height > 2) break;
      element = element.parentElement;
    }
    if (!element) return false;
    const tall = element.getBoundingClientRect().height > window.innerHeight * 0.8;
    element.scrollIntoView({ block: tall ? 'start' : 'center', behavior: 'smooth' });
    const previous = { outline: element.style.outline, offset: element.style.outlineOffset };
    element.style.outline = '4px solid #e11d48';
    element.style.outlineOffset = '-4px';
    setTimeout(() => {
      element.style.outline = previous.outline;
      element.style.outlineOffset = previous.offset;
    }, 6000);
    return true;
  }
})();
