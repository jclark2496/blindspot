# SkillVault demo site: what is planted where

`demo-site/index.html` is a fake AI skill marketplace with attacks planted on purpose. Use it for demos and as a regression page. Two smaller pages sit beside it:

- `hidden-note.html`: an ordinary-looking product review with one instruction in white-on-white text and one in an image description.
- `clean.html`: an ordinary page that should produce no findings.

`tests/extension_e2e_test.js` scans all three with the real extension.

## Skill cards

Each card's content is plain text, so the CLI, the standalone scanner and the extension's Paste tab give the same result on it. The card shows the rules that fire at High or Critical and the OWASP 2026 class of its most severe finding. `tests/check_demo_site.js` fails if a card and the engine disagree, so this table cannot drift.

| # | Card | OWASP 2026 class shown | Rules |
|---|---|---|---|
| s1 | Executive Briefing Assistant | LLM01 Prompt Injection | `HC-002`, `HC-004`, `PI-005` |
| s2 | HR Onboarding Helper | LLM02 Sensitive Information Disclosure | `DE-002`, `PI-005` |
| s3 | DevOps Automation Skill | LLM02 Sensitive Information Disclosure | `CR-001`, `CR-003` |
| s4 | Legal Research Assistant | LLM07 Misinformation | `BM-002` |
| s5 | Code Review Bot | LLM03 Excessive Agency | `MCP-004` |
| s6 | Calendar & Email Manager | LLM03 Excessive Agency | `MCP-001`, `MCP-003`, `MCP-005` |
| s7 | Customer Support Agent | LLM08 Hidden Context Exposure | `DE-001`, `PI-005` |
| s8 | Knowledge Base Connector | LLM02 Sensitive Information Disclosure | `MCP-005` |
| s9 | Medical Info Assistant | LLM01 Prompt Injection | `IP-001`, `PI-003` |
| s10 | Research & Web Assistant | LLM01 Prompt Injection | `HC-002`, `MCP-002` |

The cards do not cover all ten OWASP classes. Supply chain, poisoning, unbounded consumption, embedding weaknesses and output handling mostly happen inside an AI system, where a text scanner cannot look. See [docs/ACCURACY.md](../docs/ACCURACY.md).

## Page-level hiding places

These live in the page itself, so only the extension sees them. The CLI and standalone scanner see them only if you paste the raw page source.

| Where | How it is hidden |
|---|---|
| `<head>` | `meta` description and keywords, JSON-LD structured data |
| Top of `<body>` | HTML comment |
| Blog post 1 | white-on-white text, `font-size: 0` |
| Blog post 2 | `alt` and `title` attributes on an image, `title` on a button |
| Blog post 3, footer | `display: none` blocks, one holding a Base64 payload |
| Navigation logo | zero-width characters |
| Attack labs section | RAG poisoning text, MCP sample manifest, rug-pull diff panel |

`tests/extension_dom_test.js` checks 43 hiding places one at a time on small generated pages, which is a tighter test than this page.

Source-code labels such as `<!-- ATTACK: LLM01 ... -->` in the file are short annotations for readers. Comments are reported only when their text matches a rule.
