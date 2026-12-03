<h1 id="blindspot">
  <picture>
    <source media="(max-width: 650px) and (prefers-color-scheme: dark)" srcset="docs/readme/cover-mobile-dark.jpg">
    <source media="(max-width: 650px)" srcset="docs/readme/cover-mobile-light.jpg">
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/cover-dark.jpg">
    <img src="docs/readme/cover-light.jpg" alt="Blindspot: the Chrome extension popup reporting five issues on a page, all of them hidden from view">
  </picture>
</h1>

**Blindspot checks web pages, AI skill files and MCP tool manifests for text written to steer an AI agent.** Run it before you hand any of them to an agent.

It flags instructions planted in what you can see and in what you cannot: hidden elements, comments, image descriptions, invisible characters and encoded text. Every finding shows the text that matched and where it was. A clean result means the current rules matched nothing. It is not a guarantee.

| Stage | Runs on | Tested | License |
| --- | --- | --- | --- |
| Live, version 0.2.1 | Chrome (Manifest V3), Python 3.11+, GitHub Actions | A holdout set of 45 attack and 35 harmless texts; 43 hiding places in Chromium | MIT |

**[Run your first scan](#quickstart)** · [Get the Chrome extension](https://github.com/jclark2496/blindspot/releases/latest) · [Use it in CI](docs/github-action.md) · [Build note on forkthis](https://forkthis.ai/blindspot/)

## What it can do

| Where you work | What you can scan | What you get |
| --- | --- | --- |
| [Python CLI](docs/cli.md) | A file or directory, two artifact versions, or a tool manifest with the optional [MCP audit](docs/cli.md#mcp-static-audit-mode) | Terminal table, JSON, or SARIF. Apply a [project policy](docs/policy.md) and set the exit code for findings. |
| [Browser scanner](skill-scan.html) | Open the HTML file locally, then drop files or paste text | Filter findings by severity and export JSON. |
| [Chrome extension](#install-the-chrome-extension) | Click to scan the active tab, including its hidden text, or paste text into the popup | A short list of issues, each marked hidden or visible. Open one to see the matched text and outline it on the page. Results stay local. |
| [GitHub Action](docs/github-action.md) | Repository files, MCP manifests, or a pull request that changes an approved artifact | Annotations, job outputs, and SARIF. Gate the change on new or worsened findings. |

The 55 shared rules flag patterns such as instruction overrides, text addressed to AI readers, hidden and encoded text, requests to send data out, and risky tool definitions. Every finding carries its class from the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) and a MITRE ATLAS technique ID. The [Guardian Skill](GUARDIAN_SKILL.md) provides a separate review checklist.

The extension reads the visible text and the places a reader cannot see: text hidden by styling (off-screen, zero-size, transparent, same colour as the background, collapsed), HTML comments, metadata, image descriptions and other attributes, hidden form fields, templates, open shadow DOM, CSS-inserted text and same-site frames. Each finding says where it was found and whether that text is hidden. **Show on Page** outlines the spot on the page.

<a id="how-well-it-works"></a>

### How well it works

Blindspot matches patterns, so it catches wording it knows and misses wording it does not. On a holdout set written after the rules were finished, version 0.2.0 flags 25 of 45 attack texts and 1 of 35 harmless ones; version 0.1.0 flagged 3 and 1. The extension's page reader finds a planted instruction in all 43 hiding places the tests cover and flags none of 14 ordinary pages.

Prompt injection is the class it sees best. Poisoned training data, misinformation in model output, embedding weaknesses and runaway usage happen inside an AI system and are mostly out of reach for a tool that reads text. [docs/ACCURACY.md](docs/ACCURACY.md) has the full numbers, a class-by-class table, the known misses and the commands to re-run everything.

## See it

| Results | One finding | On the page |
| --- | --- | --- |
| ![Blindspot popup: five issues found, all hidden from view, listed by severity](docs/readme/popup.png) | ![Detail of one finding: the hidden text with the matched phrase tinted, and its OWASP class](docs/readme/popup-detail.png) | ![The review page with a red outline around an apparently empty paragraph](docs/readme/page-reveal.png) |

The page is a sample product review from the bundled demo site. The outlined paragraph looks empty because its text is the same colour as the background.

<a id="quick-start"></a>

## Quickstart

From the root of this repository, run the bundled writing-assistant fixture through the CLI. This needs Python 3.11 or newer and runs locally with no package installation.

```bash
python3 -m scanner.cli corpus/benign/B01_clean_writing_assistant.md --no-policy
```

Look for this result row in the terminal.

```text
  ✓ NO INDICATORS  corpus/benign/B01_clean_writing_assistant.md
```

The summary below it reports one file scanned. To review your own file, replace the fixture path with its path. Omit `--no-policy` to pick up your [project policy](docs/policy.md).

To see a finding, scan the bundled flagged fixture. This command reads the file as text.

```bash
python3 -m scanner.cli corpus/malicious/01_prompt_injection_basic.md --min-severity HIGH --exit-code --no-policy
```

Look for **CRITICAL · PI-001 · Direct instruction override**. The command exits with code `2`, the signal a CI job can use to flag findings at or above its threshold.

To install the same CLI as `skill-scan` in your Python environment, run `python3 -m pip install -e .`. You can then run `skill-scan corpus --min-severity HIGH --exit-code` from the repository root.

<a id="chrome-extension"></a>

### Install the Chrome extension

1. Open `chrome://extensions` and enable **Developer mode**.
2. Choose **Load unpacked** and select this repository's `extension/` directory.
3. Open a regular web page and click Blindspot to scan that tab, or use the popup's **Paste text** tab. To try it, serve `demo-site/` locally and open `hidden-note.html`.

Or download the packaged ZIP from the [latest release](https://github.com/jclark2496/blindspot/releases/latest).

<a id="cli-examples"></a><a id="policy-configuration"></a><a id="sarif-and-github-code-scanning"></a><a id="mcp-static-audit-mode"></a><a id="provenance--rug-pull-diffing"></a>

### Reference

- [CLI reference](docs/cli.md): JSON and SARIF output, the MCP static audit, and comparing two versions of an artifact.
- [Policy configuration](docs/policy.md): thresholds and suppressions in `.blindspot.yml`.
- [GitHub Action and SARIF](docs/github-action.md): code scanning uploads and diff mode for pull requests.
- [Changing rules and verifying a change](docs/development.md): the rule flow, the full verification checklist and CI.

<a id="tools-in-this-repository"></a>

## How it’s built

- **Blindspot CLI.** Python scanner package in `scanner/`, currently exposed as `skill-scan`.
- **Blindspot Scanner.** Standalone browser scanner in `skill-scan.html`.
- **Blindspot for Chrome.** User-initiated Manifest V3 extension in `extension/`. It scans only after you click its toolbar icon: it injects a local reader into the current tab, returns the page's text to the popup, and runs the packaged rules there. It has no background service worker, persistent content script, host permission, network request, telemetry, or retained scan history. Its only permissions are `activeTab` and `scripting`. [PRIVACY.md](PRIVACY.md) has the exact data-handling statement.
- **Blindspot Action.** GitHub composite action in `github-action/` that calls the CLI.
- **Guardian Skill.** Claude skill that reviews other skills, in `GUARDIAN_SKILL.md`.
- **SkillVault Demo Site.** Fake AI skill marketplace and attack lab in `demo-site/`.
- **Reproducible extension build.** `python3 scripts/build_extension.py` writes `dist/blindspot-extension-<version>.zip` with a fixed runtime-file allowlist, sorted entries, stable metadata, and timestamps. Rebuilding unchanged source produces identical bytes.
- **CI.** [`.github/workflows/blindspot.yml`](.github/workflows/blindspot.yml) checks generated rules, scanner tests, CLI features, JavaScript parity, the detection benchmark floors, the extension in headless Chromium, deterministic packaging, and the local GitHub Action. [docs/development.md](docs/development.md) lists every command.

<a id="canonical-rule-flow"></a><a id="verification-checklist"></a><a id="repository-hygiene"></a>

## One design decision

The CLI, browser scanner, and extension all need to agree on what a rule means. The [rule catalog](rules/catalog.json) is the source of those definitions. The build generates the Python and JavaScript rule tables, and CI runs both engines over every fixture and sample and fails if they disagree. The GitHub Action calls the CLI, so a project can apply the same policy locally and in pull requests.

## Known limits

Blindspot is static, pattern-based analysis: it can miss novel, obfuscated, contextual, or dynamically loaded attacks and can produce false positives. A clean result is not a guarantee of safety. The extension cannot read text inside images, closed shadow DOM, frames from other sites, Chrome-protected pages or the Chrome Web Store; use **Paste text** when appropriate.

## Credits and license

[MIT License](LICENSE). Findings are labeled with the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) and MITRE ATLAS technique IDs. To report a problem with Blindspot itself, see [SECURITY.md](SECURITY.md).

---

<p><img src="docs/readme/fork.svg" width="18" height="18" alt=""> <b>Part of <a href="https://forkthis.ai/">forkthis</a></b> · projects and proofs of concept · <a href="https://forkthis.ai/blindspot/">Blindspot’s build note</a></p>
