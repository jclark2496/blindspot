# Changing rules and verifying a change

Back to the [README](../README.md).

## Canonical rule flow

`rules/catalog.json` is the canonical rule source and `rules/engine.js` is the JavaScript scan engine. Do not hand-edit generated files:

- `scanner/rules.py`
- `extension/rules.js`
- the generated engine block in `skill-scan.html`

The Python engine is hand-maintained in `scanner/engine.py` and `scanner/detectors.py` and must behave like `rules/engine.js`.

To change rules:

```bash
python3 scripts/generate_rules.py
python3 scripts/generate_rules.py --check
python3 test_engine.py
node tests/check_rule_parity.js
node tests/benchmark.js --check
```

If expected detections change, update `corpus/corpus_index.json`. Add new attack and harmless examples to `tests/samples/dev.json`; leave `tests/samples/holdout.json` alone (see [ACCURACY.md](ACCURACY.md)).

## Verification checklist

Run before shipping changes:

```bash
python3 scripts/generate_rules.py --check
python3 test_engine.py
node tests/check_rule_parity.js
python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m scanner.cli corpus/malicious/01_prompt_injection_basic.md --json --exit-code
python3 -m scanner.cli corpus --min-severity HIGH --exit-code
node tests/benchmark.js --check
node tests/check_demo_site.js
node --check extension/content.js
node --check extension/popup.js
node --check extension/rules.js
node --check extension/scan.js
python3 scripts/build_extension.py
```

The browser tests need Playwright (`npm install --prefix tests && npx --prefix tests playwright install chromium`):

```bash
node tests/extension_dom_test.js
node tests/extension_e2e_test.js
```

The two CLI commands with `--exit-code` are expected to exit with code `2` when findings are present.

## Repository hygiene

CI status: [Blindspot CI](https://github.com/jclark2496/blindspot/actions/workflows/blindspot.yml).

- CI lives in [`.github/workflows/blindspot.yml`](../.github/workflows/blindspot.yml) and verifies generated rules, scanner tests, CLI features, JavaScript parity, the detection benchmark floors, the extension privacy/permission contract, the extension in headless Chromium, deterministic packaging, and the local composite GitHub Action.
- Security reporting guidance lives in [`SECURITY.md`](../SECURITY.md).
- Public issue templates separate bugs from rule coverage requests.
- Pull requests should use [`.github/pull_request_template.md`](../.github/pull_request_template.md) and include the relevant verification commands.
