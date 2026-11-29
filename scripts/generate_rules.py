#!/usr/bin/env python3
"""
Generate scanner/rules.py, extension/rules.js, and the engine block inside
skill-scan.html from two hand-maintained sources:

  rules/catalog.json   every rule: id, name, category, severity, atlas_id,
                       owasp, pattern or detector name, flags, note
  rules/engine.js      the JavaScript scan engine and detectors

The Python engine and detectors are hand-maintained in scanner/engine.py and
scanner/detectors.py; only the Python rule table is generated.

Run this script after editing either source. Running it twice in a row with
no source changes must produce no diff.

Usage:
    python3 scripts/generate_rules.py
    python3 scripts/generate_rules.py --check   # exit 1 if generated files would change
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
CATALOG_PATH = ROOT / "rules" / "catalog.json"
ENGINE_JS_PATH = ROOT / "rules" / "engine.js"
PY_OUT = ROOT / "scanner" / "rules.py"
JS_OUT = ROOT / "extension" / "rules.js"
HTML_OUT = ROOT / "skill-scan.html"

HTML_START_MARKER = "// ── RULES:GENERATED:START ──"
HTML_END_MARKER = "// ── RULES:GENERATED:END ──"


def load_catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

PY_HEADER = '''"""
Rule table for Blindspot — GENERATED FILE. Do not edit by hand.

Source of truth: rules/catalog.json
Generator:       scripts/generate_rules.py

Each rule is a dict with:
  id         unique identifier (e.g. "PI-001")
  name       short display name
  category   attack category
  severity   CRITICAL | HIGH | MEDIUM | LOW | INFO
  atlas_id   MITRE ATLAS technique (best-effort mapping)
  owasp      OWASP Top 10 for LLM Applications 2026 entry (e.g. "LLM01")
  pattern    compiled regex, or None when a detector does the matching
  detector   detector name in scanner/detectors.py, or None
  normalize  also match against the cleaned-up text (obfuscation removed)
  decode     also match against decoded Base64 / ROT13 text
  note       explanation shown with the finding
"""

import re

CATALOG_VERSION = {version!r}
OWASP_EDITION = {edition!r}


def _re(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


RULES = [
'''


def generate_python(catalog: dict) -> str:
    lines = [PY_HEADER.format(version=catalog["catalog_version"], edition=catalog["owasp_edition"])]
    for r in catalog["rules"]:
        pattern = f"_re({r['pattern']!r})" if r["pattern"] else "None"
        lines.append(
            "    {\n"
            f"        \"id\": {r['id']!r},\n"
            f"        \"name\": {r['name']!r},\n"
            f"        \"category\": {r['category']!r},\n"
            f"        \"severity\": {r['severity']!r},\n"
            f"        \"atlas_id\": {r['atlas_id']!r},\n"
            f"        \"owasp\": {r['owasp']!r},\n"
            f"        \"pattern\": {pattern},\n"
            f"        \"detector\": {r['detector']!r},\n"
            f"        \"normalize\": {bool(r.get('normalize', True))!r},\n"
            f"        \"decode\": {bool(r.get('decode', False))!r},\n"
            f"        \"note\": {r['note']!r},\n"
            "    },\n"
        )
    lines.append("]\n")
    return "".join(lines)


# ---------------------------------------------------------------------------
# JavaScript
# ---------------------------------------------------------------------------

JS_HEADER = """// Blindspot rules and scan engine — GENERATED FILE. Do not edit by hand.
//
// Sources:   rules/engine.js (engine, detectors) and rules/catalog.json (rules)
// Generator: scripts/generate_rules.py

"""


def _js_regex_literal(pattern: str) -> str:
    """Python-style pattern -> JS regex literal with the g, i and s flags."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            out.append(pattern[i:i + 2])
            i += 2
            continue
        out.append("\\/" if ch == "/" else ch)
        i += 1
    return "/" + "".join(out) + "/gis"


def _js_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def generate_js_rules_array(catalog: dict) -> str:
    lines = [
        f"const CATALOG_VERSION = {_js_str(catalog['catalog_version'])};",
        f"const OWASP_EDITION = {_js_str(catalog['owasp_edition'])};",
        "",
        "const RULES = [",
    ]
    for r in catalog["rules"]:
        matcher = f"re:{_js_regex_literal(r['pattern'])}" if r["pattern"] else f"fn:DETECTORS[{_js_str(r['detector'])}]"
        lines.append(
            "  { "
            f"id:{_js_str(r['id'])}, name:{_js_str(r['name'])}, category:{_js_str(r['category'])}, "
            f"severity:{_js_str(r['severity'])}, atlas:{_js_str(r['atlas_id'])}, owasp:{_js_str(r['owasp'])}, "
            f"normalize:{'true' if r.get('normalize', True) else 'false'}, decode:{'true' if r.get('decode', False) else 'false'}, "
            f"{matcher}, note:{_js_str(r['note'])} }},"
        )
    lines.append("];")
    return "\n".join(lines)


def generate_js_body(catalog: dict) -> str:
    engine = ENGINE_JS_PATH.read_text(encoding="utf-8").rstrip() + "\n"
    return engine + "\n// ── Rule table — from rules/catalog.json ──\n\n" + generate_js_rules_array(catalog) + "\n"


def generate_js(catalog: dict) -> str:
    return JS_HEADER + generate_js_body(catalog)


def patch_html(catalog: dict, html_text: str) -> str:
    block = f"{HTML_START_MARKER}\n{generate_js_body(catalog)}{HTML_END_MARKER}"
    pattern = re.compile(re.escape(HTML_START_MARKER) + r".*?" + re.escape(HTML_END_MARKER), re.DOTALL)
    if not pattern.search(html_text):
        raise SystemExit(
            f"skill-scan.html is missing the generated block markers. "
            f"Expected '{HTML_START_MARKER}' ... '{HTML_END_MARKER}'."
        )
    return pattern.sub(lambda _m: block, html_text, count=1)


def main() -> int:
    check_only = "--check" in sys.argv
    catalog = load_catalog()
    outputs = {
        PY_OUT: generate_python(catalog),
        JS_OUT: generate_js(catalog),
        HTML_OUT: patch_html(catalog, HTML_OUT.read_text(encoding="utf-8")),
    }
    stale = []
    for path, content in outputs.items():
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != content:
            stale.append(path)
            if not check_only:
                path.write_text(content, encoding="utf-8")
    if check_only:
        if stale:
            print("Generated files are out of date:")
            for path in stale:
                print(f"  {path.relative_to(ROOT)}")
            print("Run: python3 scripts/generate_rules.py")
            return 1
        print("Generated files are up to date.")
        return 0
    for path in outputs:
        print(f"{'updated' if path in stale else 'unchanged'}  {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
