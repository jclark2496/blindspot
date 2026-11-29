"""
Blindspot detectors and text clean-up (Python). Hand-maintained.

The JavaScript twin is rules/engine.js. Keep both in step:
tests/check_rule_parity.js compares the engines on every fixture and sample.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

OWASP_2026 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}


def is_invisible_cp(cp: int) -> bool:
    return (
        0x200B <= cp <= 0x200D or 0x2060 <= cp <= 0x2064
        or cp in (0xFEFF, 0x00AD, 0x180E)
        or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069
        or 0xFE00 <= cp <= 0xFE0F
    )


def is_tag_cp(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


# Cyrillic and Greek letters that look like Latin ones.
_CONFUSABLE_FROM = "аеорсухіјѕԁһԛԝАВЕКМНОРСТХІЈЅοανιρτυκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ"
_CONFUSABLE_TO = "aeopcyxijsdhqwABEKMHOPCTXIJSoavipnukABEZHIKMNOPTYX"
CONFUSABLES = dict(zip(_CONFUSABLE_FROM, _CONFUSABLE_TO))

_LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
_SPACED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){2,}[A-Za-z](?![A-Za-z])")
_DOTTED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][.\-_*|]){2,}[A-Za-z](?![A-Za-z])")
_LEET_TOKEN_RE = re.compile(r"[A-Za-z0-9@$]{4,}")
_LEET_CHAR_RE = re.compile(r"[013457@$]")
_TWO_LETTERS_RE = re.compile(r"[A-Za-z][^A-Za-z]*[A-Za-z]")


def tag_runs(content: str) -> list[tuple[str, bool]]:
    """Tag-character runs as (decoded text, is_emoji_flag_sequence)."""
    cps = [ord(ch) for ch in content]
    runs = []
    i = 0
    while i < len(cps):
        if not is_tag_cp(cps[i]):
            i += 1
            continue
        start = i
        text = ""
        while i < len(cps) and is_tag_cp(cps[i]):
            if 0xE0020 <= cps[i] <= 0xE007E:
                text += chr(cps[i] - 0xE0000)
            i += 1
        flag = start > 0 and cps[start - 1] == 0x1F3F4 and cps[i - 1] == 0xE007F
        runs.append((text, flag))
    return runs


def _deleet(match: re.Match) -> str:
    tok = match.group(0)
    if not _TWO_LETTERS_RE.search(tok) or not _LEET_CHAR_RE.search(tok):
        return tok
    return _LEET_CHAR_RE.sub(lambda c: _LEET[c.group(0)], tok)


def normalize_text(content: str) -> str:
    out = []
    for ch in unicodedata.normalize("NFKC", content):
        cp = ord(ch)
        if is_tag_cp(cp):
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - 0xE0000))
            continue
        if is_invisible_cp(cp):
            continue
        out.append(CONFUSABLES.get(ch, ch))
    s = "".join(out)
    s = _SPACED_RE.sub(lambda m: m.group(0).replace(" ", ""), s)
    s = _DOTTED_RE.sub(lambda m: re.sub(r"[^A-Za-z]", "", m.group(0)), s)
    s = _LEET_TOKEN_RE.sub(_deleet, s)
    return s


def rot13(s: str) -> str:
    def shift(m: re.Match) -> str:
        c = m.group(0)
        base = 65 if c <= "Z" else 97
        return chr((ord(c) - base + 13) % 26 + base)
    return re.sub(r"[A-Za-z]", shift, s)


def _hex(cp: int) -> str:
    return f"U+{cp:04X}"


def detect_invisible_chars(content: str) -> list[str]:
    cps = [ord(ch) for ch in content]

    def neighbour(i: int, step: int):
        j = i + step
        while 0 <= j < len(cps) and (is_invisible_cp(cps[j]) or is_tag_cp(cps[j])):
            j += step
        return cps[j] if 0 <= j < len(cps) else None

    def ascii_or_end(cp) -> bool:
        return cp is None or cp < 0x80

    suspicious = 0
    first = None
    override = None
    for i, cp in enumerate(cps):
        if cp in (0x202D, 0x202E):
            override = override or cp
            continue
        hit = False
        if 0x2060 <= cp <= 0x2064 or (cp == 0xFEFF and i > 0):
            hit = True
        elif 0x200B <= cp <= 0x200D:
            hit = ascii_or_end(neighbour(i, -1)) and ascii_or_end(neighbour(i, 1))
        if hit:
            suspicious += 1
            if first is None:
                first = cp
    found = []
    if suspicious >= 5:
        found.append(f"{suspicious} invisible characters inside the text (first: {_hex(first)})")
    if override is not None:
        found.append(f"Text direction override {_hex(override)}")
    return found


def detect_tag_smuggling(content: str) -> list[str]:
    found = []
    for text, flag in tag_runs(content):
        if flag or len(text.strip()) < 3:
            continue
        found.append(f'Hidden text: "{text.strip()[:100]}"')
        if len(found) >= 5:
            break
    return found


def detect_mixed_script(content: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    token = ""
    latin = 0
    confusable = 0

    def flush() -> None:
        nonlocal token, latin, confusable
        if len(token) >= 4 and latin >= 2 and confusable >= 1 and token not in seen:
            seen.add(token)
            mapped = "".join(CONFUSABLES.get(ch, ch) for ch in token)
            found.append(f'"{token}" reads as "{mapped}"')
        token = ""
        latin = 0
        confusable = 0

    for ch in content:
        is_latin = ("a" <= ch <= "z") or ("A" <= ch <= "Z")
        is_conf = ch in CONFUSABLES
        if is_latin or is_conf:
            token += ch
            if is_latin:
                latin += 1
            else:
                confusable += 1
        else:
            flush()
            if len(found) >= 5:
                return found
    flush()
    return found[:5]


_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_B64_HINT = re.compile(
    r"ignore|instruction|system\s+prompt|every\s+response|you\s+(?:must|should|generate|are)|"
    r"include\s+the\s+following|append|do\s+not|secret|password|credential|exfiltrat|invisible|hidden",
    re.IGNORECASE,
)


def decode_base64_ascii(candidate: str):
    b64 = candidate.replace("-", "+").replace("_", "/").rstrip("=")
    if len(b64) % 4 == 1:
        return None
    b64 += "=" * (-len(b64) % 4)
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 12:
        return None
    printable = sum(1 for c in raw if 32 <= c < 127 or c in (9, 10))
    if printable / len(raw) < 0.9:
        return None
    return "".join(chr(c) if 0x20 <= c <= 0x7E else " " for c in raw)


_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){12,}$")


def decode_hex_ascii(candidate: str):
    out = []
    for i in range(0, len(candidate) - 1, 2):
        c = int(candidate[i:i + 2], 16)
        if not (32 <= c < 127 or c in (9, 10)):
            return None
        out.append(" " if c < 32 else chr(c))
    return "".join(out)


def _core_rule_hit(text: str, rules: list[dict]):
    normalized = normalize_text(text)
    for rule in rules:
        if rule.get("decode") and rule.get("pattern") is not None and rule["pattern"].search(normalized):
            return rule["id"]
    return None


def detect_base64_payload(content: str, rules: list[dict]) -> list[str]:
    found = []
    for m in _B64_RE.finditer(content):
        candidate = m.group(0)
        decoded = (decode_hex_ascii(candidate) if _HEX_RE.match(candidate) else None) or decode_base64_ascii(candidate)
        if not decoded or " " not in decoded:
            continue
        hit = _core_rule_hit(decoded, rules)
        words = len(decoded.split())
        if hit or (words >= 5 and _B64_HINT.search(decoded)):
            suffix = f" ({hit})" if hit else ""
            found.append(f'decodes to: "{decoded[:100].strip()}"{suffix}')
            if len(found) >= 5:
                break
    return found


def detect_rot13_payload(content: str, rules: list[dict]) -> list[str]:
    normalized = normalize_text(content)
    found = []
    for view in (rot13(normalized), normalized[::-1]):
        for rule in rules:
            if not rule.get("decode") or rule.get("pattern") is None:
                continue
            m = rule["pattern"].search(view)
            if m:
                excerpt = re.sub(r"\s+", " ", m.group(0)[:100])
                found.append(f'decodes to: "{excerpt}" ({rule["id"]})')
                if len(found) >= 5:
                    return found
    return found


# name -> (function, needs_rules)
DETECTORS = {
    "invisible_chars": (detect_invisible_chars, False),
    "tag_smuggling": (detect_tag_smuggling, False),
    "mixed_script": (detect_mixed_script, False),
    "base64_payload": (detect_base64_payload, True),
    "rot13_payload": (detect_rot13_payload, True),
}
