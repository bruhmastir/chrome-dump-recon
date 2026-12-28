"""Default-on safety pass: scrub credentials and PII before writing reconstructed text."""
from __future__ import annotations

import re

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("api_key", re.compile(r"\b(?:sk-ant-|sk-proj-|sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AIza|xox[baprs]-)[A-Za-z0-9_\-]{16,}")),
    ("secret_field", re.compile(r"(?i)\b(authorization|cookie|set-cookie|session|api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret)\b\s*[:=]\s*[\"']?[^\s\"';,]{8,}")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]


def redact(text: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    for name, pat in PATTERNS:
        def repl(m, name=name):
            counts[name] = counts.get(name, 0) + 1
            if name in ("secret_field",):
                return f"{m.group(1)}=[REDACTED]"
            return f"[{name.upper()}_REDACTED]"
        text = pat.sub(repl, text)
    return text, counts
