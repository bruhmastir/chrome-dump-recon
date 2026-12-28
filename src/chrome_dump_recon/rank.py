"""Language-quality scoring: separate human/tab prose from browser runtime noise."""
from __future__ import annotations

import re

COMMON = frozenset(b'''the and of to in is for you your with that it from on as be by are or
this have not will can would should which but they we what when how if at all an so do
its been more most only other some such than then there these was were who why into about
out up just also any may might must because while each same another own after before
between through during without within every both few many much very well even still back
down over under again further once here could rather might shall enough'''.split())

CODE_NOISE = (
    b"function(", b"=>", b"const ", b"var ", b"webpack", b"@media",
    b"padding:", b"display:", b"xmlns", b"class=", b"stylesheet", b"base64,",
    b"prototype", b"font-family", b"border-radius", b"margin-left", b"STATUS_",
    b"libxml2", b"quiche", b"Vulkan", b"SELECT ", b"CREATE TABLE", b"oserror",
    b"0x%", b"@@", b"undefined", b"TypeError", b"SyntaxError", b"node_modules",
    b"sourceMappingURL", b"Crashpad", b"StringPool", b"BFCache", b"WebTransport",
    b"mojom", b"BEGIN:VCARD", b"minidump", b"DllMain",
)

WORD = re.compile(rb"[a-z]+")


def prose_score(text: str | bytes, min_len: int = 60, min_words: int = 8) -> int:
    """Return a common-word density score, or 0 if the text does not look like prose."""
    b = text.encode("utf-8", "replace") if isinstance(text, str) else text
    if len(b) < min_len:
        return 0
    low = b.lower()
    if any(bad in low for bad in CODE_NOISE):
        return 0
    words = WORD.findall(low)
    if len(words) < min_words:
        return 0
    common = sum(1 for w in words if w in COMMON)
    letters = sum(1 for c in b if 65 <= c <= 90 or 97 <= c <= 122)
    if letters / len(b) < 0.60:
        return 0
    if common < 3 or common / len(words) < 0.10:
        return 0
    singles = sum(1 for w in words if len(w) == 1)
    if singles / len(words) > 0.12:
        return 0
    return common


def is_prose(text: str | bytes) -> bool:
    return prose_score(text) > 0
