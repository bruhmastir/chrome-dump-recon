"""Structured object harvesting: JSON, HTML, URL/form encoding, compressed streams."""
from __future__ import annotations

import gzip
import html as htmlmod
import json
import re
import zlib
from typing import Any, Iterator
from urllib.parse import unquote_plus

TEXT_KEYS = frozenset({
    "content", "text", "body", "message", "prompt", "title", "value",
    "html", "snippet", "label", "description", "caption", "summary",
    "parts", "query", "answer", "response", "user", "assistant",
})


def balanced_json_end(s: str) -> int:
    """Return end index of the first balanced {...} starting at s[0], or -1."""
    depth, instr, esc = 0, False, False
    for i, ch in enumerate(s):
        if instr:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                instr = False
        else:
            if ch == '"':
                instr = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
    return -1


def harvest_json(data: bytes, base_offset: int = 0, encoding: str = "utf-8",
                 max_attempts: int = 4000, max_json_chars: int = 500000) -> Iterator[tuple[int, Any]]:
    """Find and parse complete JSON objects starting at '{\"' in a byte buffer."""
    anchor = '{"'.encode(encoding)
    positions = []
    pos = 0
    while True:
        i = data.find(anchor, pos)
        if i < 0:
            break
        positions.append(i)
        pos = i + 1
        if len(positions) > max_attempts * 4:
            break
    if len(positions) > max_attempts:
        # sample evenly across the buffer instead of biasing to one end
        step = len(positions) / max_attempts
        positions = [positions[int(k * step)] for k in range(max_attempts)]

    for rel in positions:
        txt = data[rel:rel + max_json_chars * (2 if encoding != "utf-8" else 1)]
        try:
            s = txt.decode(encoding, errors="replace")
        except LookupError:
            return
        end = balanced_json_end(s)
        if end < 0 or end > max_json_chars:
            continue
        try:
            obj = json.loads(s[:end])
        except (ValueError, RecursionError):
            continue
        yield base_offset + rel, obj


def collect_text_fields(obj: Any) -> list[str]:
    """Recursively pull human-readable strings out of a parsed JSON object."""
    out: list[str] = []
    if isinstance(obj, str):
        if len(obj) >= 20:
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            out.extend(collect_text_fields(item))
    elif isinstance(obj, dict):
        keys = set(obj.keys())
        digit_keys = [k for k in keys if isinstance(k, str) and k.isdigit()]
        if len(digit_keys) >= 3:
            # numbered segment map, e.g. ChatGPT DIL responses {"0": "...", "1": "..."}
            n = max(int(k) for k in digit_keys) + 1
            ordered = [obj[str(i)] for i in range(n) if str(i) in obj]
            joined = "\n".join(str(x) for x in ordered if isinstance(x, (str, list, int, float)) or x is None)
            if len(joined) >= 60:
                out.append(joined)
        for k, v in obj.items():
            if k.isdigit():
                continue
            if isinstance(k, str) and (k.lower() in TEXT_KEYS or k.isdigit()):
                if isinstance(v, (str, list, dict)):
                    out.extend(collect_text_fields(v))
    return out


def nested_json_objects(obj: Any, depth: int = 0) -> Iterator[dict]:
    """Yield dicts hidden inside stringified JSON fields (e.g. 'conversationState')."""
    if depth > 2 or isinstance(obj, (str, int, float, bool)) or obj is None:
        return
    items = obj.values() if isinstance(obj, dict) else obj if isinstance(obj, list) else ()
    for v in items:
        if isinstance(v, str) and v.lstrip().startswith('{"'):
            try:
                parsed = json.loads(v)
            except (ValueError, RecursionError):
                continue
            if isinstance(parsed, dict):
                yield parsed
                yield from nested_json_objects(parsed, depth + 1)
        elif isinstance(v, (dict, list)):
            yield from nested_json_objects(v, depth + 1)


def html_to_text(s: str) -> str:
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", htmlmod.unescape(s)).strip()


def decode_form(s: str) -> str:
    """Decode x-www-form-urlencoded text (e.g. 'Hello+world%2C+how+are+you')."""
    if "%" not in s and "+" not in s:
        return s
    return unquote_plus(s)


COMPRESSED_MAGICS = (
    (b"\x1f\x8b", "gzip"),
    (b"\x78\x01", "zlib"),
    (b"\x78\x9c", "zlib"),
    (b"\x78\xda", "zlib"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
)


def find_compressed(data: bytes, base_offset: int = 0, max_out: int = 2 * 1024 * 1024) -> Iterator[tuple[int, str, bytes]]:
    """Locate and decompress gzip/zlib/zstd streams embedded in a buffer."""
    for magic, kind in COMPRESSED_MAGICS:
        pos = 0
        while True:
            i = data.find(magic, pos)
            if i < 0:
                break
            pos = i + 1
            try:
                if kind == "gzip":
                    dec = gzip.decompress(data[i:i + max_out])
                elif kind == "zlib":
                    dec = zlib.decompress(data[i:i + max_out])
                else:
                    continue  # zstd requires optional dependency; handled by plugin
                if len(dec) > 40:
                    yield base_offset + i, kind, dec
            except (OSError, zlib.error, EOFError):
                continue
