"""Gap-bridged string extraction with adaptive plane selection and Unicode preservation."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .probe import PlaneSpec
from .rank import prose_score

SENTINEL = ord("~")  # printable placeholder; positions are restored from a side map
UTF8_SEQ = re.compile(rb"(?:\xc2[\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{1,2}|[\xf0-\xf4][\x80-\xbf]{3})")
# Candidate UTF-16LE low bytes for Latin-1 punctuation (£, €, ©) and General Punctuation
# (en/em dash, curly quotes, arrows): high byte is 0x00 or 0x20 respectively.
U16_CANDIDATE = re.compile(rb"[\xa0-\xbf\x10-\x1f\x80-\x9f]")


@dataclass
class Segment:
    offset: int          # absolute file offset
    plane: str           # "a", "p0", "p1", ...
    score: int
    text: str
    confidence: int = 1  # number of agreeing copies (filled by cluster stage)


def _normalize_plane(buf: bytes, spec: PlaneSpec, base_offset: int) -> tuple[bytes, dict[int, str]]:
    """Replace valid multibyte Unicode sequences with a 1-byte printable sentinel.

    Returns (normalized_bytes, {index_in_normalized: unicode_char}). Length is preserved
    1:1 with the sliced plane so offsets stay exact.
    """
    start = (spec.residue - base_offset) % spec.stride
    plane = buf[start::spec.stride]
    repl: dict[int, str] = {}

    if spec.stride == 1:
        out = bytearray(plane)
        for m in UTF8_SEQ.finditer(plane):
            try:
                ch = m.group().decode("utf-8")
            except UnicodeDecodeError:
                continue
            if ch.isprintable():
                out[m.start()] = SENTINEL
                repl[m.start()] = ch
        return bytes(out), repl

    if spec.stride == 2:
        # Sample gate: only attempt Unicode restoration when such glyphs are actually frequent.
        if sum(1 for m in U16_CANDIDATE.finditer(plane)
               if start + m.start() * 2 + 1 < len(buf)
               and buf[start + m.start() * 2 + 1] in (0, 0x20)) < 40:
            return plane, repl
        out = bytearray(plane)
        for m in U16_CANDIDATE.finditer(plane):
            hi_pos = start + m.start() * 2 + 1
            if hi_pos >= len(buf) or buf[hi_pos] not in (0, 0x20):
                continue
            ch = chr((buf[hi_pos] << 8) | m.group()[0])
            if ch.isprintable():
                out[m.start()] = SENTINEL
                repl[m.start()] = ch
        return bytes(out), repl

    return plane, repl


NONPRINT = re.compile(rb"[\x00-\x1f\x7f-\xff]+")


def _bridge_with_map(seg: bytes) -> tuple[bytes, list[int]]:
    """Bridge non-printable runs with one space; return (bridged, orig_idx -> out_idx)."""
    out = bytearray()
    posmap = [0] * len(seg)
    i = 0
    for m in NONPRINT.finditer(seg):
        n = m.start() - i
        if n:
            posmap[i:m.start()] = range(len(out), len(out) + n)
            out.extend(seg[i:m.start()])
        posmap[m.start()] = len(out)
        out.append(32)
        i = m.end()
    n = len(seg) - i
    if n:
        posmap[i:] = range(len(out), len(out) + n)
        out.extend(seg[i:])
    return bytes(out), posmap


def _restore(text: str, repl: dict[int, str], seg_start: int, posmap: list[int]) -> str:
    if not repl:
        return text
    chars = list(text)
    lo, hi = seg_start, seg_start + len(posmap)
    for idx, ch in repl.items():
        if lo <= idx < hi:
            p = posmap[idx - seg_start]
            if p < len(chars) and chars[p] == "~":
                chars[p] = ch
    return "".join(chars)


def scan_plane(buf: bytes, base_offset: int, spec: PlaneSpec, gap_threshold: int,
               min_len: int = 60) -> list[Segment]:
    """Extract bridge-joined prose segments from one byte plane."""
    split = re.compile(rb"[\x00-\x1f\x7f-\xff]{%d,}" % gap_threshold)
    plane, repl = _normalize_plane(buf, spec, base_offset)
    plane_base = base_offset + ((spec.residue - base_offset) % spec.stride)
    tag = "a" if spec.stride == 1 else f"p{spec.residue}"
    out: list[Segment] = []

    def emit(seg: bytes, pos: int):
        sc = prose_score(seg, min_len=min_len)
        if sc:
            joined, idxmap = _bridge_with_map(seg)
            txt = _restore(joined.decode("ascii", "replace"), repl, pos, idxmap)
            out.append(Segment(plane_base + pos * spec.stride, tag, sc, txt))

    pos = 0
    for m in split.finditer(plane):
        seg = plane[pos:m.start()]
        emit(seg, pos)
        pos = m.end()
    emit(plane[pos:], pos)
    return out


def scan_chunk(buf: bytes, base_offset: int, planes: list[PlaneSpec],
               gap_threshold: int, min_len: int = 60) -> list[Segment]:
    out: list[Segment] = []
    for spec in planes:
        out.extend(scan_plane(buf, base_offset, spec, gap_threshold, min_len))
    return out
