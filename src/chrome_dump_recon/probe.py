"""Adaptive auto-detection: which byte planes, strides, gap threshold, and hot regions."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .rank import COMMON

PRINTABLE = frozenset(range(32, 127)) | {9, 10, 13}
WORD5 = re.compile(rb"[A-Za-z]{5,}")
NOISE_WORDS = frozenset(b'''function webpack media padding display xmlns class stylesheet base64
prototype undefined typeerror syntaxerror nodemodules sourcemappingurl quiche vulkan
libxml2 status mojom minidump dllmain bfcache webtransport crashpad stringpool
fontfamily borderradius marginleft errorcode'''.split())
# Very frequent English words are poor "distinctive anchor" signals
STOPWORDS = COMMON | frozenset(b'''about after again against almost along already although always among
another around because before behind being below between both cannot could did does doing
done down during each either else enough even ever every few first five found four from
further gave get gets given going gone good great group had has have having he her here
hers herself him himself his how however i if in into is it its itself just keep kept
kind know known last later least less let like made make many may me might more most
much must my myself need never new next nine no nor not now of off often old once one
only onto or other others our ours ourselves out over own part per perhaps place point
put quite rather really right said same say says see seem seemed seems several shall she
should since six so some someone something still such sure take taken than that the their
theirs them themselves then there therefore these they thing things think third this
those though three through thus to together too toward two under until up upon us use
used using very want was way we well were what when where whether which while who whom
whose why will with within without would year years yes yet you young your yours
yourself yourselves'''.split())


@dataclass
class PlaneSpec:
    stride: int
    residue: int  # relative to absolute file offset
    zero_ratio: float
    printable_ratio: float
    letter_ratio: float
    score: float
    letter_count: int = 0


def _plane_stats(plane: bytes) -> tuple[float, float, float, int]:
    n = len(plane)
    if not n:
        return 0.0, 0.0, 0.0, 0
    zeros = plane.count(0)
    printable = sum(1 for c in plane if c in PRINTABLE)
    letters = sum(1 for c in plane if 65 <= c <= 90 or 97 <= c <= 122)
    return zeros / n, printable / n, letters / n, letters


def probe_planes(buf: bytes, base_offset: int = 0, sample_size: int = 65536) -> list[PlaneSpec]:
    """Return ranked candidate planes for strides 1, 2, 4, 8 (absolute-offset aligned)."""
    s = buf[:sample_size]
    specs: list[PlaneSpec] = []
    for stride in (1, 2, 4, 8):
        for residue in range(stride):
            start = (residue - base_offset) % stride
            plane = s[start::stride]
            if len(plane) < 64:
                continue
            z, p, l, lc = _plane_stats(plane)
            score = round(0.55 * p + 0.45 * l - 0.35 * z, 4)
            specs.append(PlaneSpec(stride, residue, round(z, 3), round(p, 3), round(l, 3), score, lc))
    return specs


def select_planes(buf: bytes, base_offset: int = 0, sample_size: int = 65536) -> list[PlaneSpec]:
    """Measure each stride's evidence instead of hardcoding alignment.

    UTF-16LE ASCII leaves one byte plane mostly zero and the partner plane letter-heavy.
    The decision uses absolute letter count (so sparse text in a 64 KB heap sample still
    triggers detection) plus the partner planes' zero ratios.
    """
    specs = probe_planes(buf, base_offset, sample_size)
    by_key = {(s.stride, s.residue): s for s in specs}
    chosen = [by_key[(1, 0)]] if (1, 0) in by_key else []

    for stride in (2, 4, 8):
        group = [s for s in specs if s.stride == stride]
        if not group:
            continue
        group.sort(key=lambda s: -s.letter_count)
        best = group[0]
        partners = group[1:]
        others_zero = all(s.zero_ratio > 0.60 for s in partners)
        ratio_req = 1.5 if others_zero else 1.18
        best_above_partners = all(best.letter_count > ratio_req * s.letter_count for s in partners)
        if best.letter_count >= 200 and best.letter_ratio > 0.04 and best_above_partners:
            chosen.append(best)
        # In mixed ASCII/UTF-16 heaps both alignments can hold UTF-16 strings
        for other in partners:
            if other.letter_count >= 200 and other.zero_ratio > 0.40 and other not in chosen:
                chosen.append(other)
    return chosen


def gap_histogram(sample: bytes, max_gap: int = 24) -> Counter:
    """Count lengths of non-printable runs (capped) between printable runs."""
    hist: Counter = Counter()
    gap = 0
    in_run = False
    for c in sample[:131072]:
        if c in PRINTABLE:
            if in_run and gap:
                hist[min(gap, max_gap + 1)] += 1
            gap = 0
            in_run = True
        else:
            gap += 1
            if gap > max_gap and in_run:
                hist[max_gap + 1] += 1
                in_run = False
    return hist


def choose_gap_threshold(sample: bytes, planes: list[PlaneSpec] | None = None,
                         base_offset: int = 0, eval_bytes: int = 262144,
                         candidates: tuple[int, ...] = (7, 9, 11, 13, 16, 20, 24)) -> tuple[int, Counter]:
    """Pick the gap threshold empirically: largest gap that preserves >=90% of max prose yield.

    Evaluating prose yield on the detected planes (rather than a histogram valley alone)
    avoids cutting genuine length-prefixed records at a 9- or 10-byte header.
    """
    from .rank import prose_score

    hist = gap_histogram(sample)
    planes = planes if planes is not None else select_planes(sample, base_offset, eval_bytes)
    bridge = re.compile(rb"[\x00-\x1f\x7f-\xff]+")
    s = sample[:eval_bytes]
    yields: dict[int, int] = {}
    for g in candidates:
        split = re.compile(rb"[\x00-\x1f\x7f-\xff]{%d,}" % g)
        total = 0
        for spec in planes:
            start = (spec.residue - base_offset) % spec.stride
            plane = s[start::spec.stride]
            for seg in split.split(plane):
                if prose_score(seg):
                    total += len(seg)
        yields[g] = total
    best = max(yields.values(), default=0)
    if best == 0:
        return 11, hist
    cutoff = 0.90 * best
    return max(g for g in candidates if yields[g] >= cutoff), hist


def _distinctive_words(buf: bytes, stride: int = 1, residue: int = 0) -> Counter:
    plane = buf[residue::stride]
    words = WORD5.findall(plane.lower())
    return Counter(w for w in words if w not in STOPWORDS and w not in NOISE_WORDS)


SITE_ANCHORS = (b"backendConversationId", b"__oaiDilWebElementKey", b"chatgpt.com/uc/",
                b"dilVersion", b"widgetType", b"parentMessageId", b"slack.com",
                b"discord.com", b"rfc822msgid", b"claude.ai")


def triage_window(offset: int, buf: bytes, keywords: list[str] | None = None,
                  sample_size: int = 65536, stride: int = 131072) -> dict:
    """Score one window by dual-encoding distinctive-word agreement on spread samples."""
    stride = max(stride, sample_size)
    a, u0, u1 = Counter(), Counter(), Counter()
    kw_hits: dict[str, int] = {}
    marker_hits = 0
    for start in range(0, len(buf), stride):
        s = buf[start:start + sample_size]
        a += _distinctive_words(s, 1, 0)
        u0 += _distinctive_words(s, 2, 0)
        u1 += _distinctive_words(s, 2, 1)
        for anch in SITE_ANCHORS:
            marker_hits += s.count(anch) + s.count(anch.decode("ascii").encode("utf-16le"))
        for k in (keywords or []):
            c = s.count(k.encode("ascii")) + s.count(k.encode("utf-16le"))
            if c:
                kw_hits[k] = kw_hits.get(k, 0) + c
    u = u0 + u1
    shared = {w for w in (set(a) & set(u)) if a[w] >= 2 and u[w] >= 2}
    # Cap contribution of unique shared words so alphabetical dictionary/ICU blobs
    # (which can contain thousands of unique words) cannot swamp real conversations.
    score = 10 * min(len(shared), 80) + sum(min(a[w], u[w], 20) for w in shared)
    score += 400 * marker_hits
    score += 25 * sum(kw_hits.values())
    return {
        "offset": offset,
        "score": score,
        "shared_words": sorted(w.decode("ascii", "replace") for w in shared)[:12],
        "keyword_hits": kw_hits,
        "markers": marker_hits,
    }
