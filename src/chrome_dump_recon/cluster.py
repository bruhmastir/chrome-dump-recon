"""Deduplicate heap copies, merge overlapping fragments, and vote for consensus text."""
from __future__ import annotations

import re
from collections import Counter, defaultdict

WORD = re.compile(r"[a-z]+")


def shingles(text: str, n: int = 8, step: int = 2) -> set[tuple[str, ...]]:
    w = WORD.findall(text.lower())
    return {tuple(w[i:i + n]) for i in range(0, max(0, len(w) - n + 1), step)}


def cluster_segments(segments: list, n: int = 8, max_shingle_freq: int = 200) -> list[list]:
    """Union-find clustering of segments sharing rare word-shingles."""
    if not segments:
        return []
    parent = list(range(len(segments)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    index: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for i, seg in enumerate(segments):
        for sh in shingles(seg.text, n):
            index[sh].append(i)
    for ids in index.values():
        if 1 < len(ids) <= max_shingle_freq:
            for j in ids[1:]:
                union(ids[0], j)
    groups: dict[int, list] = defaultdict(list)
    for i, seg in enumerate(segments):
        groups[find(i)].append(seg)
    return list(groups.values())


def suffix_prefix_overlap(a: str, b: str, min_overlap: int = 40) -> int:
    """Max k >= min_overlap such that a[-k:] == b[:k], or 0."""
    if min_overlap > min(len(a), len(b)):
        return 0
    probe = b[:min_overlap]
    start = 0
    while True:
        j = a.find(probe, start)
        if j < 0:
            return 0
        k = len(a) - j
        if k <= len(b) and a[j:] == b[:k]:
            return k
        start = j + 1


def merge_overlapping(texts: list[str], min_overlap: int = 40) -> list[str]:
    """Greedily merge fragments by containment or suffix/prefix overlap."""
    superstrings: list[str] = []
    for t in sorted(texts, key=len, reverse=True):
        if not t.strip():
            continue
        merged = False
        for i, s in enumerate(superstrings):
            if t in s:
                merged = True
                break
            if s in t:
                superstrings[i] = t
                merged = True
                break
            floor = max(8, min(min_overlap, len(s) // 3, len(t) // 3))
            k = suffix_prefix_overlap(s, t, floor)
            if k:
                superstrings[i] = s + t[k:]
                merged = True
                break
            k = suffix_prefix_overlap(t, s, floor)
            if k:
                superstrings[i] = t + s[k:]
                merged = True
                break
        if not merged:
            superstrings.append(t)
    return superstrings


def _align_offset(ref: str, frag: str, min_overlap: int = 40) -> int:
    """Return index in ref where frag begins, or -1 if no strong alignment."""
    if frag in ref:
        return ref.find(frag)
    probe = frag[:min_overlap]
    if len(probe) < min_overlap:
        return -1
    start = 0
    while True:
        idx = ref.find(probe, start)
        if idx < 0:
            break
        if (len(frag) <= len(ref) - idx and ref[idx:idx + len(frag)] == frag) or \
           ref[idx:] == frag[:len(ref) - idx]:
            return idx
        start = idx + 1
    return -1


def consensus_vote(variants: list[str], max_variants: int = 80,
                   min_overlap: int = 40) -> tuple[str, float]:
    """Vote per character across heap copies to repair single-copy damage.

    Returns (consensus_text, mean_confidence in 0..1).
    """
    if not variants:
        return "", 0.0
    uniq = sorted(set(variants), key=len, reverse=True)
    if len(uniq) == 1:
        return uniq[0], 1.0
    ref = uniq[0]
    votes: list[Counter] = [Counter() for _ in range(len(ref))]
    used = 0
    for frag in uniq[1:]:
        if used >= max_variants:
            break
        idx = _align_offset(ref, frag, min_overlap)
        if idx < 0:
            continue
        used += 1
        for j, ch in enumerate(frag):
            p = idx + j
            if 0 <= p < len(ref):
                votes[p][ch] += 1

    chars = []
    confs = []
    for p, ch in enumerate(ref):
        c = votes[p]
        if c:
            best_ch, best_n = c.most_common(1)[0]
            if best_n >= 2 and best_ch != ch:
                chars.append(best_ch)
                confs.append(best_n / (best_n + c[ch] + 1))
            else:
                chars.append(ch)
                confs.append(max(c[ch], best_n) / (used + 1))
        else:
            chars.append(ch)
            confs.append(1.0 / (used + 1))
    return "".join(chars), round(sum(confs) / max(1, len(confs)), 3)
