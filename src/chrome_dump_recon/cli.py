"""Command-line entry point for chrome-dump-recon."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .adapters import clean_markdown, detect_site, format_transcript
from .cluster import cluster_segments, consensus_vote, merge_overlapping
from .ingest import DumpInfo, iter_regions, read_memory_ranges
from .objects import find_compressed, harvest_json, nested_json_objects
from .probe import choose_gap_threshold, gap_histogram, select_planes, triage_window
from .rank import prose_score
from .redact import redact
from .scan import Segment, scan_chunk

MB = 1024 * 1024


def trim_tail(text: str, window: int = 160) -> str:
    """Cut trailing binary junk after the last prose-like window, on a sentence boundary."""
    n = len(text)
    if n < window * 2:
        return text
    last = 0
    for i in range(max(0, n - 2000), n - window + 1, 16):
        if prose_score(text[i:i + window], min_len=100, min_words=6):
            last = i + window
    if not last or last >= n - 8:
        return text
    cut = max(text.rfind(p, 0, last) for p in (".", "!", "?", "**")) + 1
    if cut > last - 300:
        return text[:cut].rstrip()
    return text[:last].rstrip()


def log(msg: str, verbose: bool = True):
    if verbose:
        print(msg, flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="chrome-dump-recon",
        description="Autonomously reconstruct readable text from a Chrome/Chromium memory dump.",
    )
    ap.add_argument("dump", help="Path to .dmp / minidump / raw memory dump")
    ap.add_argument("--out", default="recon_out", help="Output directory")
    ap.add_argument("--keywords", nargs="*", default=[],
                    help="Optional anchor keywords (auto-discovery is used if omitted)")
    ap.add_argument("--region", nargs=2, type=int, metavar=("START_MB", "END_MB"),
                    help="Restrict scanning to a file-offset range in megabytes")
    ap.add_argument("--full", action="store_true",
                    help="Scan all heap ranges instead of only auto-detected hot windows")
    ap.add_argument("--survey-only", action="store_true", help="Only report hot regions and exit")
    ap.add_argument("--top-windows", type=int, default=48, help="Number of hot 1 MB windows to scan")
    ap.add_argument("--max-passages", type=int, default=80, help="Max reconstructed passages to output")
    ap.add_argument("--no-redact", action="store_true",
                    help="Disable credential/PII redaction (only for trusted local use)")
    ap.add_argument("-q", "--quiet", action="store_true")
    return ap.parse_args(argv)


def load_windows(path: str, info: DumpInfo, region: tuple[int, int] | None):
    lo = region[0] * MB if region else 0
    hi = region[1] * MB if region else info.file_size
    for off, buf, r in iter_regions(path, info.ranges):
        if off + len(buf) < lo or off >= hi:
            continue
        if region:
            s = max(0, lo - off)
            e = min(len(buf), hi - off)
            yield off + s, buf[s:e], r
        else:
            yield off, buf, r


def run(args: argparse.Namespace) -> dict:
    t0 = time.time()
    verbose = not args.quiet
    os.makedirs(args.out, exist_ok=True)
    info = read_memory_ranges(args.dump)
    heap_bytes = sum(r.size for r in info.ranges if r.kind != "module")
    log(f"== Ingest ==\n  {info.path}  {info.file_size / MB:.1f} MB  "
        f"minidump={info.is_minidump}  ranges={len(info.ranges)}  "
        f"modules={len(info.modules)}  heap={heap_bytes / MB:.1f} MB", verbose)

    # 1. Autonomous triage
    log("== Triage (dual-encoding distinctive-word score) ==", verbose)
    scored = []
    nwin = 0
    for off, buf, r in load_windows(args.dump, info, args.region):
        nwin += 1
        res = triage_window(off, buf, args.keywords)
        res["kind"] = r.kind
        scored.append(res)
        if nwin % 200 == 0:
            log(f"  ... {nwin} windows", verbose)
    scored.sort(key=lambda x: -x["score"])
    log(f"  scanned {nwin} windows in {time.time()-t0:.1f}s", verbose)
    for w in scored[:8]:
        log(f"    @{w['offset']/MB:.1f}MB score={w['score']} words={w['shared_words'][:6]} "
            f"kw={w['keyword_hits']}", verbose)
    if args.survey_only:
        return {"windows": scored[:50]}

    # 2. Adaptive plane + gap probe on the hottest window
    hot = scored[:args.top_windows]
    if args.full:
        hot = [{"offset": o, "score": 0} for o, _, _ in load_windows(args.dump, info, args.region)]
    if not hot:
        log("No candidate windows found.", verbose)
        return {}

    with open(args.dump, "rb") as f:
        f.seek(hot[0]["offset"])
        sample = f.read(MB)
    planes = select_planes(sample, hot[0]["offset"], sample_size=min(262144, len(sample)))
    gap_threshold, hist = choose_gap_threshold(sample, planes, hot[0]["offset"])
    log("== Adaptive probe ==", verbose)
    log(f"  planes={[(p.stride, p.residue, p.letter_ratio) for p in planes]}  gap_threshold={gap_threshold}", verbose)
    log(f"  gap histogram (1..14)={[hist[i] for i in range(1, 15)]}", verbose)

    # 3. Gap-bridged scan + structured object harvest on hot windows
    log(f"== Extracting from {len(hot)} windows ==", verbose)
    segments: list[Segment] = []
    objects: list[tuple[int, dict]] = []
    seen_obj_offsets: set[int] = set()
    compressed_found = 0
    for n, w in enumerate(hot, 1):
        off = w["offset"]
        with open(args.dump, "rb") as f:
            f.seek(off)
            buf = f.read(MB)
        if not buf:
            continue
        segments.extend(scan_chunk(buf, off, planes, gap_threshold))
        for enc in ("utf-8", "utf-16le"):
            for o, obj in harvest_json(buf, off, enc, max_attempts=2500):
                if o not in seen_obj_offsets and isinstance(obj, dict):
                    seen_obj_offsets.add(o)
                    objects.append((o, obj))
                    for nested in nested_json_objects(obj):
                        objects.append((o, nested))
        for coff, kind, dec in find_compressed(buf, off):
            compressed_found += 1
            for _, obj in harvest_json(dec, coff, "utf-8", max_attempts=500):
                if isinstance(obj, dict):
                    if coff not in seen_obj_offsets:
                        seen_obj_offsets.add(coff)
                        objects.append((coff, obj))
                    for nested in nested_json_objects(obj):
                        objects.append((coff, nested))
        if n % 10 == 0:
            log(f"  ... {n}/{len(hot)} windows, {len(segments)} segments, {len(objects)} objects", verbose)

    log(f"  segments={len(segments)}  json_objects={len(objects)}  compressed={compressed_found}", verbose)

    # Write raw bridged segments for manual investigation
    with open(os.path.join(args.out, "bridged_prose.tsv"), "w", encoding="utf-8") as f:
        for s in segments:
            f.write(f"{s.offset}\t{s.plane}\t{s.score}\t{len(s.text)}\t{s.text.replace(chr(10), '\\n')}\n")

    # 4. Cluster overlapping copies + consensus vote
    log("== Clustering and consensus voting ==", verbose)
    groups = cluster_segments(segments)
    passages = []
    for g in groups:
        texts = [s.text for s in g]
        merged = merge_overlapping(texts)
        for text in merged:
            if len(text) < 100:
                continue
            variants = [t for t in texts if t[:60].lower() in text.lower() or text[:60].lower() in t.lower()]
            consensus, conf = consensus_vote(variants if len(variants) >= 2 else [text])
            if len(consensus) < 100:
                continue
            passages.append({
                "offset": min(s.offset for s in g),
                "score": max(s.score for s in g),
                "confidence": conf,
                "copies": len(variants),
                "text": consensus,
            })
    # Deduplicate identical or near-identical consensus results
    uniq: dict[str, dict] = {}
    for p in sorted(passages, key=lambda p: -(len(p["text"]) * p["confidence"])):
        key = p["text"][:120].lower()
        if key not in uniq:
            text = trim_tail(p["text"])
            if len(text) >= 100:
                uniq[key] = {**p, "text": text}
    passages = list(uniq.values())[:args.max_passages]
    log(f"  passages={len(passages)}  longest={max((len(p['text']) for p in passages), default=0)} chars", verbose)

    # 5. Site detection + transcript formatting
    corpus = "\n".join(p["text"][:4000] for p in passages[:20])
    site = detect_site(corpus, objects)
    log(f"  detected site={site}", verbose)
    transcript = format_transcript(site, objects, passages)

    # 6. Redaction + outputs
    redaction_counts: dict[str, int] = {}
    if not args.no_redact:
        transcript, c1 = redact(transcript)
        for p in passages:
            p["text"], c2 = redact(p["text"])
            for k, v in c2.items():
                redaction_counts[k] = redaction_counts.get(k, 0) + v
        for k, v in c1.items():
            redaction_counts[k] = redaction_counts.get(k, 0) + v
        log(f"  redacted: {redaction_counts}", verbose)

    with open(os.path.join(args.out, "transcript.md"), "w", encoding="utf-8") as f:
        f.write(transcript)
    with open(os.path.join(args.out, "passages.jsonl"), "w", encoding="utf-8") as f:
        for p in passages:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")

    jdir = os.path.join(args.out, "json_hits")
    os.makedirs(jdir, exist_ok=True)
    def obj_priority(pair):
        _, o = pair
        s = str(o.keys())
        bonus = 2 if any(k in s for k in ("messages", "content", "backendConversationId")) else 0
        bonus += 1 if sum(1 for k in o if k.isdigit()) >= 3 else 0
        return bonus * 100000 + len(json.dumps(o))
    for i, (off, obj) in enumerate(sorted(objects, key=obj_priority, reverse=True)[:500]):
        with open(os.path.join(jdir, f"{i:03d}_{off}.json"), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)

    report = {
        "dump": args.dump,
        "file_size": info.file_size,
        "is_minidump": info.is_minidump,
        "ranges": len(info.ranges),
        "heap_bytes": heap_bytes,
        "hot_windows": hot,
        "planes": [(p.stride, p.residue, p.zero_ratio, p.printable_ratio) for p in planes],
        "gap_threshold": gap_threshold,
        "gap_histogram": {str(k): v for k, v in sorted(hist.items())},
        "segments": len(segments),
        "json_objects": len(objects),
        "compressed_streams": compressed_found,
        "passages": len(passages),
        "site": site,
        "redacted": redaction_counts,
        "elapsed_sec": round(time.time() - t0, 1),
    }
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1)
    log(f"== Done in {report['elapsed_sec']}s -> {args.out}", verbose)
    return report


def main(argv: list[str] | None = None):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        run(parse_args(argv))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        raise SystemExit(130)


if __name__ == "__main__":
    main()
