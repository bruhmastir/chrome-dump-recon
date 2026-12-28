import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "fixtures"))

from chrome_dump_recon.adapters import clean_markdown, detect_site, format_transcript
from chrome_dump_recon.cluster import consensus_vote, merge_overlapping, cluster_segments
from chrome_dump_recon.cli import parse_args, run
from chrome_dump_recon.ingest import read_memory_ranges
from chrome_dump_recon.objects import collect_text_fields, harvest_json, html_to_text
from chrome_dump_recon.probe import choose_gap_threshold, select_planes, triage_window
from chrome_dump_recon.rank import prose_score
from chrome_dump_recon.redact import redact
from chrome_dump_recon.scan import Segment, scan_chunk
from generate import ASSISTANT1, USER1, generate


def make_minidump(path: Path, payload: bytes) -> None:
    """Build a minimal but valid Windows minidump with one memory range."""
    header_size = 32
    dir_rva = header_size
    nstreams = 1
    dir_size = nstreams * 12
    memlist_rva = dir_rva + dir_size
    data_rva = memlist_rva + 4 + 16
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIIIQ", 0x504D444D, 0xA793, 0, nstreams, dir_rva, 0, 0, 0))
        f.write(struct.pack("<III", 5, 4 + 16, memlist_rva))  # MemoryList stream
        f.write(struct.pack("<I", 1))
        f.write(struct.pack("<QII", 0x10000000, len(payload), data_rva))
        f.write(payload)


def test_ingest_minidump_and_raw(tmp_path):
    payload = b"hello world" * 10
    p = tmp_path / "test.dmp"
    make_minidump(p, payload)
    info = read_memory_ranges(str(p))
    assert info.is_minidump
    assert len(info.ranges) == 1
    assert info.ranges[0].file_offset == 32 + 12 + 20
    assert info.ranges[0].size == len(payload)

    raw = tmp_path / "raw.bin"
    raw.write_bytes(payload)
    info2 = read_memory_ranges(str(raw))
    assert not info2.is_minidump
    assert len(info2.ranges) == 1


def test_probe_selects_utf16_and_ascii_odd_alignment():
    buf = bytearray(65536)
    text = ("The pilot reviewed the dispatcher constraints and verified the " * 40).encode("utf-16le")
    off = 1  # deliberately odd
    buf[off:off + len(text)] = text
    ascii_start = 16000
    plain = (USER1 + " " + USER1).encode("utf-8")
    buf[ascii_start:ascii_start + len(plain)] = plain
    planes = select_planes(bytes(buf), 0)
    strides = {(p.stride, p.residue) for p in planes}
    assert (1, 0) in strides
    assert (2, 1) in strides


def test_gap_threshold_detects_header_spike():
    sample = (b"alpha bravo charlie delta echo foxtrot" + b"\x04\x00\x00\x00" * 1) * 60
    sample += b"\x00" * 40 * 10
    gap, hist = choose_gap_threshold(sample)
    assert 9 <= gap <= 14


def test_rank_rejects_noise_accepts_prose():
    assert prose_score(USER1) > 0
    assert prose_score("function(e,t){webpack; @media screen { padding: 0; } }" * 4) == 0


def test_scan_bridges_and_recovers_utf16(tmp_path):
    p = tmp_path / "synth.bin"
    generate(str(p))
    data = p.read_bytes()
    planes = select_planes(data, 0, sample_size=len(data))
    segs = scan_chunk(data, 0, planes, 11)
    all_text = "\n".join(s.text for s in segs)
    assert "ground-time recovery must never make an aircraft available" in all_text
    assert "£5/month" in all_text or "5/month" in all_text


def test_objects_json_and_html():
    payload = ('{"0":"Your clarifications change my assessment in several important ways.",'
               '"1":"The dispatcher should validate the request and return an explicit result.",'
               '"2":"Prove that pilots actually enjoy the workflow."}').encode()
    found = list(harvest_json(b"\x00\x00" + payload + b"\xff\x00", 2))
    assert len(found) == 1
    assert collect_text_fields(found[0][1])
    assert "hello world" in html_to_text("<div>hello <b>world</b></div>")


def test_cluster_and_consensus():
    a = "the pilot checked the dispatcher result and continued to the next sector"
    b = " " + a + " extra"
    groups = cluster_segments([Segment(0, "a", 10, a), Segment(100, "p1", 10, b)])
    assert len(groups) == 1
    merged = merge_overlapping([a[:40], a[20:]])
    assert any(a in m or len(m) >= len(a) for m in merged)
    variants = [a, a.replace("dispatcher", "dispatcher"), a]
    text, conf = consensus_vote(variants)
    assert "dispatcher" in text
    assert conf > 0


def test_redaction():
    text, counts = redact("Bearer sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 contact pilot@example.com")
    assert "sk-ant-api03" not in text
    assert "pilot@example.com" not in text
    assert counts.get("api_key") == 1
    assert counts.get("email") == 1


def test_site_detection_and_formatting():
    assert detect_site("backendConversationId __oaiDilWebElementKey chatgpt.com/uc/") == "chatgpt"
    assert detect_site("nothing recognizable here") == "generic"
    md = format_transcript("generic", [], [{"offset": 42, "score": 9, "confidence": 0.9, "text": "hello"}])
    assert "@42" in md


def test_end_to_end_cli(tmp_path):
    dump = tmp_path / "fixture.dmp"
    info = generate(str(dump))
    out = tmp_path / "out"
    report = run(parse_args([str(dump), "--out", str(out), "--quiet"]))
    assert report["passages"] > 0
    assert report["segments"] > 0
    assert (out / "transcript.md").exists()
    assert (out / "passages.jsonl").exists()
    assert (out / "bridged_prose.tsv").exists()
    assert (out / "json_hits").is_dir()
    assert (out / "report.json").exists()
    assert report["redacted"].get("api_key", 0) >= 1
    assert report["redacted"].get("email", 0) >= 1
