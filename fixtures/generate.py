"""Generate synthetic Chrome-like memory dumps with known ground-truth text.

Usage:
  python fixtures/generate.py out.dmp --seed 7

Embedded encodings:
  - UTF-8 / ASCII plain strings
  - UTF-16LE JS/DOM strings (both even and odd alignment)
  - Length-prefixed Mojo/DIL records (2-8 byte binary headers between strings)
  - Complete JSON envelopes ({"backendConversationId": ...} and numbered maps)
  - gzip-compressed JSON payload
  - Decoy Chrome runtime noise (CSS, webpack, error codes)
  - Multiple heap copies with different boundary noise
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import random
import struct

USER1 = (
    "Act as a skeptical market analyst and aviation operations architect. "
    "I am preparing a three month closed beta for a multi-tenant virtual airline SaaS platform. "
    "The living world engine uses deterministic event-driven state interpolation with no continuous "
    "telemetry loops, and a persistent aircraft techlog carries defects across every flight."
)
ASSISTANT1 = (
    "# Strategic assessment: Virtual Airline Ops SaaS\n\n"
    "My overall assessment is cautiously positive. You have a credible product thesis, a reasonably "
    "disciplined scope, and something that existing virtual airline platforms have not solved well. "
    "The important thing is that ground-time recovery must never make an aircraft available before "
    "it can physically complete its turnaround. A VA paying £5/month cannot reasonably expect "
    "unlimited bespoke integrations, so the dispatcher should validate the request, evaluate "
    "constraints, and return an explicit result. I would spend the next three months proving that "
    "the world is consistent, recoverable, and enjoyable for pilots."
)
USER2 = (
    "Addressing your concerns: the beta cohort is limited to three virtual airlines, and we will "
    "keep ad-hoc flights strictly isolated from the living operational world while testing ghost "
    "flight preemption and SimBrief OFP parsing."
)
ASSISTANT2 = (
    "Your clarifications change my assessment in several important ways. The operational mechanics "
    "have more thought behind them than I initially appreciated. My final recommendation is that "
    "you should not add any substantial new features before the beta. Instead concentrate on "
    "transactional consistency, deterministic simulation, explainability, operational recovery, "
    "and isolation. Prove that pilots actually enjoy the workflow."
)
CONVERSATION_ID = "6b325d19-0fd4-83ea-b4fc-869ce60634b5"

DECOY = (
    "function(e,t){return webpackJsonp Pushback Notification @media only screen and "
    "min-width: 768px { padding: 12px; display: flex; font-family: Arial; border-radius: 4px; } "
    "STATUS_WAIT_1 STATUS_ABANDONED_WAIT_0 libxml2 quiche Vulkan EGL_NOT_INITIALIZED "
    "TypeError: cannot read property of undefined base64,AAAA node_modules/sourceMappingURL"
)


def _header_bytes(rng: random.Random, n: int) -> bytes:
    # Chrome record headers are length tags / flags / pointers: mostly control bytes
    return bytes(rng.choice([0, 0, 0, 0, 1, 2, 3, 4, 6, 8, 0xFE, 0xFF]) for _ in range(n))


def record(text: str, rng: random.Random, encoding: str = "utf-8", headers: bool = True) -> bytes:
    b = text.encode(encoding)
    if not headers:
        return b
    pre = _header_bytes(rng, rng.choice([2, 4, 6, 8]))
    post = _header_bytes(rng, rng.choice([2, 4, 6, 8]))
    tag = bytes([0x80 | (len(b) & 0x0F), 0x90 | ((len(b) >> 4) & 0x0F), 0, 0])
    return tag + pre + b + post


def generate(path: str, seed: int = 7) -> dict:
    rng = random.Random(seed)
    parts: list[bytes] = []
    truth = {
        "user1": USER1,
        "assistant1": ASSISTANT1,
        "user2": USER2,
        "assistant2": ASSISTANT2,
    }

    # Random binary filler (mostly zero/control bytes, like real heap) and Chrome decoys
    for _ in range(15):
        parts.append(_header_bytes(rng, 4096))
        parts.append(record(DECOY * 3, rng))

    # 1. UTF-16LE length-prefixed assistant response (odd alignment relative to page)
    payload = record(ASSISTANT1, rng, "utf-16le")
    parts.append(b"\x00" + payload * 4)

    # 2. Exact JSON user message (UTF-8) with Unicode arrows and £ signs
    u1_obj = {
        "backendConversationId": CONVERSATION_ID,
        "userMessageCount": 1,
        "messages": [{"role": "user", "content": USER1}],
    }
    u1_json = json.dumps(u1_obj, ensure_ascii=False).encode("utf-8")
    for _ in range(4):
        parts.append(record(u1_json.decode("utf-8"), rng) + bytes(rng.randrange(256) for _ in range(16)))

    # 3. Numbered segment map for assistant response 2 (UTF-8)
    words = ASSISTANT2.split()
    segmap = {str(i): " ".join(words[i * 6:(i + 1) * 6]) for i in range((len(words) + 5) // 6)}
    seg_json = json.dumps(segmap, ensure_ascii=False).encode("utf-8")
    parts.append(seg_json * 3)

    # 4. User 2 as UTF-16LE JSON
    u2_obj = {
        "backendConversationId": CONVERSATION_ID,
        "userMessageCount": 3,
        "messages": [{"role": "user", "content": USER2}],
    }
    u2_json = json.dumps(u2_obj, ensure_ascii=False)
    parts.append(record(u2_json, rng, "utf-16le") * 3)

    # 5. gzip-compressed JSON
    gz = gzip.compress(json.dumps({"content": ASSISTANT2}).encode("utf-8"))
    parts.append(bytes(rng.randrange(256) for _ in range(24)) + gz + bytes(rng.randrange(256) for _ in range(32)))

    # 6. Fragmented copies bridged by short binary headers
    chunks = [ASSISTANT1[i:i + 90] for i in range(0, len(ASSISTANT1), 90)]
    parts.append(b"".join(record(c, rng) for c in chunks))

    # 7. Sensitive token to test redaction
    parts.append(record("Authorization: Bearer sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", rng))
    parts.append(record("Contact pilot@example.com for access.", rng))

    data = b"".join(parts)
    with open(path, "wb") as f:
        f.write(data)
    return {"path": path, "bytes": len(data), "truth": truth}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    info = generate(a.out, a.seed)
    print(f"generated {info['bytes']} bytes -> {info['path']}")


if __name__ == "__main__":
    main()
