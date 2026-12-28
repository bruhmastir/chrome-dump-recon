"""Site detection and transcript formatting adapters."""
from __future__ import annotations

import re
from collections import defaultdict

from .objects import collect_text_fields
from .probe import STOPWORDS

SITE_MARKERS = {
    "chatgpt": ("backendConversationId", "chatgpt.com/uc/", "__oaiDilWebElementKey",
                "oai/apps/lightweight-web", "parentMessageId", "dilVersion", "widgetType"),
    "claude": ("claude.ai", "claude-3", "anthropic"),
    "gemini": ("gemini.google.com", "bard.google.com"),
    "slack": ("slack.com", "channel_id", "team_id"),
    "discord": ("discord.com", "guild_id", "channel_id"),
    "gmail": ("mail.google.com", "rfc822msgid", "imap"),
    "github": ("api.github.com", "pull_request", "repository"),
}

WORD6 = re.compile(r"[a-z]{6,}")
MD_ESCAPES = re.compile(r"\\([:\\.!?\-/|\[\]()*#_+~$])")


def detect_site(corpus: str, objects: list[tuple[int, dict]] | None = None) -> str:
    best, best_n = "generic", 0
    meta = ""
    if objects:
        # only a small sample of keys is needed for reliable site fingerprinting
        meta = " ".join(str(list(obj.keys()))[:400] for _, obj in objects[:2000]
                        if isinstance(obj, dict))
    for site, markers in SITE_MARKERS.items():
        n = sum(corpus.count(m) for m in markers) + sum(meta.count(m) for m in markers)
        if n > best_n:
            best, best_n = site, n
    return best if best_n >= 2 else "generic"


def clean_markdown(text: str) -> str:
    text = text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    text = MD_ESCAPES.sub(r"\1", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _rare_words(text: str) -> set[str]:
    return {w for w in WORD6.findall(text.lower()) if w.encode() not in STOPWORDS}


def extract_chatgpt_turns(objects: list[tuple[int, dict]]) -> tuple[list[dict], list[dict]]:
    """Return (user_turns, assistant_turns) recovered from ChatGPT JSON payloads."""
    users: dict[str, dict] = {}
    assistants: dict[str, dict] = {}

    for off, obj in objects:
        if not isinstance(obj, dict):
            continue
        uc = obj.get("userMessageCount")
        msgs = obj.get("messages")
        if isinstance(msgs, list):
            for m in msgs:
                if not isinstance(m, dict):
                    continue
                role, content = m.get("role"), m.get("content")
                if role == "user" and isinstance(content, str) and len(content) >= 40:
                    key = content[:120]
                    entry = {"role": "user", "text": content, "offset": off, "userMessageCount": uc}
                    if key not in users or len(entry["text"]) > len(users[key]["text"]):
                        users[key] = entry
        if len(obj) >= 8:
            for txt in collect_text_fields(obj):
                if len(txt) >= 300 and ("\n" in txt or txt.count(". ") >= 5):
                    key = txt[:120]
                    entry = {"role": "assistant", "text": txt, "offset": off}
                    if key not in assistants or len(entry["text"]) > len(assistants[key]["text"]):
                        assistants[key] = entry
    u = sorted(users.values(), key=lambda x: (x.get("userMessageCount") or 0, x["offset"]))
    a = sorted(assistants.values(), key=lambda x: -len(x["text"]))
    return u, a


def order_turns(users: list[dict], assistants: list[dict]) -> list[dict]:
    """Interleave user prompts and assistant responses by rare-word affinity."""
    if not users:
        return assistants
    uw = [_rare_words(u["text"]) for u in users]
    buckets: list[list[dict]] = [[] for _ in users]
    for a in assistants:
        aw = _rare_words(a["text"])
        scores = [len(aw & w) for w in uw]
        idx = max(range(len(scores)), key=lambda i: scores[i]) if scores else 0
        buckets[idx].append(a)
    turns: list[dict] = []
    for u, bucket in zip(users, buckets):
        turns.append(u)
        turns.extend(sorted(bucket, key=lambda x: x["offset"]))
    return turns


def format_transcript(site: str, objects: list[tuple[int, dict]], passages: list[dict]) -> str:
    lines = ["# Reconstructed tab text", ""]
    if site == "chatgpt":
        users, assistants = extract_chatgpt_turns(objects)
        if users or assistants:
            if assistants and not users:
                assistants = assistants[:20]
            for i, turn in enumerate(order_turns(users, assistants), 1):
                label = "User" if turn["role"] == "user" else "Assistant"
                lines.append(f"## {i}. {label}  `@{turn['offset']}`")
                lines.append("")
                lines.append(clean_markdown(turn["text"]))
                lines.append("")
            return "\n".join(lines)
    lines.append("## Recovered passages (ranked)")
    lines.append("")
    for i, p in enumerate(passages, 1):
        lines.append(f"### {i}. `@{p['offset']}` score={p['score']} confidence={p.get('confidence', 1.0)}")
        lines.append("")
        lines.append(p["text"])
        lines.append("")
    return "\n".join(lines)
