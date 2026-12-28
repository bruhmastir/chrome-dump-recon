# Methodology: reconstructing text from Chrome memory

## Why plain `strings` fails on a Chrome tab

Chrome stores tab text in three very different ways, usually duplicated dozens of times in the renderer heap:

1. **UTF-16LE JS/Blink strings** — `T\x00e\x00x\x00t\x00`. Half the bytes are `0x00`, so ASCII `strings` sees only single letters.
2. **Length-prefixed serialized records** (Mojo / DIL / V8 cons-strings) — every string has a 2–8 byte length/flags header before and after it:
   ```
   \x16\x00\x00\x00 Ground time recovered. "\x15__oaiDilWebElementKey Additional flight-specific delay. ...
   ```
   Plain extraction chops sentences into 3–8 word fragments with random binary tokens between them.
3. **Structured payloads** — JSON / stringified JSON (`conversationState`), HTML, URL-encoded forms, and gzip/zlib/zstd-compressed network bodies.

The trick is to treat binary header bytes between *related* strings as word separators, and binary runs between *unrelated* memory as boundaries.

## Stage 1 — Ingest (`ingest.py`)

Parse the Windows minidump header (`MDMP`), the stream directory, `ModuleListStream` (4), and `Memory64ListStream` (9) / `MemoryListStream` (5). Memory ranges falling inside loaded module images (`chrome.dll`, `icudtl.dat`, `resources.pak`, fonts) are tagged `module` and skipped by default; heap ranges are streamed in overlapped 32 MB chunks (never `ReadAllBytes` on a 1 GB dump). On the reference dump this reduced 1,173 MB to 836 MB of heap across 2,510 ranges.

## Stage 2 — Autonomous window triage (`probe.py`)

No seed keyword is required. For each ~1 MB window, sample spread 64 KB slices and count distinctive 5+ letter lowercase words (`[A-Za-z]{5,}` minus stopwords and browser-code tokens) in the ASCII plane and both UTF-16LE byte planes (even/odd). A word that appears in **both encodings** in the same window is a strong signal of live tab content rather than one encoding of Chrome's own dictionary. Add bonuses for site markers (`backendConversationId`, `widgetType`, `slack.com`, ...) and user-supplied keywords; cap the unique-word contribution so alphabetical ICU/dictionary blobs don't dominate.

## Stage 3 — Adaptive plane and gap detection (`probe.py`)

**Planes:** for strides 1, 2, 4, 8 and each byte residue, measure zero / printable / letter ratios and letter counts. UTF-16LE ASCII leaves one stride-2 residue letter-heavy and its partner mostly zero; the residue gives the alignment (in the reference conversation the text landed on the *odd* byte plane — hardcoding even bytes would have failed). Mixed ASCII/UTF-16 heaps are handled by a relative letter-count threshold and by allowing more than one residue.

**Gap threshold:** try candidate thresholds `{7, 9, 11, 13, 16, 20, 24}` on the detected planes of a 256 KB sample, score the total prose yield for each, and pick the **largest threshold retaining ≥90% of the maximum yield**. On the reference dump this independently selected **11**, the value found manually.

## Stage 4 — Bridged extraction (`scan.py`, `rank.py`)

Split each plane on runs of ≥ `gap_threshold` non-printable bytes. Within each segment, collapse every shorter non-printable run (the length/flag headers) to one space. Non-ASCII glyphs (`£`, `–`, `→`, curly quotes) are preserved by replacing valid UTF-8 / UTF-16LE punctuation sequences with a printable sentinel before bridging, then restoring them via an original-index → output-index map.

A prose filter keeps segments with ≥8 words, ≥60% letters, ≥3 common English words (≥10% of words), ≤12% single-letter tokens, and no JS/CSS/debug markers. This discards ~99% of Chrome's own string pool.

## Stage 5 — Structured objects (`objects.py`)

Independently, scan both UTF-8 and UTF-16LE for `{"` anchors and parse the first escape-aware balanced `{...}` with `json.loads()`. This yields **lossless** message bodies (newlines, quotes, Unicode intact). Walk parsed objects recursively for text-bearing fields and for **stringified nested JSON** (e.g. ChatGPT's `conversationState` field), numbered segment maps (`{"0": "...", "1": "...", ...}`), HTML text, and gzip/zlib streams.

## Stage 6 — Cluster, merge, vote (`cluster.py`)

- **Cluster** segments sharing rare 8-word shingles (union-find) → groups of heap copies of the same passage.
- **Merge** containment and suffix/prefix overlaps to form maximal superstrings.
- **Vote** per character across aligned copies: where 2+ independent copies agree against the longest copy, repair the character and record a mean confidence. Boundary noise that appears in only one copy falls away.
- **Trim tail** at the last prose-like 160-char window / sentence boundary.

## Stage 7 — Site adapter, redaction, reporting (`adapters.py`, `redact.py`)

Fingerprint the site from markers in both passage text and JSON keys. The ChatGPT adapter extracts `messages[].content` / numbered segment maps and interleaves user & assistant turns by rare-word affinity. Everything passes through default-on credential/PII redaction before being written.

## Known limits

- Only **resident** memory is recoverable. Scrolled-away tabs, swapped-out pages, and encrypted/compressed-only payloads may be absent.
- Gap bridging is heuristic: occasionally a short header byte lands in printable ASCII and injects a stray character. Consensus voting across copies mitigates this.
- Site adapters are best-effort; `passages.jsonl` and `bridged_prose.tsv` are always available for manual verification.
