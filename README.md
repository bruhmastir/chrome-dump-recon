# chrome-dump-recon

Autonomously reconstruct readable text from Chrome / Chromium memory dumps (Windows minidumps and raw dumps).

Built from the methodology used to recover a complete ChatGPT conversation from a 1.23 GB Chrome minidump. **Python 3.10+, standard library only.**

## Install

```powershell
cd C:\Users\ahmed\Documents\coding\chrome-dump-recon
python -m pip install -e .
```

Or run directly with `python -m chrome_dump_recon.cli ...` if you don't want to install.

## Usage

```powershell
# Fully autonomous: triage the whole dump, auto-detect planes/gap threshold, extract & redact
chrome-dump-recon C:\Temp\chrome_22196.dmp --out C:\Temp\my_recon

# Fast survey only (no extraction)
chrome-dump-recon C:\Temp\chrome_22196.dmp --survey-only

# Give it anchor keywords (boosts the right memory windows dramatically)
chrome-dump-recon C:\Temp\chrome_22196.dmp "SimBrief" "backendConversationId" --out C:\Temp\my_recon

# Zoom into a specific MB range from the survey
chrome-dump-recon C:\Temp\chrome_22196.dmp --region 167 169 --out C:\Temp\my_recon

# More thorough / all heap ranges; disable redaction only for trusted local analysis
chrome-dump-recon C:\Temp\chrome_22196.dmp --top-windows 120 --no-redact --out C:\Temp\my_recon
```

### Outputs (`--out`)

| File | Contents |
|---|---|
| `transcript.md` | Site-formatted transcript (if a site adapter matched) or ranked passages |
| `passages.jsonl` | Deduplicated, tail-trimmed consensus passages with offset, score, confidence |
| `bridged_prose.tsv` | Every bridged prose segment: `offset  plane  score  length  text` |
| `json_hits\*.json` | Complete parsed JSON objects (including stringified nested JSON) |
| `report.json` | Chosen planes, gap threshold, triage scores, timings, redaction counts |

## How it works

```
ingest → minidump range/module filter → window triage (dual-encoding distinctive words)
       → adaptive plane/stride/gap probe → gap-bridged prose + JSON/compressed harvest
       → shingle cluster → overlap merge → consensus vote → site adapter → redacted markdown
```

See [docs/METHODOLOGY.md](docs/METHODOLOGY.md) for the reasoning behind each stage and the byte-level tricks.

**Nothing is hardcoded to one dump.** Planes (stride 1/2/4/8 and byte alignment), the bridge gap threshold, and hot regions are all measured from the dump itself.

## Tests & fixtures

`fixtures/generate.py` synthesizes Chrome-like dumps with known ground-truth text embedded as UTF-8, UTF-16LE (odd and even alignment), length-prefixed Mojo/DIL records, JSON envelopes, stringified nested JSON, gzip streams, decoy browser runtime noise, and credentials to test redaction.

```powershell
python -m pip install pytest
python -m pytest -q tests

# Generate a synthetic dump and run the tool on it
python fixtures\generate.py C:\Temp\synthetic.dmp
chrome-dump-recon C:\Temp\synthetic.dmp --out C:\Temp\synthetic_out
```

## Safety

Memory dumps contain cookies, session tokens, auth headers, and PII. **Redaction is ON by default** (`jwt`, `api_key`, `secret_field`, `email`, `card`) and `*.dmp` / `*.bin` are gitignored. Use `--no-redact` only on trusted local files. Never commit a dump or a raw transcript.

## Roadmap

- **v0.1 (now):** streaming ingest, minidump module exclusion, autonomous triage, adaptive plane/gap detection, JSON + nested JSON + gzip/zlib harvest, shingle clustering, consensus voting, redaction, ChatGPT/generic adapters, synthetic fixtures & tests.
- **v0.2:** Rust/SIMD scanner, Brotli/zstd support, broader site adapters (Slack, Discord, Gmail, Notion), confidence-annotated output, turn-ordering improvements.
- **v0.3:** optional local LLM for reconstructing heavily fragmented messages, interactive review UI.

## License

MIT — see [LICENSE](LICENSE).
