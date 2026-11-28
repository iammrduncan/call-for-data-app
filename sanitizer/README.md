# Multi-Stage Sensitive-Data Sanitizer (`sanitizer/`)

This directory contains the **exact offline sanitization pipeline** we run against uploaded contributor archives from R2 before any data is curated into post-training datasets for **Inkling 2 Mini**.

It is published in full—including all static rules, model prompts, routing thresholds, and fail-closed quarantine logic—so contributors can audit exactly how their submissions are scrubbed.

---

## 3-Stage Defense-in-Depth Pipeline

```text
Uploaded .tar.gz (from private R2)
        │
        ▼  Safe bounded tar reader (blocks path traversal, symlinks, binaries, tar bombs)
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 1: Static Deterministic Scrubbing  (sanitizer/deterministic.py)      │
│  • Shared provider secret rules from cli/scrubber.py (API keys, PEM, JWT,  │
│    .env values, credential URLs, Bearer headers, high-entropy tokens)      │
│  • Emails, Luhn-verified payment cards, contextual phone/SSN,              │
│    private RFC1918 IPs, internal hostnames (*.internal/*.corp/*.ts.net),   │
│    and OS home paths (/home/<user>, /Users/<user>)                         │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │
                                     ▼  Line-aligned / JSONL-safe chunking
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 2: Fast Decision Model Triage      (Clef Flash — sanitizer/models.py)│
│  • Classifies each chunk: CLEAN | NEEDS_REDACTION | QUARANTINE             │
│  • CLEAN (confidence >= 0.85) ──► Approved cleanly without Stage 3 cost    │
│  • QUARANTINE                 ──► Excluded from clean output immediately   │
│  • NEEDS_REDACTION / low conf / error ──► Escalated to Stage 3             │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 3: Small Model Surgical Scrubbing  (Inkling 2 Mini)                  │
│  • Returns exact verbatim sensitive spans (never rewrites code!)           │
│  • Applies [REDACTED:MODEL_<CATEGORY>] deterministically                   │
│  • Re-runs Stage 1 post-check + JSONL structural validation                │
│  • Optional --verify-after-scrub re-check with Clef Flash                  │
│  • FAIL-CLOSED: any error, span mismatch, invalid JSONL, or QUARANTINE     │
│    decision excludes the file from clean output & logs quarantine metadata │
└────────────────────────────────────────────────────────────────────────────┘
```

### Auditable Components
- [deterministic.py](deterministic.py) — Stage 1 static secret & PII redaction rules (extends `cli/scrubber.py`).
- [prompts.py](prompts.py) — Exact verbatim system & user prompts sent to **Clef Flash** and **Inkling 2 Mini** (SHA-256 prompt hashes are recorded in every `sanitization_manifest.json`).
- [models.py](models.py) — Zero-dependency OpenAI-compatible `/v1/chat/completions` client wrappers.
- [pipeline.py](pipeline.py) — Bounded safe tar reader, JSONL-preserving chunker, deterministic span applier, and fail-closed quarantine engine.
- [sanitize.py](sanitize.py) — CLI entrypoint (`python3 sanitizer/sanitize.py` or `./sanitizer/cfd-sanitize`).
- [config.example.json](config.example.json) — Example endpoint configuration for local vLLM / SGLang / llama.cpp or hosted OpenAI-compatible servers.

---

## Usage

### Full 3-Stage Pipeline (`Clef Flash` + `Inkling 2 Mini` + Static Checks)

Point `--fast-endpoint` and `--scrub-endpoint` at any OpenAI-compatible `/v1/chat/completions` servers (for example local vLLM/SGLang instances or hosted endpoints):

```bash
export SANITIZER_FAST_API_KEY="your-clef-flash-key"
export SANITIZER_SCRUB_API_KEY="your-inkling-2-mini-key"

python3 sanitizer/sanitize.py \
  --input ./downloaded/sub_xxx/traces.tar.gz \
  --output ./clean/sub_xxx-sanitized.tar.gz \
  --quarantine-dir ./quarantine/sub_xxx \
  --report-json ./reports/sub_xxx-report.json \
  --fast-model clef-flash \
  --fast-endpoint http://127.0.0.1:8001/v1 \
  --scrub-model inkling-2-mini \
  --scrub-endpoint http://127.0.0.1:8002/v1 \
  --verify-after-scrub
```

Or pass a config file:

```bash
python3 sanitizer/sanitize.py \
  --config sanitizer/config.example.json \
  --input ./downloaded/sub_xxx/traces.tar.gz \
  --output ./clean/sub_xxx-sanitized.tar.gz \
  --quarantine-dir ./quarantine/sub_xxx
```

### Deterministic-Only Dry Run (No Model Server Required)

```bash
python3 sanitizer/sanitize.py \
  --input ./downloaded/sub_xxx/traces.tar.gz \
  --deterministic-only \
  --dry-run
```

---

## Safety Guarantees

- **Fail-Closed Design:** If Stage 2 (`Clef Flash`) errors, returns malformed JSON, or reports `CLEAN` below `--fast-clean-threshold` (default `0.85`), the chunk is automatically escalated to Stage 3 (`Inkling 2 Mini`). If Stage 3 errors, returns `QUARANTINE`, returns unmatched spans, corrupts `.jsonl` syntax, or fails `--verify-after-scrub`, the file is **quarantined** and excluded from `--output`.
- **Untrusted Archive Hardening:** Input `.tar.gz` files are never extracted with `extractall()`. Non-regular members (symlinks, hardlinks, devices), path traversal (`..`, absolute paths), binary files, and decompression bombs (`--max-uncompressed-mb`) are blocked automatically.
- **No Raw Secrets in Reports:** `sanitization_manifest.json`, `--report-json`, `quarantine_manifest.json`, and stdout record only counts, categories, and generic rationales—never raw secret values. Output archives and reports are created with `0600` permissions.
