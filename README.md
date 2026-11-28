# Call for Data — Inkling 2 Mini (Kernel & Inference Agent)

A simple, secure submission portal and local packaging CLI for collecting large developer datasets—coding-agent traces (Claude Code, Codex, OpenCode, Cursor, Aider, custom harnesses), sessions, logs, and repositories—from the local AI community into a private Cloudflare R2 bucket.

The collected data will be cleaned, curated, and transformed into post-training datasets to train **Inkling 2 Mini** into a badass **kernel and inference writing agent**.

- **Live Portal:** [https://callfordata.iammrduncan.com](https://callfordata.iammrduncan.com)
- **Community & Questions (Discord):** [https://discord.gg/3Qs2uejUf9](https://discord.gg/3Qs2uejUf9)

---

## Why This Exists

Post-training strong kernel and inference engineering agents—whether one unified model or specialized models split by hardware backend or kernel family—requires real-world, end-to-end coding agent trajectories: multi-step debugging sessions, CUDA / ROCm / HIP / Intel XPU / SYCL / Metal / Vulkan / Triton / C++ / Rust / SIMD kernel iterations, profiling loops, inference engine hacks, and associated repositories.

Hosting a public call for data comes with real operational requirements:
- **Multi-GB uploads** (large archives of traces and repos, up to **10 GiB** per submission; accepted formats: `.tar.gz`, `.tgz`, `.zip`, `.tar`, `.tar.zst`, `.tar.xz`, `.jsonl`)
- **Open-weight models, private dataset:** Trained model weights are intended to be released publicly as open-weight models, while uploaded raw and sanitized datasets stay strictly private (training-only, never redistributed). Optional public credit by handle is opt-in on the form.
- **No automated email receipts:** Save or download your `.json` Submission ID receipt immediately upon completion.
- **Zero credential exposure** (contributors never receive R2 keys or bucket access)
- **Submission tracking & deletion rights** (every upload is tied to a unique Submission ID so contributors can request deletion later)
- **Secrets safety** (Claude Code traces routinely contain API keys, auth tokens, and private code that must be scrubbed before upload)

---

## How It Works

The system uses a lightweight upload web page backed by a **Cloudflare Worker**, **Cloudflare D1**, **Cloudflare R2**, and **Cloudflare Turnstile**, paired with a local pre-upload **scrub & pack CLI**.

```
Contributor Machine                          Cloudflare Edge
┌──────────────────────────┐                 ┌───────────────────────────────────┐
│ 1. Local CLI (scrub/tar) │                 │ Web Upload Page + Worker API      │
│    ~/.claude/projects    │                 │  - Verifies Turnstile token       │
│    + optional repos      │                 │  - Saves consent & ID in D1       │
│    -> redacted .tar.gz   │                 │  - Issues 1h presigned R2 URL(s)  │
└────────────┬─────────────┘                 └───────────┬──────────────┬────────┘
             │                                           │              │
             │ 2. Submit form + consent + Turnstile      │              │
             ├──────────────────────────────────────────►│              │
             │ 3. Receive Submission ID + presigned URLs │              ▼
             │◄──────────────────────────────────────────┤     ┌────────────────┐
             │                                           │     │ Cloudflare D1  │
             │ 4. Direct upload (PUT / multipart)        │     │ (metadata,     │
             │    straight to submissions/<id>/          │     │  consent,      │
             └─────────────────────────┐                 │     │  deletion log) │
                                       ▼                 │     └────────────────┘
                              ┌─────────────────┐        │
                              │  Cloudflare R2  │◄───────┘
                              │ (private bucket)│  (complete multipart / admin delete)
                              │ submissions/<id>/
                              └─────────────────┘
```

### Submission Flow

1. **Scrub & Package Locally (Recommended CLI)**
   Contributors run a small local CLI tool first. It collects `~/.claude/projects` (and any additional trace/repo paths they opt in), scans for and redacts API keys, tokens, private keys, and credentials, shows a summary report of what was redacted and included, and writes a `.tar.gz` archive ready for upload.
2. **Sign-Up & Consent**
   On the upload page, the contributor fills out a short form:
   - **Handle** (display name / GitHub / Discord / X handle)
   - **Email** (used to verify future deletion requests)
   - **Explicit consent checkbox** stating what the data will be used for (curation and post-training for Inkling 2 Mini) and that they can request deletion later, with an upfront disclosure that **data already baked into a trained model checkpoint cannot be retroactively removed from that checkpoint** (though raw uploads will be purged and excluded from all future training runs)
   - **Turnstile verification** to keep bots out
3. **Submission ID & Tracking (Cloudflare D1)**
   The Worker generates a unique Submission ID and records it in Cloudflare D1 alongside the contributor's handle, email, consent text version + timestamp, declared file size, and upload status.
4. **Presigned R2 Upload (Single-Part & Multipart)**
   The Worker issues short-lived (~1 hour) presigned R2 upload URLs scoped strictly to `submissions/<submission_id>/<filename>`.
   - Small files upload in a single `PUT`.
   - Large multi-GB tarballs upload directly from the browser (or CLI) to R2 using **S3-compatible multipart uploads** with progress tracking and per-part retries, bypassing Worker body-size limits.
5. **Receipt & Deletion**
   Once upload completes, the contributor receives their **Submission ID** as a receipt (copyable and downloadable as JSON/text).
   To request deletion later, the contributor sends their Submission ID (from their registered email). The operator deletes everything under `submissions/<submission_id>/` in R2 and marks the D1 record as `deleted` with a timestamp.

---

## Security & Public-Readiness Requirements

- **Write-Only Ingest (Zero Download Surface):** The Worker has zero `BUCKET.get()` calls, zero download endpoints, and `r2-signer.ts` hard-locks presigning to `PUT` only under `submissions/sub_<id>/<filename>` with mandatory signed `content-length` and `<= 1h` TTL. Combined with a private R2 bucket (`r2.dev` off, `PUT`-only CORS), nobody can use the app to list or download anyone else's uploads.
- **Zero-Oracle Auth, Rate Limiting & Strict CSP:** Upload tokens are hashed in D1, expire after 1 hour even for `/receipt`, and return uniform `403` responses to prevent Submission ID enumeration. Built-in per-IP hourly rate limiting (HMAC-hashed IPs only), JSON body-size caps, Turnstile hostname pinning, HSTS, and zero-`unsafe-inline` CSP are enforced on every response.
- **Cloudflare Turnstile:** Required on submission creation to block bots and automated abuse (fails closed in production; rejects Cloudflare's dummy test secret key).
- **Per-Upload Size Limit:** Configurable cap (default **10 GiB**, `MAX_UPLOAD_BYTES = 10737418240`), enforced by the Worker when initializing uploads, signing exact `content-length` per multipart chunk, and verifying final size + `r2_etag` on completion.
- **Private R2 Bucket & No Exposed R2 Keys:** R2 S3 API credentials live exclusively as encrypted Worker secrets (`wrangler secret`) scoped to the single ingest bucket. Optional zero-admin-HTTP mode keeps `/api/admin/*` closed (`503`) unless a >=32-char `ADMIN_API_TOKEN` is explicitly configured (recommended behind Cloudflare Access).
- **Secrets Warning & Local Scrubber:** Prominent pre-upload warning checklist in the UI plus the local CLI scrubber (`0600` output permissions) so contributors catch and redact secrets (Anthropic, OpenAI, GitHub, AWS, GCP, Cloudflare, SSH/PEM keys, bearer tokens, `.env` values) before anything leaves their machine.
- **Clear Consent & Deletion Boundaries:** Consent version is recorded per submission; deletion removes all stored objects under `submissions/<id>/` and excludes the submission from future dataset builds, while transparently stating that already-trained checkpoints cannot be un-baked.

---

## Repository Structure (v1)

```text
call-for-data-app/
├── LICENSE                      # Apache License 2.0
├── README.md
├── package.json                 # Root workspace scripts (typecheck, build, test)
├── worker/                      # Cloudflare Worker (TypeScript + Wrangler)
│   ├── src/
│   │   ├── index.ts             # Router, CORS, security headers, upload lifecycle API
│   │   ├── config.ts            # Env parsing, 10 GiB cap, canonical consent text
│   │   ├── crypto.ts            # Submission IDs, upload tokens, constant-time compare
│   │   ├── r2-signer.ts         # Web Crypto AWS SigV4 presigner (PUT + UploadPart)
│   │   ├── turnstile.ts         # Cloudflare Turnstile siteverify integration
│   │   ├── validation.ts        # Input validation, filename sanitization, part math
│   │   ├── db.ts                # Cloudflare D1 queries & status transitions
│   │   └── admin.ts             # Protected admin list + paginated R2 prefix delete
│   ├── migrations/0001_init.sql # D1 schema & indexes
│   ├── scripts/admin.mjs        # Operator CLI for listing & deleting submissions
│   ├── test/                    # Vitest suites (SigV4, Worker API, Web<->Worker E2E)
│   ├── .dev.vars.example        # Local development secrets template
│   └── wrangler.toml            # Worker, D1, R2, and static assets configuration
├── web/                         # Upload portal frontend (Vite + TypeScript)
│   ├── index.html               # Secrets checklist, consent form, Turnstile, uploader, receipt
│   └── src/                     # API client, chunked multipart uploader + retries, tests
├── cli/                         # Local contributor CLI (zero-dependency Python 3)
│   ├── cfd_pack.py              # Discovers ~/.claude/projects + --include paths, scrubs & tars
│   ├── cfd-pack                 # Executable wrapper
│   ├── scrubber.py              # Secret regex, .env scrubber, high-entropy & path redaction
│   ├── pyproject.toml           # Optional pip/editable install metadata
│   └── tests/                   # Unittest suite with synthetic secrets & JSONL fixtures
├── sanitizer/                   # Transparent 3-stage offline data sanitizer (Python 3 stdlib)
│   ├── deterministic.py         # Stage 1: static secret, PII, Luhn card, IP & internal host checks
│   ├── prompts.py               # Exact auditable system/user prompts for Stage 2 & Stage 3 models
│   ├── models.py                # OpenAI-compatible clients for Clef Flash & Inkling 2 Mini
│   ├── pipeline.py              # Safe tar reader, JSONL chunker, span redactor & quarantine engine
│   ├── sanitize.py              # CLI entrypoint (`python3 sanitizer/sanitize.py`)
│   ├── config.example.json      # Example Clef Flash + Inkling 2 Mini endpoint config
│   ├── README.md                # Full sanitizer architecture & transparency guide
│   └── tests/                   # Unit & real HTTP-server 3-stage pipeline tests
└── docs/
    ├── deployment.md            # Cloudflare R2/D1/Turnstile setup & deletion runbook
    └── call-for-data-post.md    # Ready-to-publish community Call for Data announcement
```

### Core Data Model (Cloudflare D1)

`submissions` table:
- `id` (TEXT PRIMARY KEY) — unique Submission ID (e.g. `sub_<ulid/nanoid>`)
- `handle` (TEXT NOT NULL)
- `email` (TEXT NOT NULL)
- `consent_version` (TEXT NOT NULL) — immutable identifier for the exact consent text accepted
- `consent_accepted_at` (TEXT NOT NULL) — ISO-8601 UTC timestamp
- `notes` (TEXT) — optional description of what's inside (e.g., CUDA kernels, vLLM work, trace count)
- `filename` (TEXT NOT NULL)
- `declared_size_bytes` (INTEGER NOT NULL)
- `r2_prefix` (TEXT NOT NULL) — `submissions/<id>/`
- `r2_key` (TEXT NOT NULL) — `submissions/<id>/<sanitized_filename>`
- `r2_upload_id` (TEXT) — active multipart upload ID if multipart
- `status` (TEXT NOT NULL) — `pending` | `uploading` | `completed` | `aborted` | `deleted`
- `created_at` (TEXT NOT NULL)
- `completed_at` (TEXT)
- `deleted_at` (TEXT)
- `deletion_reason` (TEXT)

### Core API Endpoints (v1)

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/submissions` | Verify Turnstile + consent + size cap, insert D1 row, return Submission ID + presigned PUT URL (small files) or multipart upload init |
| `POST` | `/api/submissions/:id/parts` | Issue presigned `UploadPart` URL(s) for multipart chunks (authorized by per-submission upload token) |
| `POST` | `/api/submissions/:id/complete` | Complete multipart upload in R2 (or confirm single-PUT object exists) and mark submission `completed` in D1 |
| `POST` | `/api/submissions/:id/abort` | Abort multipart upload in R2 and mark submission `aborted` in D1 |
| `GET` | `/api/submissions/:id/receipt` | Fetch receipt metadata (authorized by per-submission upload token) |
| `GET` | `/api/admin/submissions` | Admin-authenticated listing/search by ID, email, handle, or status |
| `POST` | `/api/admin/submissions/:id/delete` | Admin-authenticated purge of all objects under `submissions/<id>/` in R2 + mark D1 row `deleted` |

---

## Quickstart

### Contributors — Prepare a Folder, Scrub & Package Locally
Create a folder (e.g. `./inkling-export`) containing **only** the coding-agent sessions (Claude Code, Codex, OpenCode, Cursor, Aider, custom harnesses) and kernel/inference repos you want to donate—or ask your coding agent to assemble `./inkling-export/` for you—then scrub and pack **only that folder** (the CLI never scans `~/.claude` or your home directory automatically):

```bash
# Optional: list detected local coding-agent trace directories (read-only)
python3 cli/cfd_pack.py --list-agent-dirs

# 1. Dry-run your staging folder to inspect included files & redacted categories (writes nothing)
python3 cli/cfd_pack.py ./inkling-export --dry-run

# 2. Create a redacted .tar.gz ready to upload
python3 cli/cfd_pack.py ./inkling-export --anonymize-home -o inkling-submission.tar.gz
```

### Operators — Offline 3-Stage Sanitizer (Before Post-Training)
All uploaded archives pass through our open-source 3-stage sanitizer ([sanitizer/README.md](sanitizer/README.md)) combining **static deterministic checks** + **Clef Flash** (fast triage) + **Inkling 2 Mini** (surgical span redaction) with fail-closed quarantine:
```bash
python3 sanitizer/sanitize.py \
  --config sanitizer/config.example.json \
  --input ./downloaded/sub_xxx/traces.tar.gz \
  --output ./clean/sub_xxx-sanitized.tar.gz \
  --quarantine-dir ./quarantine/sub_xxx \
  --report-json ./reports/sub_xxx-report.json
```

### Operators & Developers — Build, Test & Deploy
```bash
npm install
npm run typecheck
npm test
npm run build
```

See [docs/deployment.md](docs/deployment.md) for Cloudflare R2, D1, Turnstile, Wrangler secrets setup, and the submission deletion runbook, and [docs/call-for-data-post.md](docs/call-for-data-post.md) for the community announcement draft.

---

## Roadmap

### v1 — Public Launch MVP
- [x] Cloudflare Worker API with D1 schema/migrations, Turnstile verification, and 10 GiB size cap enforcement
- [x] R2 SigV4 presigned single-PUT and multipart upload flow (`submissions/<id>/`, 1h link TTL)
- [x] Upload web UI with secrets warning checklist, consent form, Turnstile widget, multipart progress/retry, and downloadable receipt
- [x] Local CLI scrubber & packager for `~/.claude/projects` and user-specified repos/traces (regex + `.env` + entropy redaction, dry-run report, `.tar.gz` output)
- [x] Admin deletion endpoint + operator CLI (`worker/scripts/admin.mjs`) to purge R2 prefix and update D1
- [x] Unit & integration tests (Vitest + real SQLite D1 migrations for Worker/Web E2E, Python unittest secret-leak fixtures for CLI)
- [x] Deployment runbook (`docs/deployment.md`) and Call-for-Data announcement draft (`docs/call-for-data-post.md`)

### Post-v1 — Enhancements
- [ ] Automated email receipts with Submission ID and deletion instructions
- [ ] CLI direct-upload mode (upload directly from terminal after scrubbing)
- [ ] Offline ingestion & deduplication pipeline to convert raw R2 tarballs into Inkling 2 Mini post-training datasets
- [ ] Optional contributor leaderboard / anonymized stats dashboard

---

## License

This project is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details.

