# Call for Data: Help Post-Train Inkling 2 Mini into a Kernel & Inference Writing Agent

We're putting out a community **Call for Data** to the local AI, GPU kernel, and inference hacking scene!

We're building a private post-training dataset to train **Inkling 2 Mini** and future kernel & inference coding-agent models—whether one unified model or specialized models split by hardware or kernel family—that actually understand iterative kernel engineering, profiling loops, memory coalescing, quantization, and inference engine debugging across **all hardware backends** (NVIDIA CUDA, AMD ROCm/HIP, Intel XPU/SYCL/oneAPI, Apple Metal/MLX, Vulkan, CPU SIMD, and more).

**Release & credit policy:** Resulting trained model weights are intended for **open-weight release**, while your uploaded raw and sanitized datasets stay **strictly private** (training-only, never redistributed publicly). Optional public credit by handle is available via opt-in on the upload form.

---

## What Data We're Looking For

Real agentic coding trajectories are vastly more valuable than static code dumps. Specifically:

- **Coding-agent traces & sessions from ANY agent** (Claude Code, Codex CLI, OpenCode, Cursor, Aider, Gemini CLI, or custom harnesses—including tool calls, compiler/profiler errors, retries, and final fixes)
- **Kernel & inference repositories (any hardware or stack):** CUDA, ROCm / HIP, Intel SYCL / XPU / oneAPI, Metal / MLX, Vulkan / WebGPU, Triton, CUTLASS, CuTe, C++ / Rust / SIMD, FlashAttention variants, FP8/INT4 quantization kernels, vLLM / SGLang / llama.cpp / custom inference engines, benchmarking harnesses, and profiling scripts.

Small, focused contributions and multi-GB archives (up to **10 GiB per upload**) are both welcome.

---

## How to Contribute (3 Simple Steps)

### Step 1: Collect Only the Sessions You Want to Share into One Folder

Don't dump your entire session history—create a staging folder like `./inkling-export/` and copy in only the kernel/inference traces and repos you want to donate (or paste the ready-made agent prompt from **`https://callfordata.iammrduncan.com`** into your coding agent so it asks you which sessions to include and builds `./inkling-export/` for you).

### Step 2: Scrub Secrets & Package That Folder Locally

**Please scrub secrets before uploading.** Coding-agent traces routinely capture API keys, bearer tokens, `.env` files, and private credentials inside tool outputs.

We built a **zero-dependency Python 3 CLI** (`cli/cfd_pack.py`) that only scans the exact folder(s) you pass it (never your home directory automatically) and never modifies your original files:

```bash
git clone https://github.com/iammrduncan/call-for-data-app.git

# 1. Dry-run first: inspect what files are found and which secret categories get redacted
#    (prints line numbers only—never prints raw secret values, writes no archive)
python3 call-for-data-app/cli/cfd_pack.py ./inkling-export --dry-run

# 2. Build a clean, redacted .tar.gz archive from your staging folder
python3 call-for-data-app/cli/cfd_pack.py ./inkling-export \
  --anonymize-home -o inkling-submission.tar.gz
```

Useful CLI flags:
- `--list-agent-dirs` — read-only list of detected local coding-agent trace paths (Claude Code, Codex, OpenCode, Gemini CLI, etc.)
- `--exclude <glob>` — skip extra files or directories (repeatable)
- `--exclude-env` — drop `.env` / `.env.*` files completely instead of redacting their values in place
- `--anonymize-home` — replace `/home/<username>` and `/Users/<username>` with `/home/user` / `/Users/user`
- `--report-json <path>` — save a structured JSON audit report (no raw secrets)
- `--max-size-gb <N>` — enforce a compressed archive limit (default: `10.0` GiB)
- `--max-file-mb <N>` — skip individual files larger than this size (default: `64.0` MiB, matching the offline sanitizer limit)

By default, the CLI automatically skips private key files (`id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.dev.vars`, `.netrc`, `.npmrc`), binary model weights (`*.safetensors`, `*.gguf`, `*.pt`), and `node_modules` / `.venv` / `.git`, while redacting provider keys (Anthropic, OpenAI, OpenRouter, GitHub, AWS, GCP, Hugging Face, Cloudflare, 1Password, Tailscale, JWTs, bearer headers, credential URLs, `.env` values, and high-entropy tokens) while preserving valid `.jsonl` syntax.

### Step 3: Upload via the Portal & Save Your Receipt

1. Open the upload portal: **`https://callfordata.iammrduncan.com`**
2. Complete the short pre-upload secrets hygiene checklist, enter your handle & email, read and check the consent box, and pass Cloudflare Turnstile.
3. Drop your scrubbed archive (`.tar.gz`, `.tgz`, `.zip`, `.tar`, `.tar.zst`, `.tar.xz`, or `.jsonl`, up to **10 GiB**, single-PUT or resumable multipart directly to our private Cloudflare R2 bucket).
4. **Save your Submission ID receipt immediately** (copy it or click **Download Receipt (.json)**—no automated email receipt is sent).

---

## Security, Privacy & Deletion Rights

- **Private Storage, Zero Exposed Keys:** Files go into a strictly private Cloudflare R2 bucket under `submissions/<your_submission_id>/` using 1-hour presigned upload URLs generated by a Cloudflare Worker. Contributors never receive R2 credentials, and no public bucket listing exists.
- **Bot & Abuse Protection:** Cloudflare Turnstile and server-enforced 10 GiB upload caps keep the portal clean.
- **Open 3-Stage Server-Side Sanitization:** Even after you scrub locally with `cli/cfd_pack.py`, every uploaded archive runs through our open-source offline sanitizer in [`sanitizer/`](../sanitizer/README.md) before entering training: (1) static deterministic secret & PII scrubbing (API keys, emails, Luhn-verified payment cards, private IPs, internal hostnames, home paths), (2) fast decision model triage (**Clef Flash**) to catch semantic sensitive data, and (3) small-model surgical span scrubbing (**Inkling 2 Mini**) with fail-closed quarantine—so you can inspect the exact code and prompts we run against your data.
- **Deletion Requests:** Every submission is tracked by its Submission ID and registered email in Cloudflare D1. If you ever want your raw data removed, email **`shannon@iammrduncan.com`** from the same email address with your Submission ID. We will permanently delete all objects under `submissions/<id>/` in R2 and mark your record `deleted` so it is excluded from all future dataset builds.
- **Upfront Checkpoint Caveat:** Once data has already been incorporated into a trained model checkpoint, **it cannot be retroactively removed from that checkpoint**. Deleting a submission removes all stored raw files and prevents use in any future training runs.

---

## Open Source & Community

- **Upload portal:** `https://callfordata.iammrduncan.com`
- **Questions / Community Discord:** `https://discord.gg/3Qs2uejUf9`
- **Source code (Apache License 2.0):** `https://github.com/iammrduncan/call-for-data-app`

Thanks to everyone in the local AI community helping push open kernel & inference agents forward!
