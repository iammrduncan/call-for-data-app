# Deployment & Operator Runbook

This guide walks through provisioning Cloudflare R2, D1, Turnstile, and the Cloudflare Worker + static upload portal (`call-for-data-app`), running locally, and processing contributor deletion requests.

---

## 1. Prerequisites

- **Node.js 22+** and **npm 10+**
- **Python 3.10+** (for the local `cli/cfd_pack.py` scrubber & test suite)
- A **Cloudflare account** with R2, D1, Workers, and Turnstile enabled
- Authenticated Wrangler CLI:
  ```bash
  npm install
  npx --workspace=worker wrangler login
  ```

---

## 2. Create the Private Cloudflare R2 Bucket & CORS Policy

Keep the bucket **strictly private** (do **not** enable `r2.dev` public access or attach a public custom domain).

1. Create the bucket matching `worker/wrangler.toml` (`bucket_name = "call-for-data-raw"`):
   ```bash
   npx --workspace=worker wrangler r2 bucket create call-for-data-raw
   ```

2. Configure **CORS** on the bucket so browsers on your upload portal origin can `PUT` directly to presigned R2 URLs and read back the `ETag` response header (required for multipart upload completion).

   In the Cloudflare Dashboard → **R2** → `call-for-data-raw` → **Settings** → **CORS Policy**, paste (replacing `https://data.example.com` with your real Worker/custom domain):

   ```json
   [
     {
       "AllowedOrigins": [
         "https://data.example.com",
         "http://localhost:5173",
         "http://127.0.0.1:8787"
       ],
       "AllowedMethods": ["PUT"],
       "AllowedHeaders": ["Content-Type"],
       "ExposeHeaders": ["ETag"],
       "MaxAgeSeconds": 3600
     }
   ]
   ```

   > **Important:** `ExposeHeaders: ["ETag"]` is mandatory for browser multipart uploads. Without it, the browser cannot read part ETags when calling `POST /api/submissions/:id/complete`.

3. Create an **R2 API Token** (S3-compatible credentials) used *only* by the Worker to sign 1-hour presigned URLs:
   - Cloudflare Dashboard → **R2** → **Manage R2 API Tokens** → **Create API token**
   - Permission: **Object Read & Write** scoped strictly to the single bucket `call-for-data-raw`
   - Save:
     - **Account ID** (`R2_ACCOUNT_ID`)
     - **Access Key ID** (`R2_ACCESS_KEY_ID`)
     - **Secret Access Key** (`R2_SECRET_ACCESS_KEY`)

   *(Optional but recommended)* Add an R2 Object Lifecycle rule to automatically abort incomplete multipart uploads older than 1 day so abandoned browser uploads never accumulate storage fees.

---

## 3. Create Cloudflare D1 Database & Apply Migrations

1. Create the D1 database matching `worker/wrangler.toml` (`database_name = "call-for-data-db"`):
   ```bash
   npx --workspace=worker wrangler d1 create call-for-data-db
   ```
2. Copy the returned `database_id` UUID into `worker/wrangler.toml` under `[[d1_databases]]`:
   ```toml
   [[d1_databases]]
   binding = "DB"
   database_name = "call-for-data-db"
   database_id = "<YOUR_D1_DATABASE_ID>"
   migrations_dir = "migrations"
   ```
3. Apply the schema migration (`worker/migrations/0001_init.sql`):
   ```bash
   # Local D1 (for wrangler dev)
   npm --workspace=worker run db:migrate:local

   # Remote production D1
   npm --workspace=worker run db:migrate:remote
   ```

---

## 4. Configure Cloudflare Turnstile

1. In the Cloudflare Dashboard → **Turnstile** → **Add widget**:
   - Add your upload portal hostname(s) (e.g. `data.example.com`)
   - Widget mode: **Managed**
2. Copy the **Site Key** into `worker/wrangler.toml` → `[vars]` → `TURNSTILE_SITE_KEY`.
3. Keep the **Secret Key** to upload as a Worker secret (`TURNSTILE_SECRET_KEY`) in Step 5.

---

## 5. Configure `worker/wrangler.toml` Variables & Secrets

### Non-secret `[vars]` in `worker/wrangler.toml`

| Variable | Default | Description |
| --- | --- | --- |
| `ENVIRONMENT` | `"production"` | Set `"development"` in `.dev.vars` locally. Turnstile bypass and dummy test keys are blocked unless `ENVIRONMENT=development`. |
| `R2_BUCKET_NAME` | `"call-for-data-raw"` | Must match `[[r2_buckets]] bucket_name`. |
| `TURNSTILE_SITE_KEY` | *(replace)* | Public Cloudflare Turnstile site key served to the web UI via `/api/config`. |
| `TURNSTILE_EXPECTED_HOSTNAME` | `""` | **Recommended in production:** set to your portal hostname (e.g. `"data.example.com"`) so Turnstile tokens from other domains are rejected. |
| `CONTACT_EMAIL` | `"data-requests@example.com"` | Email shown on receipts for contributor deletion requests. |
| `MAX_UPLOAD_BYTES` | `"10737418240"` | Per-upload size limit (10 GiB = `10 * 1024^3`). |
| `MULTIPART_THRESHOLD_BYTES` | `"52428800"` | Files larger than 50 MiB automatically use multipart uploads. |
| `PART_SIZE_BYTES` | `"52428800"` | 50 MiB per multipart chunk (minimum 5 MiB per S3/R2 spec). |
| `PRESIGN_TTL_SECONDS` | `"3600"` | Presigned URL & upload session validity (1 hour, max 3600s). |
| `MAX_SUBMISSIONS_PER_IP_PER_HOUR` | `"10"` | Built-in D1-backed per-IP hourly submission cap (stores only HMAC-SHA256 IP hashes, never raw IPs). |
| `CONSENT_VERSION` | `"2026-11-v1"` | Recorded on every submission row in D1. Bump whenever consent wording changes. |
| `ALLOWED_ORIGIN` | `""` | Leave empty when serving `web/dist` same-origin via `[assets]`. Wildcard `*` is rejected by design. |

### Encrypted Worker Secrets (`wrangler secret put`)

Generate a strong admin token first:
```bash
openssl rand -hex 32
```

Then set all five required secrets on the Worker:
```bash
cd worker
npx wrangler secret put R2_ACCOUNT_ID
npx wrangler secret put R2_ACCESS_KEY_ID
npx wrangler secret put R2_SECRET_ACCESS_KEY
npx wrangler secret put TURNSTILE_SECRET_KEY
npx wrangler secret put ADMIN_API_TOKEN
```

---

## 6. Local Development

1. Copy `worker/.dev.vars.example` to `worker/.dev.vars` and fill in your R2 dev credentials and a local `ADMIN_API_TOKEN`.
   - For local testing without live Turnstile, keep `ENVIRONMENT=development` and `DEV_SKIP_TURNSTILE=true` in `worker/.dev.vars`.
2. Apply the local D1 migration and build the frontend:
   ```bash
   npm --workspace=worker run db:migrate:local
   npm --workspace=web run build
   ```
3. Start the Worker (serves both `/api/*` and `web/dist`):
   ```bash
   npm run dev:worker
   ```
   Or run Vite hot-reload (`npm run dev:web` on `http://localhost:5173`, which proxies `/api` to `http://127.0.0.1:8787`) alongside `npm run dev:worker`.

---

## 7. Build, Test, and Deploy to Production

Run the full verification suite before deploying:
```bash
npm run typecheck
npm test
npm run build
```

Deploy both the static upload portal (`web/dist`) and the Worker API together:
```bash
npm --workspace=web run build
npm --workspace=worker run deploy
```

Attach your custom domain in Cloudflare Workers & Pages → `call-for-data-app` → **Settings** → **Domains & Routes** (e.g., `data.example.com`), and verify:
```bash
curl -s https://data.example.com/api/health
curl -s https://data.example.com/api/config
```

---

## 8. Data Deletion Runbook

When a contributor emails `CONTACT_EMAIL` asking to delete a submission:

1. **Verify identity:** Confirm the request comes from the same email address registered on the submission and note their **Submission ID** (`sub_...`).
2. **Inspect the submission** using `worker/scripts/admin.mjs`:
   ```bash
   export CALL_FOR_DATA_URL="https://data.example.com"
   export ADMIN_API_TOKEN="<your-admin-api-token>"

   # Look up by Submission ID or email
   node worker/scripts/admin.mjs list --id sub_xxx
   node worker/scripts/admin.mjs list --email contributor@example.com
   ```
3. **Execute deletion** (passing `--email` activates the server-side email verification guard, returning HTTP 409 if the email doesn't match):
   ```bash
   node worker/scripts/admin.mjs delete sub_xxx \
     --email contributor@example.com \
     --reason "Contributor email deletion request on 2026-11-28"
   ```
   What this endpoint (`POST /api/admin/submissions/:id/delete`) does automatically:
   - Aborts any in-flight R2 multipart upload for that submission.
   - Paginates `BUCKET.list({ prefix: "submissions/<id>/" })` and deletes **every** object under `submissions/<id>/` in R2.
   - Marks the D1 row `status = 'deleted'`, sets `deleted_at` and `deletion_reason`, and clears `upload_token_hash`.
   - Returns `deletedObjectsCount` and `deletedKeys` for your audit log.
4. **Confirm & reply:** Verify `deleted: true` and `submission.status === "deleted"` in the JSON output, then reply to the contributor confirming their raw data under `submissions/<id>/` has been purged and excluded from all future Inkling 2 Mini dataset builds (reminding them that checkpoints already trained prior to deletion cannot be retroactively modified).

---

## 9. Security Hardening Checklist (Zero-Download Posture)

This application is architected as a **write-only dropbox** so attackers cannot download uploaded contributor archives:

1. **Zero Read/Download Code Path in Worker:**
   - The Worker contains **no** `BUCKET.get()` calls, **no** download routes, and **no** `GET`/`HEAD` presigning capability (`r2-signer.ts` hard-locks `method = 'PUT'`, requires signed `content-length`, and enforces keys matching `submissions/sub_<id>/<filename>`).
   - Automated tests in `worker/test/security.test.ts` statically enforce this invariant across every file in `worker/src/`.
2. **Private R2 Bucket & `PUT`-Only CORS:**
   - Keep **Public Development URL (`r2.dev`) DISABLED** and attach **no public custom domain** to `call-for-data-raw`.
   - Keep bucket CORS `AllowedMethods` strictly to `["PUT"]` — **never** add `GET`, `HEAD`, or `DELETE`.
3. **Zero-Admin-HTTP Option (Maximum Security):**
   - If you do **not** set `ADMIN_API_TOKEN`, `/api/admin/*` fails closed (`503`) and exposes zero admin surface on the internet. You can still inspect D1 and delete R2 objects directly from your authenticated operator machine via `wrangler d1 execute` and `rclone`/`aws s3 rm`.
   - If you **do** enable `/api/admin/*`, put **Cloudflare Zero Trust / Access** in front of `/api/admin/*` in addition to a >= 32-char random `ADMIN_API_TOKEN`.
4. **Two-Stage Air-Gapped Ingest & 3-Stage Sanitization (Recommended for Large Runs):**
   - Periodically pull completed submissions from `call-for-data-raw` to your offline training storage/GPU machine (verifying each object's `ETag` matches `submissions.r2_etag` in D1) using a separate offline R2 credential that is never stored in Cloudflare Workers, then run `python3 sanitizer/sanitize.py --config sanitizer/config.example.json --input <archive.tar.gz> --output <clean.tar.gz> --quarantine-dir <dir>` (Stage 1 static deterministic checks + Stage 2 `clef-flash` triage + Stage 3 `inkling-2-mini` surgical scrubbing with fail-closed quarantine) before any data touches your training pipeline. See [sanitizer/README.md](../sanitizer/README.md) for details.
5. **Turnstile Hostname & Cloudflare WAF Rate Limiting:**
   - Set `TURNSTILE_EXPECTED_HOSTNAME` to your exact production domain so tokens from other domains are rejected.
   - Add a Cloudflare WAF Rate Limiting rule on `POST /api/submissions` (e.g. 10 requests / 10 minutes per IP) in addition to the Worker's built-in D1 per-IP hourly cap.
6. **Strict Browser & Transport Security:**
   - The Worker attaches HSTS, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict zero-`unsafe-inline` `Content-Security-Policy` to every API and HTML response.
   - The local CLI writes output `.tar.gz` archives and `--report-json` files with `0600` permissions so other users on shared GPU machines cannot read them before upload.

