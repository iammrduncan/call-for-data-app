import {
  extractBearerToken,
  handleAdminDeleteSubmission,
  handleAdminListSubmissions,
  verifyAdminAuth,
} from './admin.js';
import { buildDeletionInstructions, loadConfig } from './config.js';
import {
  generateSubmissionId,
  generateUploadToken,
  hmacSha256Bytes,
  bytesToHex,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto.js';
import {
  countRecentSubmissionsByIpHash,
  deletePendingSubmission,
  getSubmissionById,
  insertSubmission,
  markSubmissionAborted,
  markSubmissionCompleted,
  markSubmissionUploading,
} from './db.js';
import {
  getR2Credentials,
  presignPutObject,
  presignUploadPart,
} from './r2-signer.js';
import { verifyTurnstileToken } from './turnstile.js';
import type {
  AppConfig,
  Env,
  PresignedPartUrl,
  ReceiptPayload,
  SubmissionRow,
} from './types.js';
import {
  computeExpectedPartSize,
  validateCompletedParts,
  validateCreateBatchInput,
  validateCreateSubmissionInput,
  validatePartNumbersRequest,
  type ValidatedBatchFile,
  type ValidatedSubmissionMetadata,
} from './validation.js';

export interface HandlerOptions {
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

const MAX_STANDARD_JSON_BYTES = 64 * 1024; // 64 KiB
const MAX_COMPLETE_JSON_BYTES = 256 * 1024; // 256 KiB (supports large multipart ETag lists)
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000; // 1 hour

export const PORTAL_CSP = [
  "default-src 'self'",
  "script-src 'self' https://challenges.cloudflare.com",
  "frame-src https://challenges.cloudflare.com",
  "connect-src 'self' https://*.r2.cloudflarestorage.com",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

const BASE_SECURITY_HEADERS: Record<string, string> = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};

function buildApiHeaders(
  request: Request,
  config: AppConfig,
  extra?: Record<string, string>,
): Headers {
  const headers = new Headers({
    ...BASE_SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
    ...extra,
  });

  const requestOrigin = request.headers.get('origin');
  if (config.allowedOrigin && requestOrigin === config.allowedOrigin) {
    headers.set('access-control-allow-origin', config.allowedOrigin);
    headers.set('vary', 'Origin');
  } else if (requestOrigin && config.environment === 'development') {
    headers.set('access-control-allow-origin', requestOrigin);
    headers.set('vary', 'Origin');
  }

  headers.set('access-control-allow-methods', 'GET, POST, OPTIONS');
  headers.set(
    'access-control-allow-headers',
    'Content-Type, Authorization, X-Upload-Token',
  );
  headers.set('access-control-max-age', '86400');

  return headers;
}

function attachAssetSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [key, val] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(key, val);
  }
  headers.set('content-security-policy', PORTAL_CSP);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(
  request: Request,
  config: AppConfig,
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: buildApiHeaders(request, config, extraHeaders),
  });
}

async function parseJsonBody(
  request: Request,
  maxBytes: number,
): Promise<
  { ok: true; data: unknown } | { ok: false; status: number; error: string }
> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Request body exceeds maximum allowed JSON payload size (${maxBytes} bytes).`,
      };
    }
  }

  let text: string;
  try {
    text = await request.text();
  } catch {
    return { ok: false, status: 400, error: 'Failed to read request body.' };
  }

  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    return {
      ok: false,
      status: 413,
      error: `Request body exceeds maximum allowed JSON payload size (${maxBytes} bytes).`,
    };
  }

  if (!text.trim()) {
    return { ok: true, data: {} };
  }

  try {
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, status: 400, error: 'Request body must be valid JSON.' };
  }
}

function extractUploadToken(request: Request): string | null {
  const headerToken = request.headers.get('x-upload-token')?.trim();
  if (headerToken) return headerToken;
  return extractBearerToken(request);
}

async function hashRequesterIp(
  ip: string | null,
  env: Env,
): Promise<string | null> {
  if (!ip || !ip.trim()) return null;
  // Salt IP hash with a server-side secret so raw IPs are never stored or reversible.
  const salt =
    env.R2_SECRET_ACCESS_KEY ||
    env.TURNSTILE_SECRET_KEY ||
    env.ADMIN_API_TOKEN ||
    'call-for-data-dev-salt';
  const digest = await hmacSha256Bytes(salt, ip.trim());
  return bytesToHex(digest);
}

/**
 * Authenticates a submission upload token without leaking whether an arbitrary
 * submission ID exists (prevents Submission ID enumeration oracles).
 */
async function authenticateSubmissionRequest(
  request: Request,
  db: D1Database,
  submissionId: string,
  options: { allowCompleted: boolean; now: Date },
): Promise<
  | { ok: true; submission: SubmissionRow }
  | { ok: false; status: number; error: string }
> {
  const token = extractUploadToken(request);
  if (!token) {
    return {
      ok: false,
      status: 401,
      error: 'Missing submission upload token.',
    };
  }

  const submission = await getSubmissionById(db, submissionId);
  const providedHash = await sha256Hex(token);

  // Uniform 403 error for both unknown ID and mismatched/revoked token.
  if (!submission || !submission.upload_token_hash) {
    return {
      ok: false,
      status: 403,
      error: 'Invalid submission or upload token.',
    };
  }

  const matches = await timingSafeEqualStrings(
    providedHash,
    submission.upload_token_hash,
  );
  if (!matches) {
    return {
      ok: false,
      status: 403,
      error: 'Invalid submission or upload token.',
    };
  }

  if (submission.status === 'deleted') {
    return {
      ok: false,
      status: 410,
      error: 'This submission has been deleted.',
    };
  }

  if (submission.status === 'aborted') {
    return {
      ok: false,
      status: 409,
      error: 'This submission has been aborted.',
    };
  }

  // Enforce 1-hour session expiry on ALL submission-scoped endpoints (including receipt)
  // so leaked/old upload tokens cannot read contributor metadata indefinitely.
  const expiresMs = Date.parse(submission.upload_expires_at);
  if (!Number.isNaN(expiresMs) && options.now.getTime() > expiresMs) {
    return {
      ok: false,
      status: 410,
      error: 'Upload session has expired. Please start a new submission.',
    };
  }

  if (!options.allowCompleted && submission.status === 'completed') {
    return {
      ok: false,
      status: 409,
      error: 'This submission has already been completed.',
    };
  }

  return { ok: true, submission };
}

function buildReceipt(
  submission: SubmissionRow,
  config: AppConfig,
): ReceiptPayload {
  return {
    submissionId: submission.id,
    handle: submission.handle,
    email: submission.email,
    creditOptIn: Boolean(submission.credit_opt_in),
    filename: submission.filename,
    declaredSizeBytes: submission.declared_size_bytes,
    uploadedSizeBytes: submission.uploaded_size_bytes,
    uploadMode: submission.upload_mode,
    status: submission.status,
    r2Prefix: submission.r2_prefix,
    consentVersion: submission.consent_version,
    consentAcceptedAt: submission.consent_accepted_at,
    createdAt: submission.created_at,
    completedAt: submission.completed_at,
    deletionInstructions: buildDeletionInstructions(
      submission.id,
      config.contactEmail,
    ),
  };
}

interface CreatedSubmissionEntry {
  submissionId: string;
  multipartUpload: R2MultipartUpload | null;
  payload: Record<string, unknown>;
}

async function createSingleSubmissionEntry(params: {
  env: Env;
  config: AppConfig;
  r2Creds: NonNullable<ReturnType<typeof getR2Credentials>>;
  now: Date;
  ipHash: string | null;
  meta: Omit<ValidatedSubmissionMetadata, 'turnstileToken'>;
  file: ValidatedBatchFile;
}): Promise<CreatedSubmissionEntry> {
  const { env, config, r2Creds, now, ipHash, meta, file } = params;
  const nowIso = now.toISOString();
  const expiresAtIso = new Date(
    now.getTime() + config.presignTtlSeconds * 1000,
  ).toISOString();

  const submissionId = generateSubmissionId(now);
  const uploadToken = generateUploadToken();
  const uploadTokenHash = await sha256Hex(uploadToken);

  const r2Prefix = `submissions/${submissionId}/`;
  const r2Key = `${r2Prefix}${file.filename}`;

  const useMultipart = file.sizeBytes > config.multipartThresholdBytes;

  if (!useMultipart) {
    const presigned = await presignPutObject({
      credentials: r2Creds,
      key: r2Key,
      contentLength: file.sizeBytes,
      expiresInSeconds: config.presignTtlSeconds,
      now,
    });

    const row: SubmissionRow = {
      id: submissionId,
      handle: meta.handle,
      email: meta.email,
      credit_opt_in: meta.creditOptIn ? 1 : 0,
      consent_version: meta.consentVersion,
      consent_accepted_at: nowIso,
      notes: meta.notes,
      filename: file.filename,
      declared_size_bytes: file.sizeBytes,
      uploaded_size_bytes: null,
      upload_mode: 'single',
      part_size_bytes: null,
      total_parts: 1,
      r2_prefix: r2Prefix,
      r2_key: r2Key,
      r2_upload_id: null,
      r2_etag: null,
      upload_token_hash: uploadTokenHash,
      upload_expires_at: expiresAtIso,
      requester_ip_hash: ipHash,
      status: 'pending',
      created_at: nowIso,
      completed_at: null,
      deleted_at: null,
      deletion_reason: null,
    };

    await insertSubmission(env.DB, row);

    return {
      submissionId,
      multipartUpload: null,
      payload: {
        submissionId,
        uploadToken,
        uploadMode: 'single',
        r2Prefix,
        r2Key,
        expiresAt: presigned.expiresAt,
        uploadUrl: presigned.url,
        signedHeaders: presigned.signedHeaders,
        deletionInstructions: buildDeletionInstructions(
          submissionId,
          config.contactEmail,
        ),
      },
    };
  }

  const partSizeBytes = config.partSizeBytes;
  const totalParts = Math.ceil(file.sizeBytes / partSizeBytes);
  const multipartUpload = await env.BUCKET.createMultipartUpload(r2Key, {
    customMetadata: {
      submissionId,
      handle: meta.handle,
      consentVersion: meta.consentVersion,
    },
  });

  const row: SubmissionRow = {
    id: submissionId,
    handle: meta.handle,
    email: meta.email,
    credit_opt_in: meta.creditOptIn ? 1 : 0,
    consent_version: meta.consentVersion,
    consent_accepted_at: nowIso,
    notes: meta.notes,
    filename: file.filename,
    declared_size_bytes: file.sizeBytes,
    uploaded_size_bytes: null,
    upload_mode: 'multipart',
    part_size_bytes: partSizeBytes,
    total_parts: totalParts,
    r2_prefix: r2Prefix,
    r2_key: r2Key,
    r2_upload_id: multipartUpload.uploadId,
    r2_etag: null,
    upload_token_hash: uploadTokenHash,
    upload_expires_at: expiresAtIso,
    requester_ip_hash: ipHash,
    status: 'pending',
    created_at: nowIso,
    completed_at: null,
    deleted_at: null,
    deletion_reason: null,
  };

  try {
    await insertSubmission(env.DB, row);
  } catch (err) {
    try {
      await multipartUpload.abort();
    } catch {
      // Best-effort cleanup of R2 multipart session if D1 insert fails.
    }
    throw err;
  }

  return {
    submissionId,
    multipartUpload,
    payload: {
      submissionId,
      uploadToken,
      uploadMode: 'multipart',
      r2Prefix,
      r2Key,
      partSizeBytes,
      totalParts,
      expiresAt: expiresAtIso,
      deletionInstructions: buildDeletionInstructions(
        submissionId,
        config.contactEmail,
      ),
    },
  };
}

export function createHandler(options: HandlerOptions = {}): ExportedHandler<Env> {
  const getNow = options.now ?? (() => new Date());

  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      const config = loadConfig(env);

      try {
        const url = new URL(request.url);
        const pathname = url.pathname;

        if (pathname.startsWith('/api/') && request.method === 'OPTIONS') {
          return new Response(null, {
            status: 204,
            headers: buildApiHeaders(request, config),
          });
        }

        if (pathname === '/api/health' && request.method === 'GET') {
          return jsonResponse(request, config, 200, {
            ok: true,
            service: 'call-for-data-worker',
            environment: config.environment,
          });
        }

        if (pathname === '/api/config' && request.method === 'GET') {
          return jsonResponse(request, config, 200, {
            turnstileSiteKey: config.turnstileSiteKey,
            turnstileEnabled: !config.devSkipTurnstile,
            maxUploadBytes: config.maxUploadBytes,
            maxBatchFiles: config.maxBatchFiles,
            multipartThresholdBytes: config.multipartThresholdBytes,
            partSizeBytes: config.partSizeBytes,
            presignTtlSeconds: config.presignTtlSeconds,
            allowedExtensions: config.allowedExtensions,
            consentVersion: config.consentVersion,
            consentText: config.consentText,
            contactEmail: config.contactEmail,
          });
        }

        if (pathname === '/api/submissions' && request.method === 'POST') {
          const parsed = await parseJsonBody(request, MAX_STANDARD_JSON_BYTES);
          if (!parsed.ok) {
            return jsonResponse(request, config, parsed.status, {
              error: parsed.error,
            });
          }

          const validated = validateCreateSubmissionInput(parsed.data, config);
          if (!validated.ok) {
            return jsonResponse(request, config, validated.status, {
              error: validated.error,
            });
          }

          const now = getNow();
          const remoteIp =
            request.headers.get('cf-connecting-ip') ||
            request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
            null;
          const ipHash = await hashRequesterIp(remoteIp, env);

          // Per-IP hourly rate limit (enforced before signing URLs or creating R2 state).
          if (ipHash) {
            const windowStartIso = new Date(
              now.getTime() - RATE_LIMIT_WINDOW_MS,
            ).toISOString();
            const recentCount = await countRecentSubmissionsByIpHash(
              env.DB,
              ipHash,
              windowStartIso,
            );
            if (recentCount >= config.maxSubmissionsPerIpPerHour) {
              return jsonResponse(
                request,
                config,
                429,
                {
                  error:
                    'Rate limit exceeded. Too many submissions from this network in the last hour. Please try again later.',
                },
                { 'retry-after': '3600' },
              );
            }
          }

          const turnstile = await verifyTurnstileToken({
            env,
            config,
            token: validated.value.turnstileToken,
            remoteIp,
            fetchImpl: options.fetchImpl,
          });
          if (!turnstile.ok) {
            return jsonResponse(request, config, turnstile.status ?? 403, {
              error: turnstile.error ?? 'Turnstile verification failed.',
              errorCodes: turnstile.errorCodes,
            });
          }

          const r2Creds = getR2Credentials(env, config.r2BucketName);
          if (!r2Creds) {
            return jsonResponse(request, config, 503, {
              error: 'R2 signing credentials are not configured on the server.',
            });
          }

          const entry = await createSingleSubmissionEntry({
            env,
            config,
            r2Creds,
            now,
            ipHash,
            meta: {
              handle: validated.value.handle,
              email: validated.value.email,
              creditOptIn: validated.value.creditOptIn,
              notes: validated.value.notes,
              consentVersion: validated.value.consentVersion,
            },
            file: {
              filename: validated.value.filename,
              sizeBytes: validated.value.sizeBytes,
            },
          });

          return jsonResponse(request, config, 201, entry.payload);
        }

        if (pathname === '/api/submissions/batch' && request.method === 'POST') {
          const parsed = await parseJsonBody(request, MAX_STANDARD_JSON_BYTES);
          if (!parsed.ok) {
            return jsonResponse(request, config, parsed.status, {
              error: parsed.error,
            });
          }

          const validated = validateCreateBatchInput(parsed.data, config);
          if (!validated.ok) {
            return jsonResponse(request, config, validated.status, {
              error: validated.error,
            });
          }

          const now = getNow();
          const remoteIp =
            request.headers.get('cf-connecting-ip') ||
            request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
            null;
          const ipHash = await hashRequesterIp(remoteIp, env);

          // Fair per-IP hourly rate limit across the entire batch BEFORE consuming Turnstile.
          if (ipHash) {
            const windowStartIso = new Date(
              now.getTime() - RATE_LIMIT_WINDOW_MS,
            ).toISOString();
            const recentCount = await countRecentSubmissionsByIpHash(
              env.DB,
              ipHash,
              windowStartIso,
            );
            if (
              recentCount + validated.value.files.length >
              config.maxSubmissionsPerIpPerHour
            ) {
              const remaining = Math.max(
                0,
                config.maxSubmissionsPerIpPerHour - recentCount,
              );
              return jsonResponse(
                request,
                config,
                429,
                {
                  error:
                    remaining > 0
                      ? `Rate limit exceeded. This batch of ${validated.value.files.length} files exceeds your remaining hourly quota (${remaining} of ${config.maxSubmissionsPerIpPerHour} uploads remaining this hour).`
                      : 'Rate limit exceeded. Too many submissions from this network in the last hour. Please try again later.',
                },
                { 'retry-after': '3600' },
              );
            }
          }

          // Enforce Cloudflare Turnstile ONCE for the whole batch.
          const turnstile = await verifyTurnstileToken({
            env,
            config,
            token: validated.value.turnstileToken,
            remoteIp,
            fetchImpl: options.fetchImpl,
          });
          if (!turnstile.ok) {
            return jsonResponse(request, config, turnstile.status ?? 403, {
              error: turnstile.error ?? 'Turnstile verification failed.',
              errorCodes: turnstile.errorCodes,
            });
          }

          const r2Creds = getR2Credentials(env, config.r2BucketName);
          if (!r2Creds) {
            return jsonResponse(request, config, 503, {
              error: 'R2 signing credentials are not configured on the server.',
            });
          }

          const createdEntries: CreatedSubmissionEntry[] = [];
          try {
            for (const fileSpec of validated.value.files) {
              const entry = await createSingleSubmissionEntry({
                env,
                config,
                r2Creds,
                now,
                ipHash,
                meta: {
                  handle: validated.value.handle,
                  email: validated.value.email,
                  creditOptIn: validated.value.creditOptIn,
                  notes: validated.value.notes,
                  consentVersion: validated.value.consentVersion,
                },
                file: fileSpec,
              });
              createdEntries.push(entry);
            }
          } catch (err) {
            // Roll back any already-created R2 multipart uploads and D1 pending rows.
            for (const entry of createdEntries) {
              if (entry.multipartUpload) {
                try {
                  await entry.multipartUpload.abort();
                } catch {
                  // Best-effort cleanup of R2 multipart session.
                }
              }
              try {
                await deletePendingSubmission(env.DB, entry.submissionId);
              } catch {
                try {
                  await markSubmissionAborted(env.DB, entry.submissionId);
                } catch {
                  // Best-effort cleanup of D1 row.
                }
              }
            }
            throw err;
          }

          return jsonResponse(request, config, 201, {
            consentVersion: validated.value.consentVersion,
            submissions: createdEntries.map((e) => e.payload),
          });
        }

        // Submission-scoped endpoints: /api/submissions/:id/(parts|complete|abort|receipt)
        const subMatch =
          /^\/api\/submissions\/([A-Za-z0-9_-]+)\/(parts|complete|abort|receipt)$/.exec(
            pathname,
          );
        if (subMatch) {
          const submissionId = subMatch[1]!;
          const action = subMatch[2]!;
          const now = getNow();

          if (action === 'receipt' && request.method === 'GET') {
            const auth = await authenticateSubmissionRequest(
              request,
              env.DB,
              submissionId,
              { allowCompleted: true, now },
            );
            if (!auth.ok) {
              return jsonResponse(request, config, auth.status, {
                error: auth.error,
              });
            }
            return jsonResponse(request, config, 200, {
              receipt: buildReceipt(auth.submission, config),
            });
          }

          if (action === 'parts' && request.method === 'POST') {
            const auth = await authenticateSubmissionRequest(
              request,
              env.DB,
              submissionId,
              { allowCompleted: false, now },
            );
            if (!auth.ok) {
              return jsonResponse(request, config, auth.status, {
                error: auth.error,
              });
            }
            const submission = auth.submission;

            if (
              submission.upload_mode !== 'multipart' ||
              !submission.r2_upload_id ||
              !submission.part_size_bytes
            ) {
              return jsonResponse(request, config, 400, {
                error: 'Submission was not initialized as a multipart upload.',
              });
            }

            const parsed = await parseJsonBody(request, MAX_STANDARD_JSON_BYTES);
            if (!parsed.ok) {
              return jsonResponse(request, config, parsed.status, {
                error: parsed.error,
              });
            }

            const validatedParts = validatePartNumbersRequest(
              parsed.data,
              submission.total_parts,
            );
            if (!validatedParts.ok) {
              return jsonResponse(request, config, validatedParts.status, {
                error: validatedParts.error,
              });
            }

            const r2Creds = getR2Credentials(env, config.r2BucketName);
            if (!r2Creds) {
              return jsonResponse(request, config, 503, {
                error: 'R2 signing credentials are not configured on the server.',
              });
            }

            const remainingSeconds = Math.floor(
              (Date.parse(submission.upload_expires_at) - now.getTime()) / 1000,
            );
            const ttl = Math.min(
              config.presignTtlSeconds,
              Math.max(60, remainingSeconds),
            );

            const parts: PresignedPartUrl[] = [];
            for (const partNumber of validatedParts.value) {
              const expectedBytes = computeExpectedPartSize(
                submission.declared_size_bytes,
                submission.part_size_bytes,
                submission.total_parts,
                partNumber,
              );
              const presigned = await presignUploadPart({
                credentials: r2Creds,
                key: submission.r2_key,
                uploadId: submission.r2_upload_id,
                partNumber,
                contentLength: expectedBytes,
                expiresInSeconds: ttl,
                now,
              });
              parts.push({
                partNumber,
                url: presigned.url,
                expectedBytes,
                expiresAt: presigned.expiresAt,
              });
            }

            await markSubmissionUploading(env.DB, submission.id);

            return jsonResponse(request, config, 200, {
              submissionId: submission.id,
              parts,
            });
          }

          if (action === 'complete' && request.method === 'POST') {
            const auth = await authenticateSubmissionRequest(
              request,
              env.DB,
              submissionId,
              { allowCompleted: false, now },
            );
            if (!auth.ok) {
              return jsonResponse(request, config, auth.status, {
                error: auth.error,
              });
            }
            const submission = auth.submission;

            const parsed = await parseJsonBody(request, MAX_COMPLETE_JSON_BYTES);
            if (!parsed.ok) {
              return jsonResponse(request, config, parsed.status, {
                error: parsed.error,
              });
            }

            let uploadedSizeBytes: number;
            let r2Etag: string | null = null;

            if (submission.upload_mode === 'single') {
              const head = await env.BUCKET.head(submission.r2_key);
              if (!head) {
                return jsonResponse(request, config, 400, {
                  error:
                    'Uploaded file was not found in R2. Please upload before completing.',
                });
              }
              if (head.size > config.maxUploadBytes) {
                await env.BUCKET.delete(submission.r2_key);
                await markSubmissionAborted(env.DB, submission.id);
                return jsonResponse(request, config, 413, {
                  error:
                    'Uploaded object exceeded maximum allowed size and was removed.',
                });
              }
              if (head.size !== submission.declared_size_bytes) {
                return jsonResponse(request, config, 400, {
                  error: `Uploaded size (${head.size} bytes) does not match declared size (${submission.declared_size_bytes} bytes).`,
                });
              }
              uploadedSizeBytes = head.size;
              r2Etag = head.etag || null;
            } else {
              if (!submission.r2_upload_id) {
                return jsonResponse(request, config, 500, {
                  error: 'Missing multipart upload ID on submission.',
                });
              }
              const bodyObj =
                parsed.data && typeof parsed.data === 'object'
                  ? (parsed.data as Record<string, unknown>)
                  : {};
              const validatedParts = validateCompletedParts(
                bodyObj.parts,
                submission.total_parts,
              );
              if (!validatedParts.ok) {
                return jsonResponse(request, config, validatedParts.status, {
                  error: validatedParts.error,
                });
              }

              const mp = env.BUCKET.resumeMultipartUpload(
                submission.r2_key,
                submission.r2_upload_id,
              );
              let completedObj: R2Object;
              try {
                completedObj = await mp.complete(validatedParts.value);
              } catch (err) {
                console.error('R2 multipart complete failed', {
                  submissionId: submission.id,
                  totalParts: submission.total_parts,
                  error: err instanceof Error ? err.message : String(err),
                });
                return jsonResponse(request, config, 400, {
                  error:
                    'Failed to complete multipart upload in R2. Verify all parts uploaded cleanly and retry.',
                });
              }
              if (completedObj.size > config.maxUploadBytes) {
                await env.BUCKET.delete(submission.r2_key);
                await markSubmissionAborted(env.DB, submission.id);
                return jsonResponse(request, config, 413, {
                  error:
                    'Completed object exceeded maximum allowed size and was removed.',
                });
              }
              uploadedSizeBytes = completedObj.size;
              r2Etag = completedObj.etag || null;
            }

            const completedAt = now.toISOString();
            await markSubmissionCompleted(
              env.DB,
              submission.id,
              uploadedSizeBytes,
              r2Etag,
              completedAt,
            );
            const updated = (await getSubmissionById(env.DB, submission.id))!;

            return jsonResponse(request, config, 200, {
              receipt: buildReceipt(updated, config),
            });
          }

          if (action === 'abort' && request.method === 'POST') {
            const auth = await authenticateSubmissionRequest(
              request,
              env.DB,
              submissionId,
              { allowCompleted: false, now },
            );
            if (!auth.ok) {
              return jsonResponse(request, config, auth.status, {
                error: auth.error,
              });
            }
            const submission = auth.submission;

            if (submission.upload_mode === 'multipart' && submission.r2_upload_id) {
              try {
                const mp = env.BUCKET.resumeMultipartUpload(
                  submission.r2_key,
                  submission.r2_upload_id,
                );
                await mp.abort();
              } catch {
                // Ignore if multipart upload already expired/aborted.
              }
            } else {
              try {
                await env.BUCKET.delete(submission.r2_key);
              } catch {
                // Ignore if single-PUT never arrived.
              }
            }

            await markSubmissionAborted(env.DB, submission.id);

            return jsonResponse(request, config, 200, {
              aborted: true,
              submissionId: submission.id,
              status: 'aborted',
            });
          }
        }

        // Admin endpoints: /api/admin/submissions and /api/admin/submissions/:id/delete
        if (pathname === '/api/admin/submissions' && request.method === 'GET') {
          const auth = await verifyAdminAuth(request, env);
          if (!auth.ok) {
            return jsonResponse(request, config, auth.status, {
              error: auth.error,
            });
          }
          const res = await handleAdminListSubmissions(request, env);
          return jsonResponse(request, config, res.status, res.body);
        }

        const adminDeleteMatch =
          /^\/api\/admin\/submissions\/([A-Za-z0-9_-]+)\/delete$/.exec(pathname);
        if (adminDeleteMatch && request.method === 'POST') {
          const auth = await verifyAdminAuth(request, env);
          if (!auth.ok) {
            return jsonResponse(request, config, auth.status, {
              error: auth.error,
            });
          }
          const res = await handleAdminDeleteSubmission(
            request,
            env,
            adminDeleteMatch[1]!,
          );
          return jsonResponse(request, config, res.status, res.body);
        }

        // Reject any unknown /api/* route (explicitly never serving R2 objects or downloads).
        if (pathname.startsWith('/api/')) {
          return jsonResponse(request, config, 404, {
            error: 'API route not found.',
          });
        }

        // Explicitly block any attempt to request /submissions/* paths directly.
        if (pathname.startsWith('/submissions/')) {
          return new Response('Not Found', {
            status: 404,
            headers: BASE_SECURITY_HEADERS,
          });
        }

        if (env.ASSETS) {
          // Cloudflare Workers Assets natively resolves clean URLs (/privacy -> privacy.html,
          // /terms -> terms.html). Rewriting to *.html would trigger Assets' 307 clean-URL redirect.
          const assetRes = await env.ASSETS.fetch(request);
          return attachAssetSecurityHeaders(assetRes);
        }

        return new Response('Not Found', {
          status: 404,
          headers: BASE_SECURITY_HEADERS,
        });
      } catch {
        // Never leak internal stack traces, SQL errors, or secret values to clients.
        return jsonResponse(request, config, 500, {
          error: 'Internal server error.',
        });
      }
    },
  };
}

export default createHandler();
