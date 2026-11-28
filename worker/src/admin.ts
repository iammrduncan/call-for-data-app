import { MIN_ADMIN_TOKEN_LENGTH } from './config.js';
import { timingSafeEqualStrings } from './crypto.js';
import {
  getSubmissionById,
  listSubmissions,
  markSubmissionDeleted,
  toPublicSubmission,
} from './db.js';
import type { Env, SubmissionStatus } from './types.js';

const VALID_STATUSES = new Set<SubmissionStatus>([
  'pending',
  'uploading',
  'completed',
  'aborted',
  'deleted',
]);

const WEAK_PLACEHOLDER_PREFIXES = [
  'replace-with-',
  'changeme',
  'example',
  'placeholder',
  'test-token',
];

const MAX_ADMIN_BODY_BYTES = 16 * 1024;

export function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get('authorization');
  if (!auth) return null;
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return match ? match[1]!.trim() : null;
}

function isStrongAdminToken(token: string): boolean {
  if (token.length < MIN_ADMIN_TOKEN_LENGTH) return false;
  const lower = token.toLowerCase();
  if (WEAK_PLACEHOLDER_PREFIXES.some((p) => lower.startsWith(p))) {
    return false;
  }
  return true;
}

export async function verifyAdminAuth(
  request: Request,
  env: Env,
): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  const expected = (env.ADMIN_API_TOKEN || '').trim();
  if (!expected || !isStrongAdminToken(expected)) {
    return {
      ok: false,
      status: 503,
      error:
        'Admin API is disabled or misconfigured (ADMIN_API_TOKEN must be at least 32 characters and non-placeholder).',
    };
  }
  const provided = extractBearerToken(request);
  if (!provided) {
    return { ok: false, status: 401, error: 'Missing Authorization Bearer token.' };
  }
  const valid = await timingSafeEqualStrings(provided, expected);
  if (!valid) {
    return { ok: false, status: 401, error: 'Invalid admin token.' };
  }
  return { ok: true };
}

export async function handleAdminListSubmissions(
  request: Request,
  env: Env,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const url = new URL(request.url);
  const statusParam = url.searchParams.get('status')?.trim();
  let statusFilter: SubmissionStatus | undefined;
  if (statusParam) {
    if (!VALID_STATUSES.has(statusParam as SubmissionStatus)) {
      return {
        status: 400,
        body: { error: `Invalid status filter: ${statusParam}` },
      };
    }
    statusFilter = statusParam as SubmissionStatus;
  }

  const limitParam = url.searchParams.get('limit');
  const offsetParam = url.searchParams.get('offset');
  const limit = limitParam ? Number.parseInt(limitParam, 10) : 50;
  const offset = offsetParam ? Number.parseInt(offsetParam, 10) : 0;

  if (Number.isNaN(limit) || limit < 1 || limit > 200) {
    return { status: 400, body: { error: 'limit must be between 1 and 200.' } };
  }
  if (Number.isNaN(offset) || offset < 0) {
    return { status: 400, body: { error: 'offset must be >= 0.' } };
  }

  const rows = await listSubmissions(env.DB, {
    id: url.searchParams.get('id')?.trim() || undefined,
    email: url.searchParams.get('email')?.trim() || undefined,
    handle: url.searchParams.get('handle')?.trim() || undefined,
    status: statusFilter,
    limit,
    offset,
  });

  return {
    status: 200,
    body: {
      submissions: rows.map(toPublicSubmission),
      count: rows.length,
      limit,
      offset,
    },
  };
}

export async function handleAdminDeleteSubmission(
  request: Request,
  env: Env,
  submissionId: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  let reason: string | null = null;
  let verifyEmail: string | null = null;

  const contentLength = request.headers.get('content-length');
  const contentType = request.headers.get('content-type') || '';
  if (contentType.includes('application/json') && contentLength !== '0') {
    let parsed: unknown;
    try {
      const text = await request.text();
      if (new TextEncoder().encode(text).byteLength > MAX_ADMIN_BODY_BYTES) {
        return { status: 413, body: { error: 'Request body is too large.' } };
      }
      parsed = text.trim() ? JSON.parse(text) : {};
    } catch {
      return { status: 400, body: { error: 'Invalid JSON request body.' } };
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const rec = parsed as Record<string, unknown>;
      if (typeof rec.reason === 'string' && rec.reason.trim()) {
        reason = rec.reason.trim().slice(0, 500);
      }
      if (typeof rec.verifyEmail === 'string' && rec.verifyEmail.trim()) {
        verifyEmail = rec.verifyEmail.trim().toLowerCase();
      }
    }
  }

  const existing = await getSubmissionById(env.DB, submissionId);
  if (!existing) {
    return { status: 404, body: { error: `Submission ${submissionId} not found.` } };
  }

  if (verifyEmail && verifyEmail !== existing.email.toLowerCase()) {
    return {
      status: 409,
      body: {
        error: 'verifyEmail does not match the email address registered on this submission.',
      },
    };
  }

  const alreadyDeleted = existing.status === 'deleted';

  // Abort any in-flight multipart upload so orphaned parts don't linger in R2.
  if (
    existing.r2_upload_id &&
    (existing.status === 'pending' || existing.status === 'uploading')
  ) {
    try {
      const mp = env.BUCKET.resumeMultipartUpload(
        existing.r2_key,
        existing.r2_upload_id,
      );
      await mp.abort();
    } catch {
      // Ignore if upload was already completed or expired in R2.
    }
  }

  // Purge every object under submissions/<id>/ in R2.
  const prefix = existing.r2_prefix;
  if (!prefix.startsWith(`submissions/${existing.id}/`)) {
    return {
      status: 500,
      body: { error: 'Refusing to delete unexpected R2 prefix.' },
    };
  }

  const deletedKeys: string[] = [];
  let cursor: string | undefined;
  let guard = 0;

  while (guard < 1000) {
    guard += 1;
    const listed = await env.BUCKET.list({
      prefix,
      cursor,
      limit: 1000,
    });

    const keys = listed.objects.map((obj) => obj.key);
    if (keys.length > 0) {
      await env.BUCKET.delete(keys);
      deletedKeys.push(...keys);
    }

    if (!listed.truncated) {
      break;
    }
    cursor = listed.cursor;
  }

  const deletedAt = new Date().toISOString();
  await markSubmissionDeleted(env.DB, existing.id, deletedAt, reason);
  const updated = await getSubmissionById(env.DB, existing.id);

  return {
    status: 200,
    body: {
      deleted: true,
      alreadyDeleted,
      submissionId: existing.id,
      r2Prefix: prefix,
      deletedObjectsCount: deletedKeys.length,
      deletedKeys,
      submission: updated ? toPublicSubmission(updated) : null,
    },
  };
}
