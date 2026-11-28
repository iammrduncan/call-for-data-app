import type {
  PublicSubmission,
  SubmissionRow,
  SubmissionStatus,
} from './types.js';

export function toPublicSubmission(row: SubmissionRow): PublicSubmission {
  return {
    id: row.id,
    handle: row.handle,
    email: row.email,
    creditOptIn: Boolean(row.credit_opt_in),
    consentVersion: row.consent_version,
    consentAcceptedAt: row.consent_accepted_at,
    notes: row.notes,
    filename: row.filename,
    declaredSizeBytes: row.declared_size_bytes,
    uploadedSizeBytes: row.uploaded_size_bytes,
    uploadMode: row.upload_mode,
    partSizeBytes: row.part_size_bytes,
    totalParts: row.total_parts,
    r2Prefix: row.r2_prefix,
    r2Key: row.r2_key,
    r2Etag: row.r2_etag,
    status: row.status,
    createdAt: row.created_at,
    completedAt: row.completed_at,
    deletedAt: row.deleted_at,
    deletionReason: row.deletion_reason,
  };
}

export async function insertSubmission(
  db: D1Database,
  row: SubmissionRow,
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO submissions (
        id, handle, email, credit_opt_in, consent_version, consent_accepted_at, notes,
        filename, declared_size_bytes, uploaded_size_bytes,
        upload_mode, part_size_bytes, total_parts,
        r2_prefix, r2_key, r2_upload_id, r2_etag,
        upload_token_hash, upload_expires_at, requester_ip_hash,
        status, created_at, completed_at, deleted_at, deletion_reason
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?,
        ?, ?, ?,
        ?, ?, ?, ?, ?
      )`,
    )
    .bind(
      row.id,
      row.handle,
      row.email,
      row.credit_opt_in,
      row.consent_version,
      row.consent_accepted_at,
      row.notes,
      row.filename,
      row.declared_size_bytes,
      row.uploaded_size_bytes,
      row.upload_mode,
      row.part_size_bytes,
      row.total_parts,
      row.r2_prefix,
      row.r2_key,
      row.r2_upload_id,
      row.r2_etag,
      row.upload_token_hash,
      row.upload_expires_at,
      row.requester_ip_hash,
      row.status,
      row.created_at,
      row.completed_at,
      row.deleted_at,
      row.deletion_reason,
    )
    .run();
}

export async function getSubmissionById(
  db: D1Database,
  id: string,
): Promise<SubmissionRow | null> {
  const result = await db
    .prepare('SELECT * FROM submissions WHERE id = ?')
    .bind(id)
    .first<SubmissionRow>();
  return result ?? null;
}

export async function countRecentSubmissionsByIpHash(
  db: D1Database,
  ipHash: string,
  sinceIso: string,
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM submissions
       WHERE requester_ip_hash = ? AND created_at >= ?`,
    )
    .bind(ipHash, sinceIso)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

export async function markSubmissionUploading(
  db: D1Database,
  id: string,
): Promise<void> {
  await db
    .prepare(
      `UPDATE submissions
       SET status = 'uploading'
       WHERE id = ? AND status = 'pending'`,
    )
    .bind(id)
    .run();
}

export async function markSubmissionCompleted(
  db: D1Database,
  id: string,
  uploadedSizeBytes: number,
  r2Etag: string | null,
  completedAt: string,
): Promise<void> {
  await db
    .prepare(
      `UPDATE submissions
       SET status = 'completed',
           uploaded_size_bytes = ?,
           r2_etag = ?,
           completed_at = ?
       WHERE id = ? AND status IN ('pending', 'uploading')`,
    )
    .bind(uploadedSizeBytes, r2Etag, completedAt, id)
    .run();
}

export async function markSubmissionAborted(
  db: D1Database,
  id: string,
): Promise<void> {
  await db
    .prepare(
      `UPDATE submissions
       SET status = 'aborted',
           upload_token_hash = NULL
       WHERE id = ? AND status IN ('pending', 'uploading')`,
    )
    .bind(id)
    .run();
}

export async function deletePendingSubmission(
  db: D1Database,
  id: string,
): Promise<void> {
  await db
    .prepare(
      `DELETE FROM submissions
       WHERE id = ? AND status = 'pending'`,
    )
    .bind(id)
    .run();
}

export async function markSubmissionDeleted(
  db: D1Database,
  id: string,
  deletedAt: string,
  reason: string | null,
): Promise<void> {
  await db
    .prepare(
      `UPDATE submissions
       SET status = 'deleted',
           deleted_at = COALESCE(deleted_at, ?),
           deletion_reason = COALESCE(?, deletion_reason),
           upload_token_hash = NULL
       WHERE id = ?`,
    )
    .bind(deletedAt, reason, id)
    .run();
}

export interface ListSubmissionsFilters {
  id?: string;
  email?: string;
  handle?: string;
  status?: SubmissionStatus;
  limit?: number;
  offset?: number;
}

export async function listSubmissions(
  db: D1Database,
  filters: ListSubmissionsFilters,
): Promise<SubmissionRow[]> {
  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (filters.id) {
    clauses.push('id = ?');
    params.push(filters.id);
  }
  if (filters.email) {
    clauses.push('lower(email) = lower(?)');
    params.push(filters.email);
  }
  if (filters.handle) {
    clauses.push('lower(handle) = lower(?)');
    params.push(filters.handle);
  }
  if (filters.status) {
    clauses.push('status = ?');
    params.push(filters.status);
  }

  const limit = Math.min(Math.max(filters.limit ?? 50, 1), 200);
  const offset = Math.max(filters.offset ?? 0, 0);

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const sql = `SELECT * FROM submissions ${whereSql} ORDER BY created_at DESC LIMIT ? OFFSET ?`;

  const result = await db
    .prepare(sql)
    .bind(...params, limit, offset)
    .all<SubmissionRow>();

  return result.results ?? [];
}
