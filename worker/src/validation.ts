import { ALLOWED_UPLOAD_EXTENSIONS, MAX_MULTIPART_PARTS } from './config.js';
import type { AppConfig, CompletedPartInput } from './types.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export interface ValidatedSubmissionMetadata {
  handle: string;
  email: string;
  creditOptIn: boolean;
  notes: string | null;
  consentVersion: string;
  turnstileToken: string;
}

export interface ValidatedBatchFile {
  filename: string;
  sizeBytes: number;
}

export interface ValidatedCreateSubmission extends ValidatedSubmissionMetadata {
  filename: string;
  sizeBytes: number;
}

export interface ValidatedCreateBatch extends ValidatedSubmissionMetadata {
  files: ValidatedBatchFile[];
}

export function isAllowedUploadFilename(
  filename: string,
  allowedExtensions: readonly string[] = ALLOWED_UPLOAD_EXTENSIONS,
): boolean {
  const lower = filename.toLowerCase();
  return allowedExtensions.some((ext) => lower.endsWith(ext) && lower.length > ext.length);
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; status: number; error: string };

export function sanitizeFilename(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Take only the basename if a client sends a path.
  const base = trimmed.split(/[/\\]/).pop() ?? '';
  if (!base || base === '.' || base === '..') return null;

  const cleaned = base
    .replace(/\.\.+/g, '.')
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^[._-]+/, '');

  if (!cleaned) return null;
  return cleaned.slice(0, 180);
}

function validateSubmissionMetadata(
  input: Record<string, unknown>,
  config: AppConfig,
): ValidationResult<ValidatedSubmissionMetadata> {
  const handle = typeof input.handle === 'string' ? input.handle.trim() : '';
  if (!handle || handle.length > 80) {
    return {
      ok: false,
      status: 400,
      error: 'handle is required and must be between 1 and 80 characters.',
    };
  }

  const email =
    typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    return {
      ok: false,
      status: 400,
      error: 'A valid email address is required.',
    };
  }

  if (input.consentAccepted !== true) {
    return {
      ok: false,
      status: 400,
      error: 'Explicit consent (consentAccepted: true) is required before uploading.',
    };
  }

  if (
    input.secretsScrubbedConfirmed !== undefined &&
    input.secretsScrubbedConfirmed !== true
  ) {
    return {
      ok: false,
      status: 400,
      error: 'You must confirm that secrets have been scrubbed before uploading.',
    };
  }

  const consentVersion =
    typeof input.consentVersion === 'string' && input.consentVersion.trim()
      ? input.consentVersion.trim()
      : config.consentVersion;
  if (consentVersion !== config.consentVersion) {
    return {
      ok: false,
      status: 400,
      error: `Outdated consent version. Expected ${config.consentVersion}.`,
    };
  }

  let notes: string | null = null;
  if (input.notes !== undefined && input.notes !== null) {
    if (typeof input.notes !== 'string') {
      return { ok: false, status: 400, error: 'notes must be a string.' };
    }
    const trimmedNotes = input.notes.trim();
    if (trimmedNotes.length > 2000) {
      return {
        ok: false,
        status: 400,
        error: 'notes must be 2000 characters or fewer.',
      };
    }
    notes = trimmedNotes || null;
  }

  const creditOptIn = input.creditOptIn === true;
  const turnstileToken =
    typeof input.turnstileToken === 'string' ? input.turnstileToken : '';

  return {
    ok: true,
    value: {
      handle,
      email,
      creditOptIn,
      notes,
      consentVersion,
      turnstileToken,
    },
  };
}

function validateFileSpec(
  input: Record<string, unknown>,
  config: AppConfig,
  labelPrefix = '',
): ValidationResult<ValidatedBatchFile> {
  if (typeof input.filename !== 'string') {
    return { ok: false, status: 400, error: `${labelPrefix}filename is required.` };
  }
  const filename = sanitizeFilename(input.filename);
  if (!filename) {
    return {
      ok: false,
      status: 400,
      error: `${labelPrefix}filename is invalid after sanitization.`,
    };
  }
  if (!isAllowedUploadFilename(filename, config.allowedExtensions)) {
    return {
      ok: false,
      status: 400,
      error: `${labelPrefix}Unsupported file type. Allowed archive/trace formats: ${config.allowedExtensions.join(', ')} (.tar.gz recommended).`,
    };
  }

  const sizeBytes = input.sizeBytes;
  if (
    typeof sizeBytes !== 'number' ||
    !Number.isSafeInteger(sizeBytes) ||
    sizeBytes <= 0
  ) {
    return {
      ok: false,
      status: 400,
      error: `${labelPrefix}sizeBytes must be a positive integer.`,
    };
  }

  if (sizeBytes > config.maxUploadBytes) {
    return {
      ok: false,
      status: 413,
      error: `${labelPrefix}Upload size (${sizeBytes} bytes) exceeds the maximum allowed limit of ${config.maxUploadBytes} bytes.`,
    };
  }

  const totalPartsIfMultipart = Math.ceil(sizeBytes / config.partSizeBytes);
  if (totalPartsIfMultipart > MAX_MULTIPART_PARTS) {
    return {
      ok: false,
      status: 413,
      error: `${labelPrefix}Upload requires ${totalPartsIfMultipart} parts, exceeding the S3/R2 limit of ${MAX_MULTIPART_PARTS} parts.`,
    };
  }

  return {
    ok: true,
    value: {
      filename,
      sizeBytes,
    },
  };
}

export function validateCreateSubmissionInput(
  body: unknown,
  config: AppConfig,
): ValidationResult<ValidatedCreateSubmission> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, status: 400, error: 'Request body must be a JSON object.' };
  }

  const input = body as Record<string, unknown>;
  const meta = validateSubmissionMetadata(input, config);
  if (!meta.ok) return meta;

  const file = validateFileSpec(input, config);
  if (!file.ok) return file;

  return {
    ok: true,
    value: {
      ...meta.value,
      ...file.value,
    },
  };
}

export function validateCreateBatchInput(
  body: unknown,
  config: AppConfig,
): ValidationResult<ValidatedCreateBatch> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, status: 400, error: 'Request body must be a JSON object.' };
  }

  const input = body as Record<string, unknown>;
  const meta = validateSubmissionMetadata(input, config);
  if (!meta.ok) return meta;

  if (!Array.isArray(input.files) || input.files.length === 0) {
    return {
      ok: false,
      status: 400,
      error: 'files must be a non-empty array of archive files.',
    };
  }

  if (input.files.length > config.maxBatchFiles) {
    return {
      ok: false,
      status: 400,
      error: `Too many files in one batch (maximum ${config.maxBatchFiles} files per submission).`,
    };
  }

  const validatedFiles: ValidatedBatchFile[] = [];
  for (let i = 0; i < input.files.length; i += 1) {
    const item = input.files[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return {
        ok: false,
        status: 400,
        error: `File #${i + 1}: each entry in files must be an object with filename and sizeBytes.`,
      };
    }
    const res = validateFileSpec(
      item as Record<string, unknown>,
      config,
      `File #${i + 1}: `,
    );
    if (!res.ok) return res;
    validatedFiles.push(res.value);
  }

  return {
    ok: true,
    value: {
      ...meta.value,
      files: validatedFiles,
    },
  };
}

export function computeExpectedPartSize(
  declaredSizeBytes: number,
  partSizeBytes: number,
  totalParts: number,
  partNumber: number,
): number {
  if (
    !Number.isInteger(partNumber) ||
    partNumber < 1 ||
    partNumber > totalParts
  ) {
    throw new Error(
      `partNumber ${partNumber} is out of range (expected 1..${totalParts})`,
    );
  }
  if (partNumber < totalParts) {
    return partSizeBytes;
  }
  const remaining = declaredSizeBytes - (totalParts - 1) * partSizeBytes;
  if (remaining <= 0 || remaining > partSizeBytes) {
    throw new Error('Computed invalid final part size');
  }
  return remaining;
}

export function validatePartNumbersRequest(
  body: unknown,
  totalParts: number,
): ValidationResult<number[]> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, status: 400, error: 'Request body must be a JSON object.' };
  }
  const raw = (body as Record<string, unknown>).partNumbers;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 100) {
    return {
      ok: false,
      status: 400,
      error: 'partNumbers must be a non-empty array of at most 100 part numbers.',
    };
  }
  const seen = new Set<number>();
  const validated: number[] = [];
  for (const item of raw) {
    if (
      typeof item !== 'number' ||
      !Number.isInteger(item) ||
      item < 1 ||
      item > totalParts
    ) {
      return {
        ok: false,
        status: 400,
        error: `Invalid partNumber: must be an integer between 1 and ${totalParts}.`,
      };
    }
    if (!seen.has(item)) {
      seen.add(item);
      validated.push(item);
    }
  }
  validated.sort((a, b) => a - b);
  return { ok: true, value: validated };
}

/**
 * Normalize a multipart part ETag for Cloudflare Workers' native R2 binding.
 *
 * S3-compatible presigned `UploadPart` responses return HTTP `ETag` headers
 * wrapped in double quotes (e.g. `"5f363e0e..."`), whereas Workers'
 * `R2MultipartUpload.complete()` matches against the raw unquoted hex string
 * and rejects quoted values with error 10025 (InvalidPart).
 */
export function normalizePartEtag(raw: string): string {
  let cleaned = raw.trim();
  if (cleaned.startsWith('W/') || cleaned.startsWith('w/')) {
    cleaned = cleaned.slice(2).trim();
  }
  if (cleaned.length >= 2 && cleaned.startsWith('"') && cleaned.endsWith('"')) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned;
}

export function validateCompletedParts(
  parts: unknown,
  totalParts: number,
): ValidationResult<CompletedPartInput[]> {
  if (!Array.isArray(parts) || parts.length !== totalParts) {
    return {
      ok: false,
      status: 400,
      error: `parts must contain exactly ${totalParts} completed parts.`,
    };
  }

  const byPart = new Map<number, string>();
  for (const item of parts) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, status: 400, error: 'Each part must be an object.' };
    }
    const rec = item as Record<string, unknown>;
    const partNumber = rec.partNumber;
    const etag = typeof rec.etag === 'string' ? normalizePartEtag(rec.etag) : '';
    if (
      typeof partNumber !== 'number' ||
      !Number.isInteger(partNumber) ||
      partNumber < 1 ||
      partNumber > totalParts
    ) {
      return {
        ok: false,
        status: 400,
        error: `Invalid partNumber in parts list (expected 1..${totalParts}).`,
      };
    }
    if (!etag) {
      return {
        ok: false,
        status: 400,
        error: `Missing etag for part ${partNumber}.`,
      };
    }
    if (byPart.has(partNumber)) {
      return {
        ok: false,
        status: 400,
        error: `Duplicate partNumber ${partNumber}.`,
      };
    }
    byPart.set(partNumber, etag);
  }

  const ordered: CompletedPartInput[] = [];
  for (let n = 1; n <= totalParts; n += 1) {
    const etag = byPart.get(n);
    if (!etag) {
      return {
        ok: false,
        status: 400,
        error: `Missing partNumber ${n} in completion payload.`,
      };
    }
    ordered.push({ partNumber: n, etag });
  }

  return { ok: true, value: ordered };
}
