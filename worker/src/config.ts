import type { AppConfig, Env } from './types.js';

export const DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
export const DEFAULT_MULTIPART_THRESHOLD_BYTES = 50 * 1024 * 1024; // 50 MiB
export const DEFAULT_PART_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB
export const MIN_PART_SIZE_BYTES = 5 * 1024 * 1024; // 5 MiB (S3/R2 minimum)
export const MAX_PART_SIZE_BYTES = 5 * 1024 * 1024 * 1024; // 5 GiB (S3/R2 maximum)
export const MAX_MULTIPART_PARTS = 10_000;
export const DEFAULT_PRESIGN_TTL_SECONDS = 3600; // 1 hour
export const MIN_PRESIGN_TTL_SECONDS = 60;
export const MAX_PRESIGN_TTL_SECONDS = 3600;
export const DEFAULT_MAX_SUBMISSIONS_PER_IP_PER_HOUR = 10;
export const MIN_ADMIN_TOKEN_LENGTH = 32;
export const DEFAULT_CONSENT_VERSION = '2026-11-v1';

export const CANONICAL_CONSENT_TEXT =
  'I confirm that I have the right to share these files and have scrubbed API keys, credentials, and private secrets before uploading. ' +
  'I grant permission to store, filter, process, and transform this submission into post-training datasets for Inkling 2 Mini and related kernel/inference coding agents. ' +
  'I understand that I can request deletion of my raw uploaded data at any time using my Submission ID and registered email, after which all files under my submission prefix will be purged from R2 and excluded from future training runs. ' +
  'I also understand that any data already incorporated into a trained model checkpoint cannot be retroactively removed from that checkpoint.';

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || Number.isNaN(parsed)) return fallback;
  return Math.min(Math.max(parsed, min), max);
}

function sanitizeAllowedOrigin(raw: string | undefined): string {
  const trimmed = (raw || '').trim().replace(/\/+$/, '');
  // Wildcard CORS is forbidden on an API that accepts Bearer upload/admin tokens.
  if (!trimmed || trimmed === '*') return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

export function loadConfig(env: Env): AppConfig {
  const environment = (env.ENVIRONMENT || 'production').trim().toLowerCase();
  const devSkipTurnstile =
    environment === 'development' &&
    (env.DEV_SKIP_TURNSTILE || '').trim().toLowerCase() === 'true';

  const maxUploadBytes = parsePositiveInt(
    env.MAX_UPLOAD_BYTES,
    DEFAULT_MAX_UPLOAD_BYTES,
    1024,
    100 * 1024 * 1024 * 1024,
  );
  const partSizeBytes = parsePositiveInt(
    env.PART_SIZE_BYTES,
    DEFAULT_PART_SIZE_BYTES,
    MIN_PART_SIZE_BYTES,
    MAX_PART_SIZE_BYTES,
  );
  const multipartThresholdBytes = parsePositiveInt(
    env.MULTIPART_THRESHOLD_BYTES,
    DEFAULT_MULTIPART_THRESHOLD_BYTES,
    MIN_PART_SIZE_BYTES,
    maxUploadBytes,
  );
  const presignTtlSeconds = parsePositiveInt(
    env.PRESIGN_TTL_SECONDS,
    DEFAULT_PRESIGN_TTL_SECONDS,
    MIN_PRESIGN_TTL_SECONDS,
    MAX_PRESIGN_TTL_SECONDS,
  );
  const maxSubmissionsPerIpPerHour = parsePositiveInt(
    env.MAX_SUBMISSIONS_PER_IP_PER_HOUR,
    DEFAULT_MAX_SUBMISSIONS_PER_IP_PER_HOUR,
    1,
    1000,
  );

  return {
    environment,
    devSkipTurnstile,
    r2BucketName: (env.R2_BUCKET_NAME || 'call-for-data-raw').trim(),
    turnstileSiteKey: (env.TURNSTILE_SITE_KEY || '').trim(),
    turnstileExpectedHostname: (env.TURNSTILE_EXPECTED_HOSTNAME || '')
      .trim()
      .toLowerCase(),
    contactEmail: (env.CONTACT_EMAIL || 'data-requests@example.com').trim(),
    maxUploadBytes,
    multipartThresholdBytes,
    partSizeBytes,
    presignTtlSeconds,
    maxSubmissionsPerIpPerHour,
    consentVersion: (env.CONSENT_VERSION || DEFAULT_CONSENT_VERSION).trim(),
    consentText: CANONICAL_CONSENT_TEXT,
    allowedOrigin: sanitizeAllowedOrigin(env.ALLOWED_ORIGIN),
  };
}

export function buildDeletionInstructions(
  submissionId: string,
  contactEmail: string,
): string {
  return (
    `Save your Submission ID (${submissionId}). To request deletion of your raw data later, ` +
    `email ${contactEmail} from the same email address you used on this form and include your Submission ID. ` +
    `We will purge all files under submissions/${submissionId}/ from R2 and mark the submission deleted in D1. ` +
    `Note: data already baked into a trained model checkpoint cannot be removed from that checkpoint.`
  );
}
