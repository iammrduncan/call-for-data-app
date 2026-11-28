export type SubmissionStatus =
  | 'pending'
  | 'uploading'
  | 'completed'
  | 'aborted'
  | 'deleted';

export type UploadMode = 'single' | 'multipart';

export interface Env {
  DB: D1Database;
  BUCKET: R2Bucket;
  ASSETS?: Fetcher;

  ENVIRONMENT?: string;
  DEV_SKIP_TURNSTILE?: string;

  R2_BUCKET_NAME?: string;
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;

  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_EXPECTED_HOSTNAME?: string;

  ADMIN_API_TOKEN?: string;
  CONTACT_EMAIL?: string;

  MAX_UPLOAD_BYTES?: string;
  MAX_BATCH_FILES?: string;
  MULTIPART_THRESHOLD_BYTES?: string;
  PART_SIZE_BYTES?: string;
  PRESIGN_TTL_SECONDS?: string;
  MAX_SUBMISSIONS_PER_IP_PER_HOUR?: string;
  CONSENT_VERSION?: string;
  ALLOWED_ORIGIN?: string;
}

export interface AppConfig {
  environment: string;
  devSkipTurnstile: boolean;
  r2BucketName: string;
  turnstileSiteKey: string;
  turnstileExpectedHostname: string;
  contactEmail: string;
  maxUploadBytes: number;
  maxBatchFiles: number;
  multipartThresholdBytes: number;
  partSizeBytes: number;
  presignTtlSeconds: number;
  maxSubmissionsPerIpPerHour: number;
  allowedExtensions: readonly string[];
  consentVersion: string;
  consentText: string;
  allowedOrigin: string;
}

export interface SubmissionRow {
  id: string;
  handle: string;
  email: string;
  credit_opt_in: number;
  consent_version: string;
  consent_accepted_at: string;
  notes: string | null;
  filename: string;
  declared_size_bytes: number;
  uploaded_size_bytes: number | null;
  upload_mode: UploadMode;
  part_size_bytes: number | null;
  total_parts: number;
  r2_prefix: string;
  r2_key: string;
  r2_upload_id: string | null;
  r2_etag: string | null;
  upload_token_hash: string | null;
  upload_expires_at: string;
  requester_ip_hash: string | null;
  status: SubmissionStatus;
  created_at: string;
  completed_at: string | null;
  deleted_at: string | null;
  deletion_reason: string | null;
}

export interface PublicSubmission {
  id: string;
  handle: string;
  email: string;
  creditOptIn: boolean;
  consentVersion: string;
  consentAcceptedAt: string;
  notes: string | null;
  filename: string;
  declaredSizeBytes: number;
  uploadedSizeBytes: number | null;
  uploadMode: UploadMode;
  partSizeBytes: number | null;
  totalParts: number;
  r2Prefix: string;
  r2Key: string;
  r2Etag: string | null;
  status: SubmissionStatus;
  createdAt: string;
  completedAt: string | null;
  deletedAt: string | null;
  deletionReason: string | null;
}

export interface ReceiptPayload {
  submissionId: string;
  handle: string;
  email: string;
  creditOptIn: boolean;
  filename: string;
  declaredSizeBytes: number;
  uploadedSizeBytes: number | null;
  uploadMode: UploadMode;
  status: SubmissionStatus;
  r2Prefix: string;
  consentVersion: string;
  consentAcceptedAt: string;
  createdAt: string;
  completedAt: string | null;
  deletionInstructions: string;
}

export interface PresignedPartUrl {
  partNumber: number;
  url: string;
  expectedBytes: number;
  expiresAt: string;
}

export interface CompletedPartInput {
  partNumber: number;
  etag: string;
}
