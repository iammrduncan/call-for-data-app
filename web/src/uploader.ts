import {
  CallForDataApiClient,
  type CreateSubmissionResponse,
  type PortalConfig,
  type Receipt,
} from './api.js';

export const DEFAULT_MAX_BATCH_FILES = 10;

export const DEFAULT_ALLOWED_EXTENSIONS = [
  '.tar.gz',
  '.tgz',
  '.zip',
  '.tar',
  '.tar.zst',
  '.tar.xz',
  '.jsonl',
] as const;

export interface QueuedFileLike {
  name: string;
  size: number;
  lastModified?: number;
}

export function fileDedupeKey(file: QueuedFileLike): string {
  return `${file.name}\0${file.size}\0${file.lastModified ?? 0}`;
}

export function mergeQueuedFiles<T extends QueuedFileLike>(
  existing: readonly T[],
  incoming: Iterable<T>,
): { files: T[]; addedCount: number; skippedDuplicates: number } {
  const seen = new Set(existing.map(fileDedupeKey));
  const merged = [...existing];
  let addedCount = 0;
  let skippedDuplicates = 0;

  for (const file of incoming) {
    const key = fileDedupeKey(file);
    if (seen.has(key)) {
      skippedDuplicates += 1;
      continue;
    }
    seen.add(key);
    merged.push(file);
    addedCount += 1;
  }

  return { files: merged, addedCount, skippedDuplicates };
}

export interface SubmissionFormState {
  handle: string;
  email: string;
  creditOptIn?: boolean;
  notes: string;
  secretsScrubbedChecked: boolean;
  filesReviewedChecked: boolean;
  consentAccepted: boolean;
  turnstileToken: string;
}

export function isAllowedArchiveFilename(
  filename: string,
  allowedExtensions: readonly string[] = DEFAULT_ALLOWED_EXTENSIONS,
): boolean {
  const lower = filename.trim().toLowerCase();
  return allowedExtensions.some((ext) => lower.endsWith(ext) && lower.length > ext.length);
}

export interface UploadProgressSnapshot {
  phase: 'initializing' | 'uploading' | 'completing' | 'completed' | 'aborted';
  submissionId?: string;
  mode?: 'single' | 'multipart';
  uploadedBytes: number;
  totalBytes: number;
  percent: number;
  bytesPerSecond: number;
  etaSeconds: number | null;
  completedParts: number;
  totalParts: number;
  message: string;
}

export type BatchFileStatus =
  | 'queued'
  | 'uploading'
  | 'completing'
  | 'completed'
  | 'failed'
  | 'aborted';

export interface BatchFileProgress {
  index: number;
  filename: string;
  sizeBytes: number;
  submissionId?: string;
  mode?: 'single' | 'multipart';
  status: BatchFileStatus;
  uploadedBytes: number;
  percent: number;
  message: string;
  receipt?: Receipt;
  error?: string;
}

export interface BatchUploadProgressSnapshot {
  phase: 'initializing' | 'uploading' | 'completed' | 'aborted';
  activeIndex: number;
  completedCount: number;
  failedCount: number;
  totalFiles: number;
  uploadedBytes: number;
  totalBytes: number;
  percent: number;
  bytesPerSecond: number;
  etaSeconds: number | null;
  message: string;
  files: BatchFileProgress[];
}

export interface BatchUploadResult {
  items: BatchFileProgress[];
  receipts: Receipt[];
  failedCount: number;
  aborted: boolean;
}

export interface PutBlobResult {
  etag: string | null;
}

export type PutBlobFn = (params: {
  url: string;
  blob: Blob;
  onProgress: (loadedBytes: number) => void;
  signal?: AbortSignal;
}) => Promise<PutBlobResult>;

export interface UploadFileLike {
  name: string;
  size: number;
  slice: (start?: number, end?: number) => Blob;
}

export interface UploadSubmissionOptions {
  api: CallForDataApiClient;
  config: PortalConfig;
  form: SubmissionFormState;
  file: UploadFileLike;
  onProgress?: (snapshot: UploadProgressSnapshot) => void;
  signal?: AbortSignal;
  putBlobImpl: PutBlobFn;
  sleepImpl?: (ms: number) => Promise<void>;
  maxRetries?: number;
  concurrency?: number;
  partsBatchSize?: number;
}

export interface UploadBatchSubmissionsOptions {
  api: CallForDataApiClient;
  config: PortalConfig;
  form: SubmissionFormState;
  files: readonly UploadFileLike[];
  onProgress?: (snapshot: BatchUploadProgressSnapshot) => void;
  signal?: AbortSignal;
  putBlobImpl: PutBlobFn;
  sleepImpl?: (ms: number) => Promise<void>;
  maxRetries?: number;
  concurrency?: number;
  partsBatchSize?: number;
}

export class UploadAbortedError extends Error {
  constructor(message = 'Upload was cancelled by user.') {
    super(message);
    this.name = 'UploadAbortedError';
  }
}

export class UploadHttpError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = 'UploadHttpError';
  }
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function getMaxBatchFiles(config: PortalConfig | null): number {
  const configured = config?.maxBatchFiles;
  if (typeof configured === 'number' && Number.isInteger(configured) && configured >= 1) {
    return configured;
  }
  return DEFAULT_MAX_BATCH_FILES;
}

export function validateSingleFile(
  file: { name: string; size: number },
  config: PortalConfig,
  includeFilename = false,
): string | null {
  const prefix = includeFilename ? `${file.name}: ` : '';
  const allowedExts = config.allowedExtensions?.length
    ? config.allowedExtensions
    : DEFAULT_ALLOWED_EXTENSIONS;
  if (!isAllowedArchiveFilename(file.name, allowedExts)) {
    return `${prefix}Unsupported file type. Allowed formats: ${allowedExts.join(', ')} (.tar.gz recommended).`;
  }
  if (file.size <= 0) {
    return `${prefix}Selected file is empty (0 bytes).`;
  }
  if (file.size > config.maxUploadBytes) {
    return `${prefix}Selected file (${formatBytes(file.size)}) exceeds the ${formatBytes(config.maxUploadBytes)} per-upload limit.`;
  }
  return null;
}

export function validateFileSelection(
  files: ReadonlyArray<{ name: string; size: number }>,
  config: PortalConfig,
): string | null {
  if (files.length === 0) {
    return 'Please select at least one archive file to upload.';
  }
  const maxBatch = getMaxBatchFiles(config);
  if (files.length > maxBatch) {
    return `You can upload at most ${maxBatch} files in one batch (${files.length} selected). Remove ${files.length - maxBatch} file(s) to continue.`;
  }
  const includeName = files.length > 1;
  for (const file of files) {
    const err = validateSingleFile(file, config, includeName);
    if (err) return err;
  }
  return null;
}

export function validateSubmissionForm(
  form: SubmissionFormState,
  file: { name: string; size: number } | null,
  config: PortalConfig,
): string | null {
  if (!form.secretsScrubbedChecked || !form.filesReviewedChecked) {
    return 'Please complete the Pre-Upload Secrets Hygiene Checklist before uploading.';
  }
  const handle = form.handle.trim();
  if (!handle || handle.length > 80) {
    return 'Please enter a handle or display name (1–80 characters).';
  }
  const email = form.email.trim();
  if (!email || !EMAIL_REGEX.test(email)) {
    return 'Please enter a valid email address (used for deletion requests).';
  }
  if (!file) {
    return 'Please select an archive file to upload.';
  }
  const fileError = validateSingleFile(file, config, false);
  if (fileError) return fileError;
  if (!form.consentAccepted) {
    return 'You must explicitly agree to the data use and deletion consent terms.';
  }
  if (config.turnstileEnabled && !form.turnstileToken.trim()) {
    return 'Please complete the Cloudflare Turnstile verification challenge.';
  }
  return null;
}

export function validateBatchSubmissionForm(
  form: SubmissionFormState,
  files: ReadonlyArray<{ name: string; size: number }>,
  config: PortalConfig,
): string | null {
  if (!form.secretsScrubbedChecked || !form.filesReviewedChecked) {
    return 'Please complete the Pre-Upload Secrets Hygiene Checklist before uploading.';
  }
  const handle = form.handle.trim();
  if (!handle || handle.length > 80) {
    return 'Please enter a handle or display name (1–80 characters).';
  }
  const email = form.email.trim();
  if (!email || !EMAIL_REGEX.test(email)) {
    return 'Please enter a valid email address (used for deletion requests).';
  }
  const filesError = validateFileSelection(files, config);
  if (filesError) return filesError;
  if (!form.consentAccepted) {
    return 'You must explicitly agree to the data use and deletion consent terms.';
  }
  if (config.turnstileEnabled && !form.turnstileToken.trim()) {
    return 'Please complete the Cloudflare Turnstile verification challenge.';
  }
  return null;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${idx === 0 ? value : value.toFixed(2)} ${units[idx]}`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—';
  const rounded = Math.ceil(seconds);
  if (rounded < 60) return `${rounded}s`;
  const mins = Math.floor(rounded / 60);
  const secs = rounded % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function buildReceiptDownload(receipt: Receipt): {
  filename: string;
  content: string;
  mimeType: string;
} {
  return {
    filename: `receipt-${receipt.submissionId}.json`,
    content: JSON.stringify(receipt, null, 2) + '\n',
    mimeType: 'application/json;charset=utf-8',
  };
}

export function buildBatchReceiptsDownload(
  receipts: readonly Receipt[],
  now: Date = new Date(),
): {
  filename: string;
  content: string;
  mimeType: string;
} {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  return {
    filename: `receipts-batch-${stamp}.json`,
    content:
      JSON.stringify(
        {
          count: receipts.length,
          generatedAt: now.toISOString(),
          receipts,
        },
        null,
        2,
      ) + '\n',
    mimeType: 'application/json;charset=utf-8',
  };
}

function isRetryableError(err: unknown): boolean {
  if (err instanceof UploadAbortedError) return false;
  if (err instanceof UploadHttpError) {
    return err.status === 408 || err.status === 429 || err.status >= 500;
  }
  return true;
}

async function defaultSleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function uploadInitializedSubmission(params: {
  api: CallForDataApiClient;
  created: CreateSubmissionResponse;
  file: UploadFileLike;
  onProgress?: (snapshot: UploadProgressSnapshot) => void;
  signal?: AbortSignal;
  putBlobImpl: PutBlobFn;
  sleepImpl: (ms: number) => Promise<void>;
  maxRetries: number;
  concurrency: number;
  partsBatchSize: number;
  startedAt: number;
}): Promise<Receipt> {
  const {
    api,
    created,
    file,
    onProgress,
    signal,
    putBlobImpl,
    sleepImpl,
    maxRetries,
    concurrency,
    partsBatchSize,
    startedAt,
  } = params;

  const { submissionId, uploadToken } = created;

  const emit = (
    partial: Omit<
      UploadProgressSnapshot,
      'totalBytes' | 'percent' | 'bytesPerSecond' | 'etaSeconds'
    >,
  ) => {
    const elapsedSec = Math.max((Date.now() - startedAt) / 1000, 0.1);
    const uploadedBytes = Math.min(partial.uploadedBytes, file.size);
    const percent =
      file.size > 0 ? Math.min(100, (uploadedBytes / file.size) * 100) : 100;
    const bytesPerSecond = uploadedBytes / elapsedSec;
    const remaining = Math.max(0, file.size - uploadedBytes);
    const etaSeconds =
      bytesPerSecond > 1 ? remaining / bytesPerSecond : null;

    onProgress?.({
      ...partial,
      uploadedBytes,
      totalBytes: file.size,
      percent,
      bytesPerSecond,
      etaSeconds,
    });
  };

  const abortOnServer = async () => {
    try {
      await api.abortSubmission(submissionId, uploadToken);
    } catch {
      // Best-effort abort cleanup on server.
    }
  };

  const withRetry = async <T>(
    label: string,
    op: (attempt: number) => Promise<T>,
  ): Promise<T> => {
    let attempt = 0;
    for (;;) {
      if (signal?.aborted) {
        throw new UploadAbortedError();
      }
      try {
        return await op(attempt);
      } catch (err) {
        attempt += 1;
        if (!isRetryableError(err) || attempt > maxRetries) {
          throw err;
        }
        const delayMs = Math.min(1000 * 2 ** (attempt - 1), 8000);
        emit({
          phase: 'uploading',
          submissionId,
          mode: created.uploadMode,
          uploadedBytes: currentUploadedBytes(),
          completedParts: completedPartsCount,
          totalParts: totalPartsCount,
          message: `Transient error on ${label} — retrying (attempt ${attempt}/${maxRetries})…`,
        });
        await sleepImpl(delayMs);
      }
    }
  };

  const partProgress = new Map<number, number>();
  let completedPartsCount = 0;
  const totalPartsCount =
    created.uploadMode === 'multipart' ? created.totalParts : 1;

  const currentUploadedBytes = (): number => {
    let sum = 0;
    for (const v of partProgress.values()) sum += v;
    return sum;
  };

  try {
    if (created.uploadMode === 'single') {
      emit({
        phase: 'uploading',
        submissionId,
        mode: 'single',
        uploadedBytes: 0,
        completedParts: 0,
        totalParts: 1,
        message: 'Uploading file directly to private R2 bucket…',
      });

      const fullBlob = file.slice(0, file.size);
      await withRetry('single upload', async () => {
        partProgress.set(1, 0);
        await putBlobImpl({
          url: created.uploadUrl,
          blob: fullBlob,
          signal,
          onProgress: (loaded) => {
            partProgress.set(1, loaded);
            emit({
              phase: 'uploading',
              submissionId,
              mode: 'single',
              uploadedBytes: currentUploadedBytes(),
              completedParts: 0,
              totalParts: 1,
              message: 'Uploading archive directly to R2…',
            });
          },
        });
      });

      completedPartsCount = 1;
      partProgress.set(1, file.size);

      emit({
        phase: 'completing',
        submissionId,
        mode: 'single',
        uploadedBytes: file.size,
        completedParts: 1,
        totalParts: 1,
        message: 'Verifying upload and generating receipt…',
      });

      await api.completeSubmission(submissionId, uploadToken, undefined, signal);
    } else {
      const { partSizeBytes, totalParts } = created;
      const completedParts: Array<{ partNumber: number; etag: string }> = [];

      // Request presigned part URLs in batches and upload with bounded concurrency.
      const presignedQueue: Array<{
        partNumber: number;
        url: string;
        expectedBytes: number;
      }> = [];

      for (let startPart = 1; startPart <= totalParts; startPart += partsBatchSize) {
        if (signal?.aborted) {
          throw new UploadAbortedError();
        }
        const batchNums: number[] = [];
        const endPart = Math.min(totalParts, startPart + partsBatchSize - 1);
        for (let p = startPart; p <= endPart; p += 1) {
          batchNums.push(p);
        }

        const signedBatch = await api.requestPartUrls(
          submissionId,
          uploadToken,
          batchNums,
          signal,
        );
        presignedQueue.push(...signedBatch.parts);

        let nextIndex = 0;
        const workerCount = Math.min(concurrency, presignedQueue.length);

        const runWorker = async () => {
          while (nextIndex < presignedQueue.length) {
            const idx = nextIndex;
            nextIndex += 1;
            const part = presignedQueue[idx]!;
            const startByte = (part.partNumber - 1) * partSizeBytes;
            const endByte = Math.min(file.size, startByte + partSizeBytes);
            const slice = file.slice(startByte, endByte);

            let currentUrl = part.url;
            const res = await withRetry(`part ${part.partNumber}/${totalParts}`, async (attempt) => {
              partProgress.set(part.partNumber, 0);
              // Refresh presigned URL on retry in case of expiry or edge hiccup.
              if (attempt > 0) {
                const refreshed = await api.requestPartUrls(
                  submissionId,
                  uploadToken,
                  [part.partNumber],
                  signal,
                );
                if (refreshed.parts[0]) {
                  currentUrl = refreshed.parts[0].url;
                }
              }

              const putRes = await putBlobImpl({
                url: currentUrl,
                blob: slice,
                signal,
                onProgress: (loaded) => {
                  partProgress.set(part.partNumber, loaded);
                  emit({
                    phase: 'uploading',
                    submissionId,
                    mode: 'multipart',
                    uploadedBytes: currentUploadedBytes(),
                    completedParts: completedPartsCount,
                    totalParts,
                    message: `Uploading multipart chunks (${completedPartsCount}/${totalParts} complete)…`,
                  });
                },
              });

              if (!putRes.etag) {
                throw new Error(
                  `R2 response for part ${part.partNumber} did not expose an ETag header (verify R2 CORS ExposeHeaders includes ETag).`,
                );
              }
              return putRes.etag;
            });

            completedParts.push({ partNumber: part.partNumber, etag: res });
            completedPartsCount += 1;
            partProgress.set(part.partNumber, slice.size);

            emit({
              phase: 'uploading',
              submissionId,
              mode: 'multipart',
              uploadedBytes: currentUploadedBytes(),
              completedParts: completedPartsCount,
              totalParts,
              message: `Uploaded part ${completedPartsCount} of ${totalParts}…`,
            });
          }
        };

        await Promise.all(
          Array.from({ length: workerCount }, () => runWorker()),
        );
        presignedQueue.length = 0;
      }

      completedParts.sort((a, b) => a.partNumber - b.partNumber);

      emit({
        phase: 'completing',
        submissionId,
        mode: 'multipart',
        uploadedBytes: file.size,
        completedParts: totalParts,
        totalParts,
        message: 'Finalizing multipart upload in R2 and generating receipt…',
      });

      await api.completeSubmission(
        submissionId,
        uploadToken,
        completedParts,
        signal,
      );
    }

    const { receipt } = await api.getReceipt(submissionId, uploadToken, signal);
    emit({
      phase: 'completed',
      submissionId,
      mode: created.uploadMode,
      uploadedBytes: file.size,
      completedParts: totalPartsCount,
      totalParts: totalPartsCount,
      message: 'Upload complete!',
    });
    return receipt;
  } catch (err) {
    if (err instanceof UploadAbortedError || signal?.aborted) {
      await abortOnServer();
      emit({
        phase: 'aborted',
        submissionId,
        mode: created.uploadMode,
        uploadedBytes: currentUploadedBytes(),
        completedParts: completedPartsCount,
        totalParts: totalPartsCount,
        message: 'Upload aborted and cleaned up.',
      });
      throw new UploadAbortedError();
    }
    throw err;
  }
}

export async function uploadSubmission(
  options: UploadSubmissionOptions,
): Promise<Receipt> {
  const {
    api,
    config,
    form,
    file,
    onProgress,
    signal,
    putBlobImpl,
    sleepImpl = defaultSleep,
    maxRetries = 3,
    concurrency = 3,
    partsBatchSize = 10,
  } = options;

  const validationError = validateSubmissionForm(form, file, config);
  if (validationError) {
    throw new Error(validationError);
  }

  const startedAt = Date.now();
  onProgress?.({
    phase: 'initializing',
    uploadedBytes: 0,
    totalBytes: file.size,
    percent: 0,
    bytesPerSecond: 0,
    etaSeconds: null,
    completedParts: 0,
    totalParts: 1,
    message: 'Verifying Turnstile & creating submission record…',
  });

  let created: CreateSubmissionResponse;
  try {
    created = await api.createSubmission(
      {
        handle: form.handle.trim(),
        email: form.email.trim(),
        creditOptIn: Boolean(form.creditOptIn),
        notes: form.notes.trim() || undefined,
        filename: file.name,
        sizeBytes: file.size,
        consentAccepted: form.consentAccepted,
        consentVersion: config.consentVersion,
        secretsScrubbedConfirmed:
          form.secretsScrubbedChecked && form.filesReviewedChecked,
        turnstileToken: form.turnstileToken,
      },
      signal,
    );
  } catch (err) {
    if (signal?.aborted) {
      throw new UploadAbortedError();
    }
    throw err;
  }

  return uploadInitializedSubmission({
    api,
    created,
    file,
    onProgress,
    signal,
    putBlobImpl,
    sleepImpl,
    maxRetries,
    concurrency,
    partsBatchSize,
    startedAt,
  });
}

export async function uploadBatchSubmissions(
  options: UploadBatchSubmissionsOptions,
): Promise<BatchUploadResult> {
  const {
    api,
    config,
    form,
    files,
    onProgress,
    signal,
    putBlobImpl,
    sleepImpl = defaultSleep,
    maxRetries = 3,
    concurrency = 3,
    partsBatchSize = 10,
  } = options;

  const validationError = validateBatchSubmissionForm(form, files, config);
  if (validationError) {
    throw new Error(validationError);
  }

  const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
  const startedAt = Date.now();

  const items: BatchFileProgress[] = files.map((file, index) => ({
    index,
    filename: file.name,
    sizeBytes: file.size,
    status: 'queued',
    uploadedBytes: 0,
    percent: 0,
    message: 'Queued',
  }));

  const emitBatch = (
    phase: BatchUploadProgressSnapshot['phase'],
    activeIndex: number,
    message: string,
  ) => {
    const elapsedSec = Math.max((Date.now() - startedAt) / 1000, 0.1);
    const completedCount = items.filter((it) => it.status === 'completed').length;
    const failedCount = items.filter((it) => it.status === 'failed').length;
    const uploadedBytes = Math.min(
      totalBytes,
      items.reduce((sum, it) => sum + it.uploadedBytes, 0),
    );
    const activeUploadedBytes = items.reduce(
      (sum, it) => (it.status === 'failed' || it.status === 'aborted' ? sum : sum + it.uploadedBytes),
      0,
    );
    const activeTotalBytes = items.reduce(
      (sum, it) => (it.status === 'failed' || it.status === 'aborted' ? sum : sum + it.sizeBytes),
      0,
    );
    const percent =
      totalBytes > 0 ? Math.min(100, (uploadedBytes / totalBytes) * 100) : 100;
    const bytesPerSecond = uploadedBytes / elapsedSec;
    const remaining = Math.max(0, activeTotalBytes - activeUploadedBytes);
    const etaSeconds = bytesPerSecond > 1 ? remaining / bytesPerSecond : null;

    onProgress?.({
      phase,
      activeIndex,
      completedCount,
      failedCount,
      totalFiles: files.length,
      uploadedBytes,
      totalBytes,
      percent,
      bytesPerSecond,
      etaSeconds,
      message,
      files: items.map((it) => ({ ...it })),
    });
  };

  emitBatch(
    'initializing',
    0,
    files.length === 1
      ? 'Verifying Turnstile & creating submission record…'
      : `Verifying Turnstile & initializing batch of ${files.length} files…`,
  );

  let createdList: CreateSubmissionResponse[];
  try {
    if (files.length === 1) {
      const onlyFile = files[0]!;
      const singleCreated = await api.createSubmission(
        {
          handle: form.handle.trim(),
          email: form.email.trim(),
          creditOptIn: Boolean(form.creditOptIn),
          notes: form.notes.trim() || undefined,
          filename: onlyFile.name,
          sizeBytes: onlyFile.size,
          consentAccepted: form.consentAccepted,
          consentVersion: config.consentVersion,
          secretsScrubbedConfirmed:
            form.secretsScrubbedChecked && form.filesReviewedChecked,
          turnstileToken: form.turnstileToken,
        },
        signal,
      );
      createdList = [singleCreated];
    } else {
      const batchCreated = await api.createBatchSubmissions(
        {
          handle: form.handle.trim(),
          email: form.email.trim(),
          creditOptIn: Boolean(form.creditOptIn),
          notes: form.notes.trim() || undefined,
          files: files.map((f) => ({ filename: f.name, sizeBytes: f.size })),
          consentAccepted: form.consentAccepted,
          consentVersion: config.consentVersion,
          secretsScrubbedConfirmed:
            form.secretsScrubbedChecked && form.filesReviewedChecked,
          turnstileToken: form.turnstileToken,
        },
        signal,
      );
      createdList = batchCreated.submissions;
    }
  } catch (err) {
    if (signal?.aborted) {
      throw new UploadAbortedError();
    }
    throw err;
  }

  if (createdList.length !== files.length) {
    throw new Error(
      `Server returned ${createdList.length} submission records for ${files.length} files.`,
    );
  }

  for (let i = 0; i < createdList.length; i += 1) {
    items[i]!.submissionId = createdList[i]!.submissionId;
    items[i]!.mode = createdList[i]!.uploadMode;
  }

  const receipts: Receipt[] = [];
  let aborted = false;

  for (let i = 0; i < files.length; i += 1) {
    const file = files[i]!;
    const created = createdList[i]!;
    const item = items[i]!;

    if (signal?.aborted) {
      aborted = true;
      for (let j = i; j < files.length; j += 1) {
        items[j]!.status = 'aborted';
        items[j]!.message = 'Cancelled.';
        try {
          await api.abortSubmission(
            createdList[j]!.submissionId,
            createdList[j]!.uploadToken,
          );
        } catch {
          // Best-effort abort cleanup for remaining queued submissions.
        }
      }
      break;
    }

    item.status = 'uploading';
    item.message = 'Starting upload…';
    emitBatch(
      'uploading',
      i,
      files.length === 1
        ? `Uploading ${file.name}…`
        : `File ${i + 1} of ${files.length}: uploading ${file.name}…`,
    );

    try {
      const receipt = await uploadInitializedSubmission({
        api,
        created,
        file,
        signal,
        putBlobImpl,
        sleepImpl,
        maxRetries,
        concurrency,
        partsBatchSize,
        startedAt: Date.now(),
        onProgress: (snap) => {
          item.uploadedBytes = snap.uploadedBytes;
          item.percent = snap.percent;
          item.status =
            snap.phase === 'completing'
              ? 'completing'
              : snap.phase === 'completed'
                ? 'completed'
                : snap.phase === 'aborted'
                  ? 'aborted'
                  : 'uploading';
          item.message = snap.message;
          emitBatch(
            'uploading',
            i,
            files.length === 1
              ? snap.message
              : `File ${i + 1} of ${files.length} (${file.name}): ${snap.message}`,
          );
        },
      });

      item.status = 'completed';
      item.uploadedBytes = file.size;
      item.percent = 100;
      item.message = 'Completed';
      item.receipt = receipt;
      receipts.push(receipt);

      emitBatch(
        'uploading',
        i,
        files.length === 1
          ? 'Upload complete!'
          : `Completed ${receipts.length} of ${files.length} files…`,
      );
    } catch (err) {
      if (err instanceof UploadAbortedError || signal?.aborted) {
        aborted = true;
        item.status = 'aborted';
        item.message = 'Cancelled.';
        for (let j = i + 1; j < files.length; j += 1) {
          items[j]!.status = 'aborted';
          items[j]!.message = 'Cancelled.';
          try {
            await api.abortSubmission(
              createdList[j]!.submissionId,
              createdList[j]!.uploadToken,
            );
          } catch {
            // Best-effort abort cleanup for remaining queued submissions.
          }
        }
        break;
      }

      // Non-abort error on this file: clean up its server upload, record failure, and continue remaining files.
      try {
        await api.abortSubmission(created.submissionId, created.uploadToken);
      } catch {
        // Best-effort cleanup of failed file on server.
      }
      const errMsg =
        err instanceof Error ? err.message : 'Upload failed unexpectedly.';
      item.status = 'failed';
      item.error = errMsg;
      item.message = `Failed: ${errMsg}`;
      emitBatch(
        'uploading',
        i,
        `File ${i + 1} of ${files.length} (${file.name}) failed — continuing remaining files…`,
      );
    }
  }

  const failedCount = items.filter((it) => it.status === 'failed').length;

  if (aborted) {
    emitBatch(
      'aborted',
      Math.max(0, items.findIndex((it) => it.status === 'aborted')),
      receipts.length > 0
        ? `Cancelled. ${receipts.length} completed file(s) preserved.`
        : 'Upload cancelled and aborted on the server.',
    );
    if (receipts.length === 0) {
      throw new UploadAbortedError();
    }
    return { items, receipts, failedCount, aborted: true };
  }

  emitBatch(
    'completed',
    files.length - 1,
    failedCount > 0
      ? `Finished: ${receipts.length} completed, ${failedCount} failed.`
      : files.length === 1
        ? 'Upload complete!'
        : `All ${receipts.length} files uploaded!`,
  );

  return { items, receipts, failedCount, aborted: false };
}
