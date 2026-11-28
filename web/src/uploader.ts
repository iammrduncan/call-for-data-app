import {
  CallForDataApiClient,
  type PortalConfig,
  type Receipt,
} from './api.js';

export const DEFAULT_ALLOWED_EXTENSIONS = [
  '.tar.gz',
  '.tgz',
  '.zip',
  '.tar',
  '.tar.zst',
  '.tar.xz',
  '.jsonl',
] as const;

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
  const allowedExts = config.allowedExtensions?.length
    ? config.allowedExtensions
    : DEFAULT_ALLOWED_EXTENSIONS;
  if (!isAllowedArchiveFilename(file.name, allowedExts)) {
    return `Unsupported file type. Allowed formats: ${allowedExts.join(', ')} (.tar.gz recommended).`;
  }
  if (file.size <= 0) {
    return 'Selected file is empty (0 bytes).';
  }
  if (file.size > config.maxUploadBytes) {
    return `Selected file (${formatBytes(file.size)}) exceeds the ${formatBytes(config.maxUploadBytes)} per-upload limit.`;
  }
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

  emit({
    phase: 'initializing',
    uploadedBytes: 0,
    completedParts: 0,
    totalParts: 1,
    message: 'Verifying Turnstile & creating submission record…',
  });

  const created = await api.createSubmission(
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

  const { submissionId, uploadToken } = created;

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
