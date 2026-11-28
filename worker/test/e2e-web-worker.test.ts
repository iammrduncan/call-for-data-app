import { afterEach, describe, expect, it } from 'vitest';
import { CallForDataApiClient } from '../../web/src/api.js';
import {
  UploadAbortedError,
  uploadBatchSubmissions,
  uploadSubmission,
  type PutBlobFn,
} from '../../web/src/uploader.js';
import { DEFAULT_CONSENT_VERSION } from '../src/config.js';
import { createHandler } from '../src/index.js';
import { TURNSTILE_VERIFY_URL } from '../src/turnstile.js';
import type { Env } from '../src/types.js';
import { MockD1Database, MockR2Bucket } from './mocks.js';

function makeFakeFile(name: string, size: number) {
  const bytes = new Uint8Array(size);
  for (let i = 0; i < size; i += 1) bytes[i] = i % 251;
  return {
    name,
    size,
    slice: (start?: number, end?: number) => new Blob([bytes.subarray(start, end)]),
  };
}

describe('End-to-end web uploader <-> Worker API <-> SQLite D1 <-> R2 integration', () => {
  let db: MockD1Database | null = null;

  afterEach(() => {
    db?.close();
    db = null;
  });

  function buildFullStack() {
    db = new MockD1Database();
    const bucket = new MockR2Bucket();
    const env: Env = {
      DB: db as unknown as D1Database,
      BUCKET: bucket as unknown as R2Bucket,
      ENVIRONMENT: 'production',
      R2_BUCKET_NAME: 'call-for-data-raw',
      R2_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
      R2_ACCESS_KEY_ID: 'r2-access-key',
      R2_SECRET_ACCESS_KEY: 'r2-secret-key',
      TURNSTILE_SITE_KEY: '0x4AAAAAA_site',
      TURNSTILE_SECRET_KEY: '0x4AAAAAA_secret',
      ADMIN_API_TOKEN: 'e2e_admin_token_9f8e7d6c5b4a32109876543210fedcba',
      CONTACT_EMAIL: 'delete@inkling.ai',
      MAX_UPLOAD_BYTES: String(10 * 1024 * 1024 * 1024),
      // Lower multipart threshold for fast in-memory E2E test (5 MiB is S3/R2 min part size)
      MULTIPART_THRESHOLD_BYTES: String(5 * 1024 * 1024),
      PART_SIZE_BYTES: String(5 * 1024 * 1024),
      PRESIGN_TTL_SECONDS: '3600',
      CONSENT_VERSION: DEFAULT_CONSENT_VERSION,
    };

    let turnstileCount = 0;
    const handler = createHandler({
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === TURNSTILE_VERIFY_URL) {
          turnstileCount += 1;
          return new Response(JSON.stringify({ success: true }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        throw new Error(`Unexpected outbound fetch: ${url}`);
      },
    });

    const workerFetch: typeof fetch = async (input, init) => {
      const path = typeof input === 'string' ? input : input.toString();
      const fullUrl = path.startsWith('http')
        ? path
        : `https://data.inkling.ai${path}`;
      const req = new Request(fullUrl, init) as unknown as Parameters<
        NonNullable<ExportedHandler<Env>['fetch']>
      >[0];
      return handler.fetch!(req, env, {} as ExecutionContext);
    };

    // Simulated R2 edge validating SigV4 presigned query params and storing into MockR2Bucket.
    let part2FailedOnce = false;
    const putBlobImpl: PutBlobFn = async ({ url, blob, onProgress }) => {
      const parsed = new URL(url);
      expect(parsed.searchParams.get('X-Amz-Algorithm')).toBe('AWS4-HMAC-SHA256');
      expect(parsed.searchParams.get('X-Amz-Signature')).toMatch(/^[0-9a-f]{64}$/);
      expect(parsed.searchParams.get('X-Amz-SignedHeaders')).toBe('content-length;host');

      // Path is /<bucket>/<key...>
      const prefix = `/${env.R2_BUCKET_NAME}/`;
      expect(parsed.pathname.startsWith(prefix)).toBe(true);
      const r2Key = decodeURIComponent(parsed.pathname.slice(prefix.length));

      const uploadId = parsed.searchParams.get('uploadId');
      const partNumberRaw = parsed.searchParams.get('partNumber');

      if (uploadId && partNumberRaw) {
        const partNumber = Number(partNumberRaw);
        if (partNumber === 2 && !part2FailedOnce) {
          part2FailedOnce = true;
          throw new Error('Simulated R2 transient hiccup on part 2');
        }
        const etag = `"r2-e2e-part-${partNumber}"`;
        bucket.recordUploadedPart(uploadId, partNumber, blob.size, etag);
        onProgress(blob.size);
        return { etag };
      }

      bucket.putTestObject(r2Key, blob.size, '"r2-e2e-single"');
      onProgress(blob.size);
      return { etag: '"r2-e2e-single"' };
    };

    return {
      db,
      bucket,
      env,
      workerFetch,
      putBlobImpl,
      getTurnstileCount: () => turnstileCount,
    };
  }

  it('runs full single-PUT upload from web uploader through Worker + D1 + R2 and then admin deletion', async () => {
    const { bucket, env, workerFetch, putBlobImpl } = buildFullStack();
    const api = new CallForDataApiClient({ fetchImpl: workerFetch });
    const config = await api.getConfig();

    const receipt = await uploadSubmission({
      api,
      config,
      form: {
        handle: 'e2e_single_dev',
        email: 'single@example.com',
        creditOptIn: true,
        notes: 'Small Triton trace',
        secretsScrubbedChecked: true,
        filesReviewedChecked: true,
        consentAccepted: true,
        turnstileToken: 'turnstile-ok',
      },
      file: makeFakeFile('triton-small.tar.gz', 64 * 1024),
      putBlobImpl,
      sleepImpl: async () => {},
    });

    expect(receipt.status).toBe('completed');
    expect(receipt.uploadMode).toBe('single');
    expect(receipt.creditOptIn).toBe(true);
    expect(receipt.uploadedSizeBytes).toBe(64 * 1024);
    expect(bucket.objects.has(`${receipt.r2Prefix}triton-small.tar.gz`)).toBe(true);

    // Process deletion via admin endpoint
    const delRes = await workerFetch(
      `/api/admin/submissions/${receipt.submissionId}/delete`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${env.ADMIN_API_TOKEN}`,
        },
        body: JSON.stringify({
          verifyEmail: 'single@example.com',
          reason: 'E2E deletion verification',
        }),
      },
    );
    expect(delRes.status).toBe(200);
    const delBody = (await delRes.json()) as {
      deletedObjectsCount: number;
      submission: { status: string };
    };
    expect(delBody.deletedObjectsCount).toBe(1);
    expect(delBody.submission.status).toBe('deleted');
    expect(bucket.objects.size).toBe(0);
  });

  it('runs full 3-part multipart upload with retry from web uploader through Worker + D1 + R2', async () => {
    const { bucket, workerFetch, putBlobImpl } = buildFullStack();
    const api = new CallForDataApiClient({ fetchImpl: workerFetch });
    const config = await api.getConfig();

    const fileSize = 5 * 1024 * 1024 * 2 + 123_456; // 2 full 5 MiB parts + 123,456 B final part
    const receipt = await uploadSubmission({
      api,
      config,
      form: {
        handle: 'e2e_mp_dev',
        email: 'multipart@example.com',
        notes: 'Multi-GB style chunked upload',
        secretsScrubbedChecked: true,
        filesReviewedChecked: true,
        consentAccepted: true,
        turnstileToken: 'turnstile-ok',
      },
      file: makeFakeFile('cuda-sessions.tar.gz', fileSize),
      putBlobImpl,
      sleepImpl: async () => {},
      concurrency: 2,
      partsBatchSize: 2,
    });

    expect(receipt.status).toBe('completed');
    expect(receipt.uploadMode).toBe('multipart');
    expect(receipt.uploadedSizeBytes).toBe(fileSize);
    expect(bucket.objects.get(`${receipt.r2Prefix}cuda-sessions.tar.gz`)?.size).toBe(
      fileSize,
    );
  });

  it('aborts cleanly across web uploader -> Worker -> D1 + R2 when cancelled mid-upload', async () => {
    const { bucket, env, workerFetch } = buildFullStack();
    const api = new CallForDataApiClient({ fetchImpl: workerFetch });
    const config = await api.getConfig();
    const controller = new AbortController();

    await expect(
      uploadSubmission({
        api,
        config,
        form: {
          handle: 'e2e_abort_dev',
          email: 'abort@example.com',
          notes: '',
          secretsScrubbedChecked: true,
          filesReviewedChecked: true,
          consentAccepted: true,
          turnstileToken: 'turnstile-ok',
        },
        file: makeFakeFile('cancelled.tar.gz', 6 * 1024 * 1024),
        signal: controller.signal,
        putBlobImpl: async () => {
          controller.abort();
          throw new UploadAbortedError();
        },
        sleepImpl: async () => {},
      }),
    ).rejects.toThrow(UploadAbortedError);

    expect(bucket.objects.size).toBe(0);
    const listRes = await workerFetch('/api/admin/submissions?status=aborted', {
      headers: { authorization: `Bearer ${env.ADMIN_API_TOKEN}` },
    });
    const listData = (await listRes.json()) as {
      submissions: Array<{ handle: string; status: string }>;
    };
    expect(listData.submissions).toHaveLength(1);
    expect(listData.submissions[0]!.handle).toBe('e2e_abort_dev');
    expect(listData.submissions[0]!.status).toBe('aborted');
  });

  it('uploads a 3-file mixed single+multipart batch end-to-end with Turnstile verified once', async () => {
    const { bucket, workerFetch, putBlobImpl, getTurnstileCount } = buildFullStack();
    const api = new CallForDataApiClient({ fetchImpl: workerFetch });
    const config = await api.getConfig();
    expect(config.maxBatchFiles).toBe(10);

    const mpSize = 5 * 1024 * 1024 + 42_000;
    const result = await uploadBatchSubmissions({
      api,
      config,
      form: {
        handle: 'e2e_batch_dev',
        email: 'batch-e2e@example.com',
        creditOptIn: true,
        notes: 'Multi-pack upload',
        secretsScrubbedChecked: true,
        filesReviewedChecked: true,
        consentAccepted: true,
        turnstileToken: 'turnstile-batch-ok',
      },
      files: [
        makeFakeFile('pack01.tar.gz', 32 * 1024),
        makeFakeFile('pack02.tar.gz', mpSize),
        makeFakeFile('pack03.jsonl', 8 * 1024),
      ],
      putBlobImpl,
      sleepImpl: async () => {},
      concurrency: 2,
    });

    expect(getTurnstileCount()).toBe(1);
    expect(result.aborted).toBe(false);
    expect(result.failedCount).toBe(0);
    expect(result.receipts).toHaveLength(3);
    expect(result.receipts.map((r) => r.uploadMode)).toEqual([
      'single',
      'multipart',
      'single',
    ]);
    expect(bucket.objects.size).toBe(3);
    expect(
      bucket.objects.get(`${result.receipts[1]!.r2Prefix}pack02.tar.gz`)?.size,
    ).toBe(mpSize);
  });

  it('cancelling mid-batch preserves completed receipts and aborts active + remaining queued files in D1 + R2', async () => {
    const { bucket, env, workerFetch, putBlobImpl } = buildFullStack();
    const api = new CallForDataApiClient({ fetchImpl: workerFetch });
    const config = await api.getConfig();
    const controller = new AbortController();

    let putCalls = 0;
    const cancelOnSecondFile: PutBlobFn = async (params) => {
      putCalls += 1;
      if (putCalls === 1) {
        return putBlobImpl(params);
      }
      controller.abort();
      throw new UploadAbortedError();
    };

    const result = await uploadBatchSubmissions({
      api,
      config,
      form: {
        handle: 'e2e_batch_abort',
        email: 'batch-abort@example.com',
        notes: '',
        secretsScrubbedChecked: true,
        filesReviewedChecked: true,
        consentAccepted: true,
        turnstileToken: 'turnstile-ok',
      },
      files: [
        makeFakeFile('pack01.tar.gz', 16 * 1024),
        makeFakeFile('pack02.tar.gz', 6 * 1024 * 1024),
        makeFakeFile('pack03.tar.gz', 6 * 1024 * 1024),
      ],
      signal: controller.signal,
      putBlobImpl: cancelOnSecondFile,
      sleepImpl: async () => {},
    });

    expect(result.aborted).toBe(true);
    expect(result.receipts).toHaveLength(1);
    expect(result.items.map((it) => it.status)).toEqual([
      'completed',
      'aborted',
      'aborted',
    ]);
    expect(bucket.objects.size).toBe(1);

    const abortedRes = await workerFetch('/api/admin/submissions?status=aborted', {
      headers: { authorization: `Bearer ${env.ADMIN_API_TOKEN}` },
    });
    const abortedData = (await abortedRes.json()) as { count: number };
    expect(abortedData.count).toBe(2);
  });
});
