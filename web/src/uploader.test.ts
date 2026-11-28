import { describe, expect, it } from 'vitest';
import {
  CallForDataApiClient,
  type PortalConfig,
  type Receipt,
} from './api.js';
import {
  buildBatchReceiptsDownload,
  buildReceiptDownload,
  formatBytes,
  formatDuration,
  mergeQueuedFiles,
  UploadAbortedError,
  UploadHttpError,
  uploadBatchSubmissions,
  uploadSubmission,
  validateBatchSubmissionForm,
  validateFileSelection,
  validateSubmissionForm,
  type PutBlobFn,
  type SubmissionFormState,
  type UploadProgressSnapshot,
} from './uploader.js';

const TEST_CONFIG: PortalConfig = {
  turnstileSiteKey: '0x4AAAAAA_site',
  turnstileEnabled: true,
  maxUploadBytes: 10 * 1024 * 1024 * 1024,
  multipartThresholdBytes: 100,
  partSizeBytes: 50,
  presignTtlSeconds: 3600,
  consentVersion: '2026-11-v1',
  consentText: 'Test consent text including checkpoint disclaimer.',
  contactEmail: 'delete@inkling.ai',
};

function validForm(overrides: Partial<SubmissionFormState> = {}): SubmissionFormState {
  return {
    handle: 'triton_dev',
    email: 'triton@example.com',
    notes: 'FP8 kernel traces',
    secretsScrubbedChecked: true,
    filesReviewedChecked: true,
    consentAccepted: true,
    turnstileToken: 'tok_turnstile_ok',
    ...overrides,
  };
}

function makeFakeFile(name: string, size: number) {
  const bytes = new Uint8Array(size);
  for (let i = 0; i < size; i += 1) bytes[i] = i % 251;
  return {
    name,
    size,
    slice: (start?: number, end?: number) => new Blob([bytes.subarray(start, end)]),
  };
}

describe('web form validation & helpers', () => {
  it('enforces secrets checklist, consent, email, file size cap, and Turnstile token', () => {
    const file = makeFakeFile('traces.tar.gz', 1024);

    expect(
      validateSubmissionForm(validForm({ secretsScrubbedChecked: false }), file, TEST_CONFIG),
    ).toMatch(/Checklist/i);

    expect(
      validateSubmissionForm(validForm({ filesReviewedChecked: false }), file, TEST_CONFIG),
    ).toMatch(/Checklist/i);

    expect(
      validateSubmissionForm(validForm({ consentAccepted: false }), file, TEST_CONFIG),
    ).toMatch(/consent/i);

    expect(
      validateSubmissionForm(validForm({ turnstileToken: '' }), file, TEST_CONFIG),
    ).toMatch(/Turnstile/i);

    expect(
      validateSubmissionForm(
        validForm(),
        { name: 'too-big.tar.gz', size: TEST_CONFIG.maxUploadBytes + 1 },
        TEST_CONFIG,
      ),
    ).toMatch(/exceeds/i);

    expect(
      validateSubmissionForm(
        validForm(),
        { name: 'video.mp4', size: 1024 },
        TEST_CONFIG,
      ),
    ).toMatch(/Unsupported file type/i);

    expect(
      validateSubmissionForm(
        validForm(),
        { name: 'session.jsonl', size: 1024 },
        TEST_CONFIG,
      ),
    ).toBeNull();

    expect(validateSubmissionForm(validForm(), file, TEST_CONFIG)).toBeNull();
  });

  it('formats bytes, duration, and downloadable receipt JSON cleanly', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(10 * 1024 * 1024 * 1024)).toBe('10.00 GiB');
    expect(formatDuration(42)).toBe('42s');
    expect(formatDuration(125)).toBe('2m 5s');

    const receipt: Receipt = {
      submissionId: 'sub_test_123',
      handle: 'triton_dev',
      email: 'triton@example.com',
      filename: 'traces.tar.gz',
      declaredSizeBytes: 80,
      uploadedSizeBytes: 80,
      uploadMode: 'single',
      status: 'completed',
      r2Prefix: 'submissions/sub_test_123/',
      consentVersion: '2026-11-v1',
      consentAcceptedAt: '2026-11-28T10:00:00Z',
      createdAt: '2026-11-28T10:00:00Z',
      completedAt: '2026-11-28T10:01:00Z',
      deletionInstructions: 'Email delete@inkling.ai with sub_test_123',
    };

    const dl = buildReceiptDownload(receipt);
    expect(dl.filename).toBe('receipt-sub_test_123.json');
    expect(JSON.parse(dl.content)).toEqual(receipt);
  });
});

describe('web uploader end-to-end API wiring', () => {
  it('executes single-PUT flow with retry and fetches final receipt', async () => {
    const calls: string[] = [];
    const expectedReceipt: Receipt = {
      submissionId: 'sub_single_1',
      handle: 'triton_dev',
      email: 'triton@example.com',
      filename: 'small.tar.gz',
      declaredSizeBytes: 80,
      uploadedSizeBytes: 80,
      uploadMode: 'single',
      status: 'completed',
      r2Prefix: 'submissions/sub_single_1/',
      consentVersion: '2026-11-v1',
      consentAcceptedAt: '2026-11-28T10:00:00Z',
      createdAt: '2026-11-28T10:00:00Z',
      completedAt: '2026-11-28T10:00:05Z',
      deletionInstructions: 'Email delete@inkling.ai with sub_single_1',
    };

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      calls.push(`${init?.method ?? 'GET'} ${url}`);

      if (url === '/api/submissions' && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            submissionId: 'sub_single_1',
            uploadToken: 'tok_single',
            uploadMode: 'single',
            r2Prefix: 'submissions/sub_single_1/',
            r2Key: 'submissions/sub_single_1/small.tar.gz',
            expiresAt: '2026-11-28T11:00:00Z',
            uploadUrl: 'https://r2.example/presigned-single',
            signedHeaders: ['content-length', 'host'],
            deletionInstructions: expectedReceipt.deletionInstructions,
          }),
          { status: 201 },
        );
      }
      if (url === '/api/submissions/sub_single_1/complete' && init?.method === 'POST') {
        return new Response(JSON.stringify({ receipt: expectedReceipt }), { status: 200 });
      }
      if (url === '/api/submissions/sub_single_1/receipt' && init?.method === 'GET') {
        return new Response(JSON.stringify({ receipt: expectedReceipt }), { status: 200 });
      }
      throw new Error(`Unexpected API call: ${url}`);
    };

    let putAttempts = 0;
    const putBlobImpl: PutBlobFn = async ({ blob, onProgress }) => {
      putAttempts += 1;
      if (putAttempts === 1) {
        throw new UploadHttpError('Transient 503', 503);
      }
      onProgress(blob.size);
      return { etag: '"single-etag"' };
    };

    const snapshots: UploadProgressSnapshot[] = [];
    const receipt = await uploadSubmission({
      api: new CallForDataApiClient({ fetchImpl }),
      config: TEST_CONFIG,
      form: validForm(),
      file: makeFakeFile('small.tar.gz', 80),
      putBlobImpl,
      sleepImpl: async () => {},
      onProgress: (s) => snapshots.push(s),
    });

    expect(receipt).toEqual(expectedReceipt);
    expect(putAttempts).toBe(2);
    expect(calls).toEqual([
      'POST /api/submissions',
      'POST /api/submissions/sub_single_1/complete',
      'GET /api/submissions/sub_single_1/receipt',
    ]);
    expect(snapshots[snapshots.length - 1]!.phase).toBe('completed');
    expect(snapshots[snapshots.length - 1]!.percent).toBe(100);
  });

  it('executes multipart upload with chunk retries, refreshed presigned URLs, progress, and complete', async () => {
    const calls: string[] = [];
    let completedPartsSent: Array<{ partNumber: number; etag: string }> = [];

    const expectedReceipt: Receipt = {
      submissionId: 'sub_mp_1',
      handle: 'triton_dev',
      email: 'triton@example.com',
      filename: 'big.tar.gz',
      declaredSizeBytes: 125,
      uploadedSizeBytes: 125,
      uploadMode: 'multipart',
      status: 'completed',
      r2Prefix: 'submissions/sub_mp_1/',
      consentVersion: '2026-11-v1',
      consentAcceptedAt: '2026-11-28T10:00:00Z',
      createdAt: '2026-11-28T10:00:00Z',
      completedAt: '2026-11-28T10:01:00Z',
      deletionInstructions: 'Email delete@inkling.ai with sub_mp_1',
    };

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      calls.push(`${init?.method ?? 'GET'} ${url}`);

      if (url === '/api/submissions') {
        return new Response(
          JSON.stringify({
            submissionId: 'sub_mp_1',
            uploadToken: 'tok_mp',
            uploadMode: 'multipart',
            r2Prefix: 'submissions/sub_mp_1/',
            r2Key: 'submissions/sub_mp_1/big.tar.gz',
            partSizeBytes: 50,
            totalParts: 3,
            expiresAt: '2026-11-28T11:00:00Z',
            deletionInstructions: expectedReceipt.deletionInstructions,
          }),
          { status: 201 },
        );
      }
      if (url === '/api/submissions/sub_mp_1/parts') {
        const body = JSON.parse(String(init?.body)) as { partNumbers: number[] };
        return new Response(
          JSON.stringify({
            submissionId: 'sub_mp_1',
            parts: body.partNumbers.map((n) => ({
              partNumber: n,
              url: `https://r2.example/part/${n}`,
              expectedBytes: n < 3 ? 50 : 25,
              expiresAt: '2026-11-28T11:00:00Z',
            })),
          }),
          { status: 200 },
        );
      }
      if (url === '/api/submissions/sub_mp_1/complete') {
        const body = JSON.parse(String(init?.body)) as {
          parts: Array<{ partNumber: number; etag: string }>;
        };
        completedPartsSent = body.parts;
        return new Response(JSON.stringify({ receipt: expectedReceipt }), { status: 200 });
      }
      if (url === '/api/submissions/sub_mp_1/receipt') {
        return new Response(JSON.stringify({ receipt: expectedReceipt }), { status: 200 });
      }
      throw new Error(`Unexpected API call: ${url}`);
    };

    const uploadedSizes = new Map<number, number>();
    let failedPart2Once = false;
    const putBlobImpl: PutBlobFn = async ({ url, blob, onProgress }) => {
      const partNum = Number(url.split('/').pop());
      if (partNum === 2 && !failedPart2Once) {
        failedPart2Once = true;
        throw new Error('Simulated transient network drop on part 2');
      }
      uploadedSizes.set(partNum, blob.size);
      onProgress(blob.size);
      return { etag: `"etag-${partNum}"` };
    };

    const receipt = await uploadSubmission({
      api: new CallForDataApiClient({ fetchImpl }),
      config: TEST_CONFIG,
      form: validForm(),
      file: makeFakeFile('big.tar.gz', 125),
      putBlobImpl,
      sleepImpl: async () => {},
      concurrency: 2,
      partsBatchSize: 2,
    });

    expect(receipt).toEqual(expectedReceipt);
    expect(failedPart2Once).toBe(true);
    expect(uploadedSizes.get(1)).toBe(50);
    expect(uploadedSizes.get(2)).toBe(50);
    expect(uploadedSizes.get(3)).toBe(25);
    expect(completedPartsSent).toEqual([
      { partNumber: 1, etag: '"etag-1"' },
      { partNumber: 2, etag: '"etag-2"' },
      { partNumber: 3, etag: '"etag-3"' },
    ]);
    expect(calls).toContain('POST /api/submissions/sub_mp_1/parts');
    expect(calls).toContain('POST /api/submissions/sub_mp_1/complete');
    expect(calls).toContain('GET /api/submissions/sub_mp_1/receipt');
  });

  it('calls /api/submissions/:id/abort when user cancels an in-flight multipart upload', async () => {
    let abortCalled = false;
    const controller = new AbortController();

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/submissions') {
        return new Response(
          JSON.stringify({
            submissionId: 'sub_abort_1',
            uploadToken: 'tok_abort',
            uploadMode: 'multipart',
            r2Prefix: 'submissions/sub_abort_1/',
            r2Key: 'submissions/sub_abort_1/big.tar.gz',
            partSizeBytes: 50,
            totalParts: 3,
            expiresAt: '2026-11-28T11:00:00Z',
            deletionInstructions: 'n/a',
          }),
          { status: 201 },
        );
      }
      if (url === '/api/submissions/sub_abort_1/parts') {
        return new Response(
          JSON.stringify({
            submissionId: 'sub_abort_1',
            parts: [
              { partNumber: 1, url: 'https://r2.example/part/1', expectedBytes: 50, expiresAt: '2026-11-28T11:00:00Z' },
              { partNumber: 2, url: 'https://r2.example/part/2', expectedBytes: 50, expiresAt: '2026-11-28T11:00:00Z' },
              { partNumber: 3, url: 'https://r2.example/part/3', expectedBytes: 25, expiresAt: '2026-11-28T11:00:00Z' },
            ],
          }),
          { status: 200 },
        );
      }
      if (url === '/api/submissions/sub_abort_1/abort' && init?.method === 'POST') {
        abortCalled = true;
        return new Response(
          JSON.stringify({ aborted: true, submissionId: 'sub_abort_1', status: 'aborted' }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected call: ${url}`);
    };

    const putBlobImpl: PutBlobFn = async () => {
      controller.abort();
      throw new UploadAbortedError();
    };

    await expect(
      uploadSubmission({
        api: new CallForDataApiClient({ fetchImpl }),
        config: TEST_CONFIG,
        form: validForm(),
        file: makeFakeFile('big.tar.gz', 125),
        signal: controller.signal,
        putBlobImpl,
        sleepImpl: async () => {},
      }),
    ).rejects.toThrow(UploadAbortedError);

    expect(abortCalled).toBe(true);
  });

  it('merges queued files additively with deduplication, validates batches, and builds batch receipt bundles', () => {
    const f1 = { name: 'pack01.tar.gz', size: 100, lastModified: 1000 };
    const f2 = { name: 'pack02.tar.gz', size: 200, lastModified: 2000 };
    const f1Dup = { name: 'pack01.tar.gz', size: 100, lastModified: 1000 };
    const f1Newer = { name: 'pack01.tar.gz', size: 100, lastModified: 3000 };

    const first = mergeQueuedFiles([], [f1, f2]);
    expect(first.addedCount).toBe(2);
    expect(first.skippedDuplicates).toBe(0);

    const second = mergeQueuedFiles(first.files, [f1Dup, f1Newer]);
    expect(second.addedCount).toBe(1);
    expect(second.skippedDuplicates).toBe(1);
    expect(second.files).toHaveLength(3);

    expect(validateFileSelection([], TEST_CONFIG)).toMatch(/at least one/i);
    expect(
      validateFileSelection(
        Array.from({ length: 11 }, (_, i) => ({ name: `p${i}.tar.gz`, size: 10 })),
        TEST_CONFIG,
      ),
    ).toMatch(/at most 10 files/i);
    expect(
      validateBatchSubmissionForm(
        validForm(),
        [
          { name: 'ok.tar.gz', size: 100 },
          { name: 'bad.bin', size: 100 },
        ],
        TEST_CONFIG,
      ),
    ).toMatch(/bad\.bin: Unsupported file type/i);
    expect(
      validateBatchSubmissionForm(validForm(), [f1, f2], TEST_CONFIG),
    ).toBeNull();

    const bundle = buildBatchReceiptsDownload(
      [
        {
          submissionId: 'sub_1',
          handle: 'dev',
          email: 'dev@example.com',
          filename: 'pack01.tar.gz',
          declaredSizeBytes: 100,
          uploadedSizeBytes: 100,
          uploadMode: 'single',
          status: 'completed',
          r2Prefix: 'submissions/sub_1/',
          consentVersion: '2026-11-v2',
          consentAcceptedAt: '2026-11-28T10:00:00Z',
          createdAt: '2026-11-28T10:00:00Z',
          completedAt: '2026-11-28T10:00:01Z',
          deletionInstructions: 'n/a',
        },
      ],
      new Date('2026-11-28T18:30:00.000Z'),
    );
    expect(bundle.filename).toBe('receipts-batch-20261128T183000Z.json');
    const parsed = JSON.parse(bundle.content) as { count: number; receipts: Receipt[] };
    expect(parsed.count).toBe(1);
    expect(parsed.receipts[0]!.submissionId).toBe('sub_1');
  });

  it('routes 1-file uploadBatchSubmissions to /api/submissions and 2+ files to /api/submissions/batch, continuing past single-file failure', async () => {
    const calls: string[] = [];
    const makeReceipt = (id: string, filename: string, size: number): Receipt => ({
      submissionId: id,
      handle: 'triton_dev',
      email: 'triton@example.com',
      filename,
      declaredSizeBytes: size,
      uploadedSizeBytes: size,
      uploadMode: 'single',
      status: 'completed',
      r2Prefix: `submissions/${id}/`,
      consentVersion: '2026-11-v1',
      consentAcceptedAt: '2026-11-28T10:00:00Z',
      createdAt: '2026-11-28T10:00:00Z',
      completedAt: '2026-11-28T10:00:05Z',
      deletionInstructions: `Delete ${id}`,
    });

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      calls.push(`${init?.method ?? 'GET'} ${url}`);

      if (url === '/api/submissions' && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            submissionId: 'sub_only_1',
            uploadToken: 'tok_only',
            uploadMode: 'single',
            r2Prefix: 'submissions/sub_only_1/',
            r2Key: 'submissions/sub_only_1/one.tar.gz',
            expiresAt: '2026-11-28T11:00:00Z',
            uploadUrl: 'https://r2.example/one',
            signedHeaders: ['content-length', 'host'],
            deletionInstructions: 'Delete sub_only_1',
          }),
          { status: 201 },
        );
      }
      if (url === '/api/submissions/batch' && init?.method === 'POST') {
        return new Response(
          JSON.stringify({
            consentVersion: '2026-11-v1',
            submissions: [
              {
                submissionId: 'sub_b1',
                uploadToken: 'tok_b1',
                uploadMode: 'single',
                r2Prefix: 'submissions/sub_b1/',
                r2Key: 'submissions/sub_b1/f1.tar.gz',
                expiresAt: '2026-11-28T11:00:00Z',
                uploadUrl: 'https://r2.example/b1',
                signedHeaders: ['content-length', 'host'],
                deletionInstructions: 'Delete sub_b1',
              },
              {
                submissionId: 'sub_b2',
                uploadToken: 'tok_b2',
                uploadMode: 'single',
                r2Prefix: 'submissions/sub_b2/',
                r2Key: 'submissions/sub_b2/f2.tar.gz',
                expiresAt: '2026-11-28T11:00:00Z',
                uploadUrl: 'https://r2.example/b2-fail',
                signedHeaders: ['content-length', 'host'],
                deletionInstructions: 'Delete sub_b2',
              },
              {
                submissionId: 'sub_b3',
                uploadToken: 'tok_b3',
                uploadMode: 'single',
                r2Prefix: 'submissions/sub_b3/',
                r2Key: 'submissions/sub_b3/f3.tar.gz',
                expiresAt: '2026-11-28T11:00:00Z',
                uploadUrl: 'https://r2.example/b3',
                signedHeaders: ['content-length', 'host'],
                deletionInstructions: 'Delete sub_b3',
              },
            ],
          }),
          { status: 201 },
        );
      }
      const completeMatch = /^\/api\/submissions\/([^/]+)\/complete$/.exec(url);
      if (completeMatch) {
        const id = completeMatch[1]!;
        return new Response(
          JSON.stringify({ receipt: makeReceipt(id, `${id}.tar.gz`, 40) }),
          { status: 200 },
        );
      }
      const receiptMatch = /^\/api\/submissions\/([^/]+)\/receipt$/.exec(url);
      if (receiptMatch) {
        const id = receiptMatch[1]!;
        return new Response(
          JSON.stringify({ receipt: makeReceipt(id, `${id}.tar.gz`, 40) }),
          { status: 200 },
        );
      }
      const abortMatch = /^\/api\/submissions\/([^/]+)\/abort$/.exec(url);
      if (abortMatch) {
        return new Response(
          JSON.stringify({ aborted: true, submissionId: abortMatch[1], status: 'aborted' }),
          { status: 200 },
        );
      }
      throw new Error(`Unexpected call: ${url}`);
    };

    const api = new CallForDataApiClient({ fetchImpl });

    // 1 file -> uses POST /api/submissions (backwards compatible)
    const singleRes = await uploadBatchSubmissions({
      api,
      config: TEST_CONFIG,
      form: validForm(),
      files: [makeFakeFile('one.tar.gz', 40)],
      putBlobImpl: async ({ blob, onProgress }) => {
        onProgress(blob.size);
        return { etag: '"e1"' };
      },
      sleepImpl: async () => {},
    });
    expect(singleRes.receipts).toHaveLength(1);
    expect(calls[0]).toBe('POST /api/submissions');

    // 3 files -> uses POST /api/submissions/batch, aborts failed #2, continues #3!
    calls.length = 0;
    const batchRes = await uploadBatchSubmissions({
      api,
      config: TEST_CONFIG,
      form: validForm(),
      files: [
        makeFakeFile('f1.tar.gz', 40),
        makeFakeFile('f2.tar.gz', 40),
        makeFakeFile('f3.tar.gz', 40),
      ],
      putBlobImpl: async ({ url, blob, onProgress }) => {
        if (url.endsWith('/b2-fail')) {
          throw new UploadHttpError('Forbidden', 403);
        }
        onProgress(blob.size);
        return { etag: '"ok"' };
      },
      sleepImpl: async () => {},
    });

    expect(calls[0]).toBe('POST /api/submissions/batch');
    expect(calls).toContain('POST /api/submissions/sub_b2/abort');
    expect(batchRes.aborted).toBe(false);
    expect(batchRes.failedCount).toBe(1);
    expect(batchRes.receipts.map((r) => r.submissionId)).toEqual(['sub_b1', 'sub_b3']);
    expect(batchRes.items.map((it) => it.status)).toEqual([
      'completed',
      'failed',
      'completed',
    ]);
  });
});
