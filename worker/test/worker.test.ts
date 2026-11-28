import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_CONSENT_VERSION,
  DEFAULT_MAX_UPLOAD_BYTES,
} from '../src/config.js';
import { createHandler } from '../src/index.js';
import { TURNSTILE_VERIFY_URL } from '../src/turnstile.js';
import type { Env } from '../src/types.js';
import { MockD1Database, MockR2Bucket } from './mocks.js';

interface TestHarness {
  db: MockD1Database;
  bucket: MockR2Bucket;
  env: Env;
  now: Date;
  turnstileCalls: Array<{ url: string; body: string }>;
  turnstileResponse: {
    status: number;
    body: Record<string, unknown>;
    throwNetworkError?: boolean;
  };
  request: (path: string, init?: RequestInit) => Promise<Response>;
}

function createHarness(envOverrides: Partial<Env> = {}): TestHarness {
  const db = new MockD1Database();
  const bucket = new MockR2Bucket();
  const state: {
    now: Date;
    turnstileCalls: Array<{ url: string; body: string }>;
    turnstileResponse: {
      status: number;
      body: Record<string, unknown>;
      throwNetworkError?: boolean;
    };
  } = {
    now: new Date('2026-11-28T10:00:00.000Z'),
    turnstileCalls: [],
    turnstileResponse: {
      status: 200,
      body: { success: true },
    },
  };

  const env: Env = {
    DB: db as unknown as D1Database,
    BUCKET: bucket as unknown as R2Bucket,
    ENVIRONMENT: 'production',
    R2_BUCKET_NAME: 'call-for-data-raw',
    R2_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
    R2_ACCESS_KEY_ID: 'r2-access-key-test',
    R2_SECRET_ACCESS_KEY: 'r2-secret-key-test-super-secret',
    TURNSTILE_SITE_KEY: '0x4AAAAAA_site_key',
    TURNSTILE_SECRET_KEY: '0x4AAAAAA_secret_key',
    ADMIN_API_TOKEN: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4',
    CONTACT_EMAIL: 'delete@inkling.ai',
    MAX_UPLOAD_BYTES: String(DEFAULT_MAX_UPLOAD_BYTES),
    MULTIPART_THRESHOLD_BYTES: String(50 * 1024 * 1024),
    PART_SIZE_BYTES: String(50 * 1024 * 1024),
    PRESIGN_TTL_SECONDS: '3600',
    CONSENT_VERSION: DEFAULT_CONSENT_VERSION,
    ...envOverrides,
  };

  const fetchImpl: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url === TURNSTILE_VERIFY_URL) {
      state.turnstileCalls.push({
        url,
        body: typeof init?.body === 'string' ? init.body : '',
      });
      if (state.turnstileResponse.throwNetworkError) {
        throw new Error('Simulated Turnstile outage');
      }
      return new Response(JSON.stringify(state.turnstileResponse.body), {
        status: state.turnstileResponse.status,
        headers: { 'content-type': 'application/json' },
      });
    }
    throw new Error(`Unexpected outbound fetch to ${url}`);
  };

  const handler = createHandler({
    fetchImpl,
    now: () => state.now,
  });

  return {
    db,
    bucket,
    env,
    get now() {
      return state.now;
    },
    set now(d: Date) {
      state.now = d;
    },
    turnstileCalls: state.turnstileCalls,
    get turnstileResponse() {
      return state.turnstileResponse;
    },
    set turnstileResponse(r) {
      state.turnstileResponse = r;
    },
    request: async (path: string, init?: RequestInit) => {
      const req = new Request(
        `https://data.inkling.ai${path}`,
        init,
      ) as unknown as Parameters<NonNullable<ExportedHandler<Env>['fetch']>>[0];
      return handler.fetch!(req, env, {} as ExecutionContext);
    },
  };
}

function validSubmissionPayload(overrides: Record<string, unknown> = {}) {
  return {
    handle: 'kernel_hacker',
    email: 'Kernel.Hacker@Example.com',
    notes: 'CUDA + Triton Claude Code sessions',
    filename: 'claude-traces-2026.tar.gz',
    sizeBytes: 1_048_576,
    consentAccepted: true,
    consentVersion: DEFAULT_CONSENT_VERSION,
    secretsScrubbedConfirmed: true,
    turnstileToken: 'valid-turnstile-token',
    ...overrides,
  };
}

describe('Call for Data Worker API', () => {
  let h: TestHarness;

  beforeEach(() => {
    h = createHarness();
  });

  afterEach(() => {
    h.db.close();
  });

  describe('health & public config', () => {
    it('serves /api/health and /api/config without leaking secrets', async () => {
      const health = await h.request('/api/health');
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({
        ok: true,
        service: 'call-for-data-worker',
        environment: 'production',
      });

      const cfgRes = await h.request('/api/config');
      expect(cfgRes.status).toBe(200);
      const cfg = (await cfgRes.json()) as Record<string, unknown>;
      expect(cfg.turnstileSiteKey).toBe('0x4AAAAAA_site_key');
      expect(cfg.turnstileEnabled).toBe(true);
      expect(cfg.maxUploadBytes).toBe(DEFAULT_MAX_UPLOAD_BYTES);
      expect(cfg.presignTtlSeconds).toBe(3600);
      expect(cfg.consentVersion).toBe(DEFAULT_CONSENT_VERSION);
      expect(String(cfg.consentText)).toContain('Inkling 2 Mini');
      expect(String(cfg.consentText)).toContain('trained model checkpoint');

      // Secrets must never appear in /api/config.
      const serialized = JSON.stringify(cfg);
      expect(serialized).not.toContain(h.env.R2_SECRET_ACCESS_KEY!);
      expect(serialized).not.toContain(h.env.TURNSTILE_SECRET_KEY!);
      expect(serialized).not.toContain(h.env.ADMIN_API_TOKEN!);
    });
  });

  describe('Turnstile validation', () => {
    it('rejects missing Turnstile token with 400', async () => {
      const res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ turnstileToken: '' })),
      });
      expect(res.status).toBe(400);
      expect(h.turnstileCalls).toHaveLength(0);
    });

    it('rejects failed Turnstile verification with 403 and error codes', async () => {
      h.turnstileResponse = {
        status: 200,
        body: { success: false, 'error-codes': ['invalid-input-response'] },
      };

      const res = await h.request('/api/submissions', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '203.0.113.42',
        },
        body: JSON.stringify(validSubmissionPayload({ turnstileToken: 'bad-tok' })),
      });
      expect(res.status).toBe(403);
      const data = (await res.json()) as Record<string, unknown>;
      expect(data.errorCodes).toEqual(['invalid-input-response']);
      expect(h.turnstileCalls).toHaveLength(1);
      expect(h.turnstileCalls[0]!.body).toContain('remoteip=203.0.113.42');
    });

    it('returns 502 when Turnstile verification service is unreachable', async () => {
      h.turnstileResponse = { status: 500, body: {}, throwNetworkError: true };
      const res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload()),
      });
      expect(res.status).toBe(502);
    });

    it('fails closed with 503 if TURNSTILE_SECRET_KEY is missing in production even if DEV_SKIP_TURNSTILE=true', async () => {
      h.db.close();
      h = createHarness({
        ENVIRONMENT: 'production',
        DEV_SKIP_TURNSTILE: 'true',
        TURNSTILE_SECRET_KEY: '',
      });

      const res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload()),
      });
      expect(res.status).toBe(503);
    });

    it('allows Turnstile bypass ONLY when ENVIRONMENT=development and DEV_SKIP_TURNSTILE=true', async () => {
      h.db.close();
      h = createHarness({
        ENVIRONMENT: 'development',
        DEV_SKIP_TURNSTILE: 'true',
        TURNSTILE_SECRET_KEY: '',
      });

      const res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ turnstileToken: '' })),
      });
      expect(res.status).toBe(201);
      expect(h.turnstileCalls).toHaveLength(0);
    });
  });

  describe('consent, filename sanitization & 10 GiB size-cap enforcement', () => {
    it('enforces explicit consent, valid email, and sanitizes traversal filenames', async () => {
      const noConsent = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ consentAccepted: false })),
      });
      expect(noConsent.status).toBe(400);

      const badEmail = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ email: 'not-an-email' })),
      });
      expect(badEmail.status).toBe(400);

      const traversal = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({
            filename: '../../etc/my traces (1).tar.gz',
            creditOptIn: true,
          }),
        ),
      });
      expect(traversal.status).toBe(201);
      const created = (await traversal.json()) as Record<string, string>;
      expect(created.r2Key).toBe(
        `submissions/${created.submissionId}/my_traces_1_.tar.gz`,
      );

      // Verify disallowed file extensions are rejected with 400
      for (const badName of ['malware.exe', 'movie.mp4', 'photo.png', 'disk.iso', '.tar.gz']) {
        const badExtRes = await h.request('/api/submissions', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(validSubmissionPayload({ filename: badName })),
        });
        expect(badExtRes.status).toBe(400);
      }

      // Verify creditOptIn is persisted in D1 and surfaced on /receipt
      const receiptRes = await h.request(
        `/api/submissions/${created.submissionId}/receipt`,
        { headers: { authorization: `Bearer ${created.uploadToken}` } },
      );
      expect(receiptRes.status).toBe(200);
      const receiptBody = (await receiptRes.json()) as {
        receipt: { creditOptIn: boolean };
      };
      expect(receiptBody.receipt.creditOptIn).toBe(true);
    });

    it('enforces the 10 GiB per-upload size cap (accepts exact 10 GiB, rejects 10 GiB + 1 byte)', async () => {
      const exact10GiB = 10 * 1024 * 1024 * 1024;

      const overRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ sizeBytes: exact10GiB + 1 }),
        ),
      });
      expect(overRes.status).toBe(413);
      expect(h.turnstileCalls).toHaveLength(0); // Rejected before hitting Turnstile

      const exactRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ sizeBytes: exact10GiB })),
      });
      expect(exactRes.status).toBe(201);
      const created = (await exactRes.json()) as Record<string, unknown>;
      expect(created.uploadMode).toBe('multipart');
      expect(created.partSizeBytes).toBe(50 * 1024 * 1024);
      expect(created.totalParts).toBe(Math.ceil(exact10GiB / (50 * 1024 * 1024)));
    });
  });

  describe('single-PUT submission lifecycle', () => {
    it('completes full pending -> R2 upload -> completed -> receipt lifecycle', async () => {
      const createRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ sizeBytes: 2_000_000 })),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        submissionId: string;
        uploadToken: string;
        uploadMode: string;
        r2Prefix: string;
        r2Key: string;
        uploadUrl: string;
      };

      expect(created.uploadMode).toBe('single');
      expect(created.r2Prefix).toBe(`submissions/${created.submissionId}/`);
      expect(created.uploadUrl).toContain(
        `/${created.r2Key}?`,
      );
      expect(created.uploadUrl).toContain('X-Amz-Expires=3600');
      expect(created.uploadUrl).toContain('content-length%3Bhost');

      // Completing before file lands in R2 must fail.
      const prematureComplete = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(prematureComplete.status).toBe(400);

      // Simulate client uploading the exact declared byte size to R2.
      h.bucket.putTestObject(created.r2Key, 2_000_000);

      const completeRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(completeRes.status).toBe(200);
      const completed = (await completeRes.json()) as {
        receipt: Record<string, unknown>;
      };
      expect(completed.receipt.submissionId).toBe(created.submissionId);
      expect(completed.receipt.status).toBe('completed');
      expect(completed.receipt.uploadedSizeBytes).toBe(2_000_000);
      expect(completed.receipt.email).toBe('kernel.hacker@example.com');
      expect(String(completed.receipt.deletionInstructions)).toContain(
        created.submissionId,
      );

      // Receipt remains retrievable with the submission's upload token.
      const receiptRes = await h.request(
        `/api/submissions/${created.submissionId}/receipt`,
        {
          headers: { authorization: `Bearer ${created.uploadToken}` },
        },
      );
      expect(receiptRes.status).toBe(200);
      const receiptData = (await receiptRes.json()) as {
        receipt: Record<string, unknown>;
      };
      expect(receiptData.receipt.status).toBe('completed');

      // Double-completing must return 409.
      const secondComplete = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(secondComplete.status).toBe(409);
    });

    it('rejects and removes an oversized object on single-PUT complete', async () => {
      const createRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(validSubmissionPayload({ sizeBytes: 1_000_000 })),
      });
      const created = (await createRes.json()) as {
        submissionId: string;
        uploadToken: string;
        r2Key: string;
      };

      // Simulate an oversized upload exceeding MAX_UPLOAD_BYTES.
      h.bucket.putTestObject(created.r2Key, DEFAULT_MAX_UPLOAD_BYTES + 1024);

      const completeRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(completeRes.status).toBe(413);
      expect(h.bucket.objects.has(created.r2Key)).toBe(false);
    });
  });

  describe('multipart submission lifecycle & abort', () => {
    it('presigns exact part sizes, transitions pending -> uploading -> completed, and completes R2 multipart', async () => {
      const partSize = 50 * 1024 * 1024; // 50 MiB
      const declaredSize = partSize * 2 + 12_345_678; // 3 parts, final part shorter

      const createRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({
            filename: 'huge-kernel-traces.tar.gz',
            sizeBytes: declaredSize,
          }),
        ),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        submissionId: string;
        uploadToken: string;
        uploadMode: string;
        totalParts: number;
        partSizeBytes: number;
        r2Key: string;
      };

      expect(created.uploadMode).toBe('multipart');
      expect(created.totalParts).toBe(3);
      expect(created.partSizeBytes).toBe(partSize);

      // Out-of-range part number must be rejected.
      const badPartRes = await h.request(
        `/api/submissions/${created.submissionId}/parts`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({ partNumbers: [4] }),
        },
      );
      expect(badPartRes.status).toBe(400);

      // Request presigned URLs for parts 1, 2, 3.
      const partsRes = await h.request(
        `/api/submissions/${created.submissionId}/parts`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({ partNumbers: [1, 2, 3] }),
        },
      );
      expect(partsRes.status).toBe(200);
      const partsData = (await partsRes.json()) as {
        parts: Array<{ partNumber: number; url: string; expectedBytes: number }>;
      };

      expect(partsData.parts).toHaveLength(3);
      expect(partsData.parts[0]!.expectedBytes).toBe(partSize);
      expect(partsData.parts[1]!.expectedBytes).toBe(partSize);
      expect(partsData.parts[2]!.expectedBytes).toBe(12_345_678);

      const uploadId = new URL(partsData.parts[0]!.url).searchParams.get('uploadId')!;
      expect(uploadId).toBeTruthy();

      // Verify D1 transitioned to 'uploading'.
      const midReceiptRes = await h.request(
        `/api/submissions/${created.submissionId}/receipt`,
        { headers: { 'x-upload-token': created.uploadToken } },
      );
      const midReceipt = (await midReceiptRes.json()) as {
        receipt: { status: string };
      };
      expect(midReceipt.receipt.status).toBe('uploading');

      // Simulate direct browser PUT of each part to R2.
      h.bucket.recordUploadedPart(uploadId, 1, partSize, '"etag-1"');
      h.bucket.recordUploadedPart(uploadId, 2, partSize, '"etag-2"');
      h.bucket.recordUploadedPart(uploadId, 3, 12_345_678, '"etag-3"');

      // Missing part on complete must fail with 400.
      const incompleteRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({
            parts: [
              { partNumber: 1, etag: '"etag-1"' },
              { partNumber: 2, etag: '"etag-2"' },
            ],
          }),
        },
      );
      expect(incompleteRes.status).toBe(400);

      // Complete all 3 parts (even if provided out of order, worker validates & sorts 1..N).
      const completeRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({
            parts: [
              { partNumber: 3, etag: '"etag-3"' },
              { partNumber: 1, etag: '"etag-1"' },
              { partNumber: 2, etag: '"etag-2"' },
            ],
          }),
        },
      );
      expect(completeRes.status).toBe(200);
      const completed = (await completeRes.json()) as {
        receipt: { status: string; uploadedSizeBytes: number };
      };
      expect(completed.receipt.status).toBe('completed');
      expect(completed.receipt.uploadedSizeBytes).toBe(declaredSize);
      expect(h.bucket.objects.get(created.r2Key)?.size).toBe(declaredSize);
    });

    it('normalizes quoted, weak, and unquoted part ETags and rejects empty-quote ETags', async () => {
      const partSize = 50 * 1024 * 1024;
      const declaredSize = partSize + 1024;

      const createRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({
            filename: 'etag-norm.tar.gz',
            sizeBytes: declaredSize,
          }),
        ),
      });
      expect(createRes.status).toBe(201);
      const created = (await createRes.json()) as {
        submissionId: string;
        uploadToken: string;
        r2Key: string;
      };

      const partsRes = await h.request(
        `/api/submissions/${created.submissionId}/parts`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({ partNumbers: [1, 2] }),
        },
      );
      const partsData = (await partsRes.json()) as {
        parts: Array<{ partNumber: number; url: string }>;
      };
      const uploadId = new URL(partsData.parts[0]!.url).searchParams.get('uploadId')!;

      // Real R2 stores raw unquoted MD5 hex strings internally.
      h.bucket.recordUploadedPart(uploadId, 1, partSize, '5f363e0e58a95f06cbe9bbc662c5dfb6');
      h.bucket.recordUploadedPart(uploadId, 2, 1024, '0f343b0931126a20f133d67c2b018a3b');

      // Empty double-quotes must be rejected as missing ETag (400).
      const emptyQuotesRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({
            parts: [
              { partNumber: 1, etag: '""' },
              { partNumber: 2, etag: '0f343b0931126a20f133d67c2b018a3b' },
            ],
          }),
        },
      );
      expect(emptyQuotesRes.status).toBe(400);

      // Quoted HTTP ETag + weak-prefixed ETag both normalize cleanly and complete in R2.
      const okRes = await h.request(
        `/api/submissions/${created.submissionId}/complete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({
            parts: [
              { partNumber: 1, etag: '"5f363e0e58a95f06cbe9bbc662c5dfb6"' },
              { partNumber: 2, etag: 'W/"0f343b0931126a20f133d67c2b018a3b"' },
            ],
          }),
        },
      );
      expect(okRes.status).toBe(200);
      expect(h.bucket.objects.get(created.r2Key)?.size).toBe(declaredSize);
    });

    it('aborts a multipart upload, cleans R2 state, and revokes the upload token', async () => {
      const createRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ sizeBytes: 120 * 1024 * 1024 }),
        ),
      });
      const created = (await createRes.json()) as {
        submissionId: string;
        uploadToken: string;
      };

      const abortRes = await h.request(
        `/api/submissions/${created.submissionId}/abort`,
        {
          method: 'POST',
          headers: { authorization: `Bearer ${created.uploadToken}` },
        },
      );
      expect(abortRes.status).toBe(200);
      expect(await abortRes.json()).toEqual({
        aborted: true,
        submissionId: created.submissionId,
        status: 'aborted',
      });

      // Aborted upload token can no longer sign parts.
      const partsAfterAbort = await h.request(
        `/api/submissions/${created.submissionId}/parts`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${created.uploadToken}`,
          },
          body: JSON.stringify({ partNumbers: [1] }),
        },
      );
      expect(partsAfterAbort.status).toBe(403);
    });
  });

  describe('upload token scoping & session expiration', () => {
    it('prevents cross-submission token reuse and enforces 1-hour session expiry', async () => {
      const subARes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({
            handle: 'alice',
            email: 'alice@example.com',
            sizeBytes: 120 * 1024 * 1024,
          }),
        ),
      });
      const subA = (await subARes.json()) as {
        submissionId: string;
        uploadToken: string;
      };

      const subBRes = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({
            handle: 'bob',
            email: 'bob@example.com',
            sizeBytes: 120 * 1024 * 1024,
          }),
        ),
      });
      const subB = (await subBRes.json()) as {
        submissionId: string;
        uploadToken: string;
      };

      // Missing token -> 401
      const noAuth = await h.request(`/api/submissions/${subB.submissionId}/parts`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ partNumbers: [1] }),
      });
      expect(noAuth.status).toBe(401);

      // Sub A token used on Sub B -> 403 on parts, complete, abort, and receipt
      for (const [method, endpoint, body] of [
        ['POST', 'parts', JSON.stringify({ partNumbers: [1] })],
        ['POST', 'complete', JSON.stringify({ parts: [] })],
        ['POST', 'abort', undefined],
        ['GET', 'receipt', undefined],
      ] as const) {
        const res = await h.request(
          `/api/submissions/${subB.submissionId}/${endpoint}`,
          {
            method,
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${subA.uploadToken}`,
            },
            body,
          },
        );
        expect(res.status).toBe(403);
      }

      // Advance clock beyond 1h TTL -> signing parts must return 410 Gone
      h.now = new Date(h.now.getTime() + 3601 * 1000);
      const expiredRes = await h.request(
        `/api/submissions/${subA.submissionId}/parts`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${subA.uploadToken}`,
          },
          body: JSON.stringify({ partNumbers: [1] }),
        },
      );
      expect(expiredRes.status).toBe(410);
    });
  });

  describe('admin API: listing, R2 prefix purge & D1 soft-delete', () => {
    it('enforces admin Bearer token auth and filters submissions without exposing upload_token_hash', async () => {
      const noToken = await h.request('/api/admin/submissions');
      expect(noToken.status).toBe(401);

      const wrongToken = await h.request('/api/admin/submissions', {
        headers: { authorization: 'Bearer wrong-token' },
      });
      expect(wrongToken.status).toBe(401);

      await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ handle: 'alice', email: 'alice@example.com' }),
        ),
      });
      await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ handle: 'bob', email: 'bob@example.com' }),
        ),
      });

      const listRes = await h.request(
        '/api/admin/submissions?email=ALICE@example.com',
        {
          headers: { authorization: `Bearer ${h.env.ADMIN_API_TOKEN}` },
        },
      );
      expect(listRes.status).toBe(200);
      const listData = (await listRes.json()) as {
        submissions: Array<Record<string, unknown>>;
        count: number;
      };
      expect(listData.count).toBe(1);
      expect(listData.submissions[0]!.handle).toBe('alice');
      expect(listData.submissions[0]!).not.toHaveProperty('upload_token_hash');
      expect(listData.submissions[0]!).not.toHaveProperty('uploadTokenHash');
    });

    it('purges all paginated R2 objects under submissions/<id>/, leaves other submissions intact, and soft-deletes in D1', async () => {
      const sub1Res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ handle: 'alice', email: 'alice@example.com' }),
        ),
      });
      const sub1 = (await sub1Res.json()) as {
        submissionId: string;
        uploadToken: string;
        r2Prefix: string;
        r2Key: string;
      };

      const sub2Res = await h.request('/api/submissions', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          validSubmissionPayload({ handle: 'bob', email: 'bob@example.com' }),
        ),
      });
      const sub2 = (await sub2Res.json()) as {
        submissionId: string;
        r2Key: string;
      };

      // Place multiple objects under sub1's prefix + force small list pagination (2 per page)
      h.bucket.putTestObject(sub1.r2Key, 1_048_576);
      h.bucket.putTestObject(`${sub1.r2Prefix}extra-1.json`, 512);
      h.bucket.putTestObject(`${sub1.r2Prefix}nested/extra-2.log`, 1024);
      h.bucket.putTestObject(`${sub1.r2Prefix}nested/extra-3.log`, 2048);
      h.bucket.putTestObject(sub2.r2Key, 1_048_576);
      h.bucket.listPageSizeOverride = 2;

      // Mismatched verifyEmail must fail safely with 409 without deleting anything.
      const mismatchRes = await h.request(
        `/api/admin/submissions/${sub1.submissionId}/delete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${h.env.ADMIN_API_TOKEN}`,
          },
          body: JSON.stringify({
            verifyEmail: 'wrong@example.com',
            reason: 'User deletion request',
          }),
        },
      );
      expect(mismatchRes.status).toBe(409);
      expect(h.bucket.objects.has(sub1.r2Key)).toBe(true);

      // Valid deletion request purges all 4 objects across paginated list calls.
      const delRes = await h.request(
        `/api/admin/submissions/${sub1.submissionId}/delete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${h.env.ADMIN_API_TOKEN}`,
          },
          body: JSON.stringify({
            verifyEmail: 'ALICE@example.com',
            reason: 'Email deletion request #42',
          }),
        },
      );
      expect(delRes.status).toBe(200);
      const delData = (await delRes.json()) as {
        deleted: boolean;
        alreadyDeleted: boolean;
        deletedObjectsCount: number;
        submission: {
          status: string;
          deletedAt: string | null;
          deletionReason: string | null;
        };
      };
      expect(delData.deleted).toBe(true);
      expect(delData.alreadyDeleted).toBe(false);
      expect(delData.deletedObjectsCount).toBe(4);
      expect(delData.submission.status).toBe('deleted');
      expect(delData.submission.deletedAt).toBeTruthy();
      expect(delData.submission.deletionReason).toBe('Email deletion request #42');

      // Zero objects left under sub1 prefix; sub2 object is completely untouched.
      const remainingSub1 = [...h.bucket.objects.keys()].filter((k) =>
        k.startsWith(sub1.r2Prefix),
      );
      expect(remainingSub1).toHaveLength(0);
      expect(h.bucket.objects.has(sub2.r2Key)).toBe(true);

      // Deleted submission's upload token is revoked.
      const receiptAfterDelete = await h.request(
        `/api/submissions/${sub1.submissionId}/receipt`,
        { headers: { authorization: `Bearer ${sub1.uploadToken}` } },
      );
      expect(receiptAfterDelete.status).toBe(403);

      // Repeat delete is idempotent.
      const repeatDel = await h.request(
        `/api/admin/submissions/${sub1.submissionId}/delete`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${h.env.ADMIN_API_TOKEN}`,
          },
          body: JSON.stringify({}),
        },
      );
      expect(repeatDel.status).toBe(200);
      const repeatData = (await repeatDel.json()) as {
        alreadyDeleted: boolean;
        deletedObjectsCount: number;
      };
      expect(repeatData.alreadyDeleted).toBe(true);
      expect(repeatData.deletedObjectsCount).toBe(0);
    });
  });

  describe('POST /api/submissions/batch (multi-file upload)', () => {
    it('exposes maxBatchFiles=10 in GET /api/config and initializes mixed single+multipart batch with Turnstile called ONCE', async () => {
      const h = createHarness();
      const cfgRes = await h.request('/api/config');
      expect(cfgRes.status).toBe(200);
      const cfg = (await cfgRes.json()) as { maxBatchFiles: number };
      expect(cfg.maxBatchFiles).toBe(10);

      const batchRes = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '198.51.100.20',
        },
        body: JSON.stringify({
          handle: 'batch_dev',
          email: 'batch@example.com',
          creditOptIn: true,
          notes: '4-pack CUDA & Triton traces',
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          secretsScrubbedConfirmed: true,
          turnstileToken: 'batch-turnstile-tok',
          files: [
            { filename: 'pack01-small.tar.gz', sizeBytes: 1024 * 64 },
            { filename: 'pack02-large.tar.gz', sizeBytes: 110 * 1024 * 1024 },
            { filename: 'pack03-trace.jsonl', sizeBytes: 4096 },
          ],
        }),
      });

      expect(batchRes.status).toBe(201);
      expect(h.turnstileCalls).toHaveLength(1);

      const data = (await batchRes.json()) as {
        consentVersion: string;
        submissions: Array<{
          submissionId: string;
          uploadToken: string;
          uploadMode: 'single' | 'multipart';
          r2Prefix: string;
          r2Key: string;
          uploadUrl?: string;
          totalParts?: number;
        }>;
      };
      expect(data.consentVersion).toBe(DEFAULT_CONSENT_VERSION);
      expect(data.submissions).toHaveLength(3);
      expect(new Set(data.submissions.map((s) => s.submissionId)).size).toBe(3);
      expect(new Set(data.submissions.map((s) => s.uploadToken)).size).toBe(3);

      expect(data.submissions[0]!.uploadMode).toBe('single');
      expect(data.submissions[0]!.uploadUrl).toContain('X-Amz-Signature=');
      expect(data.submissions[0]!.r2Key).toMatch(/^submissions\/sub_.*\/pack01-small\.tar\.gz$/);

      expect(data.submissions[1]!.uploadMode).toBe('multipart');
      expect(data.submissions[1]!.totalParts).toBe(3);
      expect(data.submissions[1]!.r2Key).toMatch(/^submissions\/sub_.*\/pack02-large\.tar\.gz$/);

      expect(data.submissions[2]!.uploadMode).toBe('single');
      expect(data.submissions[2]!.r2Key).toMatch(/^submissions\/sub_.*\/pack03-trace\.jsonl$/);

      // Complete file #1 via standard single-file endpoint to verify full compatibility.
      const s0 = data.submissions[0]!;
      h.bucket.putTestObject(s0.r2Key, 1024 * 64, '"batch-s0-etag"');
      const completeRes = await h.request(`/api/submissions/${s0.submissionId}/complete`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${s0.uploadToken}`,
        },
        body: JSON.stringify({}),
      });
      expect(completeRes.status).toBe(200);
    });

    it('validates all batch files up front BEFORE calling Turnstile or creating R2/D1 entries', async () => {
      const h = createHarness();
      const base = {
        handle: 'val_dev',
        email: 'val@example.com',
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'tok-valid',
      };

      // Empty files array -> 400
      const emptyRes = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...base, files: [] }),
      });
      expect(emptyRes.status).toBe(400);

      // > 10 files -> 400
      const tooManyFiles = Array.from({ length: 11 }, (_, i) => ({
        filename: `p${i}.tar.gz`,
        sizeBytes: 1024,
      }));
      const tooManyRes = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...base, files: tooManyFiles }),
      });
      expect(tooManyRes.status).toBe(400);

      // 2nd file has disallowed extension -> 400
      const badExtRes = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...base,
          files: [
            { filename: 'good.tar.gz', sizeBytes: 1024 },
            { filename: 'malware.exe', sizeBytes: 1024 },
          ],
        }),
      });
      expect(badExtRes.status).toBe(400);
      expect(((await badExtRes.json()) as { error: string }).error).toContain('File #2');

      // 2nd file exceeds MAX_UPLOAD_BYTES -> 413
      const tooBigRes = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...base,
          files: [
            { filename: 'good.tar.gz', sizeBytes: 1024 },
            { filename: 'huge.tar.gz', sizeBytes: DEFAULT_MAX_UPLOAD_BYTES + 1 },
          ],
        }),
      });
      expect(tooBigRes.status).toBe(413);
      expect(((await tooBigRes.json()) as { error: string }).error).toContain('File #2');

      // Turnstile was NEVER consumed and zero D1/R2 records were created!
      expect(h.turnstileCalls).toHaveLength(0);
      expect(h.bucket.multiparts.size).toBe(0);
      const listRes = await h.request('/api/admin/submissions', {
        headers: { authorization: `Bearer ${h.env.ADMIN_API_TOKEN}` },
      });
      expect(((await listRes.json()) as { count: number }).count).toBe(0);
    });

    it('enforces fair per-IP rate limit across the entire batch (recentCount + files.length <= limit) before Turnstile', async () => {
      const h = createHarness({ MAX_SUBMISSIONS_PER_IP_PER_HOUR: '4' });
      const headers = {
        'content-type': 'application/json',
        'cf-connecting-ip': '203.0.113.55',
      };

      // 1 single file -> 1 of 4 used
      const first = await h.request('/api/submissions', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          handle: 'quota_dev',
          email: 'quota@example.com',
          filename: 'one.tar.gz',
          sizeBytes: 1024,
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'tok-1',
        }),
      });
      expect(first.status).toBe(201);
      expect(h.turnstileCalls).toHaveLength(1);

      // Batch of 4 files (1 + 4 = 5 > 4) -> 429 BEFORE Turnstile
      const overQuota = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          handle: 'quota_dev',
          email: 'quota@example.com',
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'tok-2',
          files: [
            { filename: 'a.tar.gz', sizeBytes: 1024 },
            { filename: 'b.tar.gz', sizeBytes: 1024 },
            { filename: 'c.tar.gz', sizeBytes: 1024 },
            { filename: 'd.tar.gz', sizeBytes: 1024 },
          ],
        }),
      });
      expect(overQuota.status).toBe(429);
      expect(overQuota.headers.get('retry-after')).toBe('3600');
      expect(((await overQuota.json()) as { error: string }).error).toContain(
        '3 of 4 uploads remaining',
      );
      expect(h.turnstileCalls).toHaveLength(1); // Turnstile NOT burned on 429!

      // Batch of 3 files (1 + 3 = 4 <= 4) -> 201
      const fits = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          handle: 'quota_dev',
          email: 'quota@example.com',
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'tok-3',
          files: [
            { filename: 'a.tar.gz', sizeBytes: 1024 },
            { filename: 'b.tar.gz', sizeBytes: 1024 },
            { filename: 'c.tar.gz', sizeBytes: 1024 },
          ],
        }),
      });
      expect(fits.status).toBe(201);
      expect(h.turnstileCalls).toHaveLength(2);

      // Any further submission -> 429
      const afterFull = await h.request('/api/submissions', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          handle: 'quota_dev',
          email: 'quota@example.com',
          filename: 'fifth.tar.gz',
          sizeBytes: 1024,
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'tok-4',
        }),
      });
      expect(afterFull.status).toBe(429);
    });

    it('rolls back already-initialized R2 multipart uploads and D1 pending rows if creation fails partway through batch', async () => {
      const h = createHarness();
      const origCreateMp = h.bucket.createMultipartUpload.bind(h.bucket);
      let mpCallCount = 0;
      h.bucket.createMultipartUpload = async (key, options) => {
        mpCallCount += 1;
        if (mpCallCount === 2) {
          throw new Error('Simulated R2 outage on file #3');
        }
        return origCreateMp(key, options);
      };

      const res = await h.request('/api/submissions/batch', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '198.51.100.88',
        },
        body: JSON.stringify({
          handle: 'rollback_dev',
          email: 'rollback@example.com',
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'tok-ok',
          files: [
            { filename: 'mp1.tar.gz', sizeBytes: 80 * 1024 * 1024 }, // multipart #1 succeeds
            { filename: 'single2.tar.gz', sizeBytes: 2048 }, // single #2 succeeds
            { filename: 'mp3.tar.gz', sizeBytes: 80 * 1024 * 1024 }, // multipart #2 fails!
          ],
        }),
      });

      expect(res.status).toBe(500);
      // File #1's multipart upload in R2 must have been aborted!
      expect(h.bucket.multiparts.size).toBe(1);
      const [mp1] = [...h.bucket.multiparts.values()];
      expect(mp1!.aborted).toBe(true);

      // Zero leaked pending rows in D1 (neither mp1 nor single2)!
      const listRes = await h.request('/api/admin/submissions', {
        headers: { authorization: `Bearer ${h.env.ADMIN_API_TOKEN}` },
      });
      expect(((await listRes.json()) as { count: number }).count).toBe(0);
    });
  });
});
