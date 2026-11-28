import { readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { DEFAULT_CONSENT_VERSION } from '../src/config.js';
import { createHandler, PORTAL_CSP } from '../src/index.js';
import { TURNSTILE_VERIFY_URL } from '../src/turnstile.js';
import type { Env } from '../src/types.js';
import { MockD1Database, MockR2Bucket } from './mocks.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const WORKER_SRC_DIR = resolve(__dirname, '../src');

describe('Security invariants: zero-download surface & adversarial hardening', () => {
  let db: MockD1Database | null = null;

  afterEach(() => {
    db?.close();
    db = null;
  });

  function createSecEnv(overrides: Partial<Env> = {}) {
    db = new MockD1Database();
    const bucket = new MockR2Bucket();
    const seenAssetPaths: string[] = [];
    const env: Env = {
      DB: db as unknown as D1Database,
      BUCKET: bucket as unknown as R2Bucket,
      ASSETS: {
        fetch: async (r: Request) => {
          seenAssetPaths.push(new URL(r.url).pathname);
          return new Response('<!doctype html><html><body>ok</body></html>', {
            status: 200,
            headers: { 'content-type': 'text/html; charset=utf-8' },
          });
        },
      } as unknown as Fetcher,
      ENVIRONMENT: 'production',
      R2_BUCKET_NAME: 'call-for-data-raw',
      R2_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
      R2_ACCESS_KEY_ID: 'r2-access-key-prod',
      R2_SECRET_ACCESS_KEY: 'r2-secret-key-prod-never-leak-this-value',
      TURNSTILE_SITE_KEY: '0x4AAAAAA_site',
      TURNSTILE_SECRET_KEY: '0x4AAAAAA_real_prod_secret',
      TURNSTILE_EXPECTED_HOSTNAME: 'data.inkling.ai',
      ADMIN_API_TOKEN: '9f8e7d6c5b4a32109876543210fedcba9f8e7d6c',
      CONTACT_EMAIL: 'delete@inkling.ai',
      MAX_UPLOAD_BYTES: String(10 * 1024 * 1024 * 1024),
      MAX_SUBMISSIONS_PER_IP_PER_HOUR: '3',
      CONSENT_VERSION: DEFAULT_CONSENT_VERSION,
      ...overrides,
    };

    let now = new Date('2026-11-28T12:00:00.000Z');
    let turnstileHostname = 'data.inkling.ai';

    const handler = createHandler({
      now: () => now,
      fetchImpl: async (input) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url === TURNSTILE_VERIFY_URL) {
          return new Response(
            JSON.stringify({ success: true, hostname: turnstileHostname }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected outbound fetch: ${url}`);
      },
    });

    const req = async (path: string, init?: RequestInit) => {
      const r = new Request(`https://data.inkling.ai${path}`, init) as unknown as Parameters<
        NonNullable<ExportedHandler<Env>['fetch']>
      >[0];
      return handler.fetch!(r, env, {} as ExecutionContext);
    };

    return {
      db,
      bucket,
      env,
      req,
      seenAssetPaths,
      setNow: (d: Date) => {
        now = d;
      },
      setTurnstileHostname: (h: string) => {
        turnstileHostname = h;
      },
    };
  }

  it('STATIC INVARIANT: Worker source contains ZERO R2 object reads (.get) and ZERO GET presigning', () => {
    const files = readdirSync(WORKER_SRC_DIR).filter((f) => f.endsWith('.ts'));
    expect(files.length).toBeGreaterThan(0);

    for (const file of files) {
      const content = readFileSync(resolve(WORKER_SRC_DIR, file), 'utf8');
      expect(content).not.toMatch(/\bBUCKET\.get\s*\(/);
      expect(content).not.toMatch(/presignGet/i);
      expect(content).not.toMatch(/method:\s*['"]GET['"]/);
    }

    const signerSrc = readFileSync(resolve(WORKER_SRC_DIR, 'r2-signer.ts'), 'utf8');
    expect(signerSrc).toContain("const method = 'PUT' as const;");
  });

  it('BLOCKS all direct download or object-retrieval route attempts with 404', async () => {
    const { bucket, env, req } = createSecEnv();
    bucket.putTestObject('submissions/sub_victim_1/traces.tar.gz', 4096);

    const probes = [
      '/submissions/sub_victim_1/traces.tar.gz',
      '/api/submissions/sub_victim_1',
      '/api/submissions/sub_victim_1/download',
      '/api/submissions/sub_victim_1/file',
      '/api/admin/submissions/sub_victim_1/download',
      '/api/r2/submissions/sub_victim_1/traces.tar.gz',
    ];

    for (const path of probes) {
      const res = await req(path, {
        headers: { authorization: `Bearer ${env.ADMIN_API_TOKEN}` },
      });
      expect(res.status).toBe(404);
      const body = await res.text();
      expect(body).not.toContain('r2-secret-key-prod');
    }
  });

  it('ELIMINATES Submission ID enumeration oracle across unknown IDs vs real IDs', async () => {
    const { req } = createSecEnv();
    const createRes = await req('/api/submissions', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cf-connecting-ip': '198.51.100.10',
      },
      body: JSON.stringify({
        handle: 'victim',
        email: 'victim@example.com',
        filename: 'private.tar.gz',
        sizeBytes: 1024,
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'ok-tok',
      }),
    });
    expect(createRes.status).toBe(201);
    const { submissionId } = (await createRes.json()) as { submissionId: string };

    const realWithBadToken = await req(`/api/submissions/${submissionId}/receipt`, {
      headers: { authorization: 'Bearer wrong-token' },
    });
    const fakeWithBadToken = await req('/api/submissions/sub_nonexistent_999/receipt', {
      headers: { authorization: 'Bearer wrong-token' },
    });

    expect(realWithBadToken.status).toBe(403);
    expect(fakeWithBadToken.status).toBe(403);
    expect(await realWithBadToken.text()).toBe(await fakeWithBadToken.text());
  });

  it('EXPIRES receipt read access after 1-hour upload session TTL so stale tokens cannot read contributor emails', async () => {
    const { bucket, req, setNow } = createSecEnv();
    const createRes = await req('/api/submissions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        handle: 'alice',
        email: 'alice@example.com',
        filename: 'a.tar.gz',
        sizeBytes: 2048,
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'ok',
      }),
    });
    const { submissionId, uploadToken, r2Key } = (await createRes.json()) as {
      submissionId: string;
      uploadToken: string;
      r2Key: string;
    };

    bucket.putTestObject(r2Key, 2048, '"etag-single-1"');
    const completeRes = await req(`/api/submissions/${submissionId}/complete`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${uploadToken}`,
      },
      body: JSON.stringify({}),
    });
    expect(completeRes.status).toBe(200);

    // Still readable inside the 1h session window
    const freshReceipt = await req(`/api/submissions/${submissionId}/receipt`, {
      headers: { authorization: `Bearer ${uploadToken}` },
    });
    expect(freshReceipt.status).toBe(200);

    // After 1h + 1s, receipt access expires (410 Gone)
    setNow(new Date('2026-11-28T13:00:01.000Z'));
    const expiredReceipt = await req(`/api/submissions/${submissionId}/receipt`, {
      headers: { authorization: `Bearer ${uploadToken}` },
    });
    expect(expiredReceipt.status).toBe(410);
  });

  it('FAILS CLOSED on weak/placeholder ADMIN_API_TOKEN and dummy Turnstile test key in production', async () => {
    const weakAdmin = createSecEnv({ ADMIN_API_TOKEN: 'short-token' });
    const resWeak = await weakAdmin.req('/api/admin/submissions', {
      headers: { authorization: 'Bearer short-token' },
    });
    expect(resWeak.status).toBe(503);
    weakAdmin.db.close();

    const placeholderAdmin = createSecEnv({
      ADMIN_API_TOKEN: 'replace-with-strong-random-admin-token-0000',
    });
    const resPlaceholder = await placeholderAdmin.req('/api/admin/submissions', {
      headers: {
        authorization: 'Bearer replace-with-strong-random-admin-token-0000',
      },
    });
    expect(resPlaceholder.status).toBe(503);
    placeholderAdmin.db.close();

    const dummyTurnstile = createSecEnv({
      TURNSTILE_SECRET_KEY: '1x0000000000000000000000000000000AA',
    });
    const resDummy = await dummyTurnstile.req('/api/submissions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        handle: 'bot',
        email: 'bot@example.com',
        filename: 'a.tar.gz',
        sizeBytes: 1024,
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'dummy',
      }),
    });
    expect(resDummy.status).toBe(503);
    dummyTurnstile.db.close();
  });

  it('BLOCKS cross-hostname Turnstile token replay, enforces per-IP rate limiting, and rejects oversized JSON bombs', async () => {
    const { req, setTurnstileHostname } = createSecEnv();

    // Cross-hostname Turnstile token must be rejected with 403
    setTurnstileHostname('evil-phishing-site.example');
    const badHostRes = await req('/api/submissions', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cf-connecting-ip': '203.0.113.99',
      },
      body: JSON.stringify({
        handle: 'attacker',
        email: 'attacker@example.com',
        filename: 'a.tar.gz',
        sizeBytes: 1024,
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'replayed-token',
      }),
    });
    expect(badHostRes.status).toBe(403);

    // Oversized JSON bomb (> 64 KiB) must be rejected with 413
    setTurnstileHostname('data.inkling.ai');
    const bombRes = await req('/api/submissions', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        handle: 'bomber',
        email: 'bomber@example.com',
        notes: 'A'.repeat(70_000),
        filename: 'a.tar.gz',
        sizeBytes: 1024,
        consentAccepted: true,
        consentVersion: DEFAULT_CONSENT_VERSION,
        turnstileToken: 'ok',
      }),
    });
    expect(bombRes.status).toBe(413);

    // Per-IP rate limit (configured to 3/hour in harness) blocks 4th submission with 429
    for (let i = 1; i <= 4; i += 1) {
      const res = await req('/api/submissions', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '198.51.100.77',
        },
        body: JSON.stringify({
          handle: `user_${i}`,
          email: `user${i}@example.com`,
          filename: `trace_${i}.tar.gz`,
          sizeBytes: 1024,
          consentAccepted: true,
          consentVersion: DEFAULT_CONSENT_VERSION,
          turnstileToken: 'ok',
        }),
      });
      if (i <= 3) {
        expect(res.status).toBe(201);
      } else {
        expect(res.status).toBe(429);
        expect(res.headers.get('retry-after')).toBe('3600');
      }
    }
  });

  it('IGNORES wildcard ALLOWED_ORIGIN=* and attaches strict CSP, HSTS, and no-referrer headers on API & static HTML', async () => {
    const { req } = createSecEnv({ ALLOWED_ORIGIN: '*' });

    const apiRes = await req('/api/config', {
      headers: { origin: 'https://evil.example' },
    });
    expect(apiRes.status).toBe(200);
    expect(apiRes.headers.get('access-control-allow-origin')).toBeNull();
    expect(apiRes.headers.get('strict-transport-security')).toContain('max-age=31536000');
    expect(apiRes.headers.get('x-frame-options')).toBe('DENY');
    expect(apiRes.headers.get('referrer-policy')).toBe('no-referrer');

    const htmlRes = await req('/');
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get('content-security-policy')).toBe(PORTAL_CSP);
    expect(htmlRes.headers.get('content-security-policy')).not.toContain('unsafe-inline');
    expect(htmlRes.headers.get('strict-transport-security')).toContain('max-age=31536000');
    expect(htmlRes.headers.get('x-frame-options')).toBe('DENY');
    expect(htmlRes.headers.get('x-content-type-options')).toBe('nosniff');

    // /privacy and /terms cleanly resolve to privacy.html and terms.html with strict headers
    const privRes = await req('/privacy');
    const termsRes = await req('/terms/');
    expect(privRes.status).toBe(200);
    expect(termsRes.status).toBe(200);
    expect(privRes.headers.get('content-security-policy')).toBe(PORTAL_CSP);
    expect(termsRes.headers.get('content-security-policy')).toBe(PORTAL_CSP);
  });
});
