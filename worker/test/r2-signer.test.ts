import { describe, expect, it } from 'vitest';
import {
  createPresignedR2PutUrl,
  encodeObjectPath,
  encodeRfc3986,
  presignPutObject,
  presignUploadPart,
  type R2Credentials,
} from '../src/r2-signer.js';

const TEST_CREDS: R2Credentials = {
  accountId: '0123456789abcdef0123456789abcdef',
  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  bucketName: 'call-for-data-raw',
};

describe('r2-signer (AWS SigV4 presigned URLs)', () => {
  it('RFC 3986 encodes reserved characters including !, *, (), and spaces', () => {
    expect(encodeRfc3986("a b!c'd(e)f*g")).toBe('a%20b%21c%27d%28e%29f%2Ag');
    expect(encodeObjectPath('my-bucket', 'submissions/sub_1/my file (1).tar.gz')).toBe(
      '/my-bucket/submissions/sub_1/my%20file%20%281%29.tar.gz',
    );
  });

  it('produces deterministic SigV4 presigned PUT URL with signed content-length and 1h TTL', async () => {
    const fixedNow = new Date('2026-11-28T03:00:00.000Z');
    const result = await presignPutObject({
      credentials: TEST_CREDS,
      key: 'submissions/sub_abc123/traces.tar.gz',
      contentLength: 1_048_576,
      expiresInSeconds: 3600,
      now: fixedNow,
    });

    expect(result.expiresAt).toBe('2026-11-28T04:00:00.000Z');
    expect(result.signedHeaders).toEqual(['content-length', 'host']);

    const parsed = new URL(result.url);
    expect(parsed.protocol).toBe('https:');
    expect(parsed.host).toBe(`${TEST_CREDS.accountId}.r2.cloudflarestorage.com`);
    expect(parsed.pathname).toBe(
      '/call-for-data-raw/submissions/sub_abc123/traces.tar.gz',
    );
    expect(parsed.searchParams.get('X-Amz-Algorithm')).toBe('AWS4-HMAC-SHA256');
    expect(parsed.searchParams.get('X-Amz-Credential')).toBe(
      'AKIAIOSFODNN7EXAMPLE/20261128/auto/s3/aws4_request',
    );
    expect(parsed.searchParams.get('X-Amz-Date')).toBe('20261128T030000Z');
    expect(parsed.searchParams.get('X-Amz-Expires')).toBe('3600');
    expect(parsed.searchParams.get('X-Amz-SignedHeaders')).toBe(
      'content-length;host',
    );
    expect(parsed.searchParams.get('X-Amz-Signature')).toMatch(/^[0-9a-f]{64}$/);

    // Deterministic output for identical inputs.
    const second = await presignPutObject({
      credentials: TEST_CREDS,
      key: 'submissions/sub_abc123/traces.tar.gz',
      contentLength: 1_048_576,
      expiresInSeconds: 3600,
      now: fixedNow,
    });
    expect(second.url).toBe(result.url);

    // Changing contentLength must change the signature (prevents size spoofing).
    const larger = await presignPutObject({
      credentials: TEST_CREDS,
      key: 'submissions/sub_abc123/traces.tar.gz',
      contentLength: 1_048_577,
      expiresInSeconds: 3600,
      now: fixedNow,
    });
    expect(new URL(larger.url).searchParams.get('X-Amz-Signature')).not.toBe(
      parsed.searchParams.get('X-Amz-Signature'),
    );
  });

  it('produces valid SigV4 presigned UploadPart URL with sorted partNumber & uploadId query params', async () => {
    const fixedNow = new Date('2026-11-28T03:15:30.000Z');
    const result = await presignUploadPart({
      credentials: TEST_CREDS,
      key: 'submissions/sub_mp1/big.tar.gz',
      uploadId: 'mpu_test/123+abc=',
      partNumber: 2,
      contentLength: 52_428_800,
      expiresInSeconds: 1800,
      now: fixedNow,
    });

    const parsed = new URL(result.url);
    expect(parsed.searchParams.get('partNumber')).toBe('2');
    expect(parsed.searchParams.get('uploadId')).toBe('mpu_test/123+abc=');
    expect(parsed.searchParams.get('X-Amz-Expires')).toBe('1800');
    expect(parsed.searchParams.get('X-Amz-SignedHeaders')).toBe(
      'content-length;host',
    );
    expect(parsed.searchParams.get('X-Amz-Signature')).toMatch(/^[0-9a-f]{64}$/);

    // Verify canonical query ordering: X-Amz-* < partNumber < uploadId (ASCII uppercase before lowercase).
    const rawQuery = parsed.search.slice(1).split('&').map((p) => p.split('=')[0]);
    expect(rawQuery).toEqual([
      'X-Amz-Algorithm',
      'X-Amz-Credential',
      'X-Amz-Date',
      'X-Amz-Expires',
      'X-Amz-SignedHeaders',
      'partNumber',
      'uploadId',
      'X-Amz-Signature',
    ]);
  });

  it('rejects non-submission keys, path traversal keys, invalid TTLs, and invalid part numbers', async () => {
    await expect(
      createPresignedR2PutUrl({
        credentials: TEST_CREDS,
        key: '../escape.tar.gz',
        contentLength: 100,
        expiresInSeconds: 3600,
      }),
    ).rejects.toThrow(/Invalid R2 object key/);

    await expect(
      createPresignedR2PutUrl({
        credentials: TEST_CREDS,
        key: 'other-folder/secret.tar.gz',
        contentLength: 100,
        expiresInSeconds: 3600,
      }),
    ).rejects.toThrow(/Invalid R2 object key/);

    await expect(
      presignPutObject({
        credentials: TEST_CREDS,
        key: 'submissions/sub_1/a.tar.gz',
        contentLength: 100,
        expiresInSeconds: 7200,
      }),
    ).rejects.toThrow(/expiresInSeconds/);

    await expect(
      presignUploadPart({
        credentials: TEST_CREDS,
        key: 'submissions/sub_1/a.tar.gz',
        uploadId: 'u1',
        partNumber: 0,
        contentLength: 100,
        expiresInSeconds: 3600,
      }),
    ).rejects.toThrow(/partNumber/);
  });
});
