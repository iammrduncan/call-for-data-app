/**
 * Write-only AWS SigV4 presigner for Cloudflare R2.
 *
 * SECURITY INVARIANT:
 * This module ONLY signs PUT requests (PutObject / UploadPart) targeting keys
 * strictly under `submissions/sub_<id>/<sanitized_filename>` with a mandatory
 * signed `content-length` header and <= 1 hour TTL. It intentionally has NO
 * capability to sign GET, HEAD, or DELETE URLs so uploaded data can never be
 * downloaded via this Worker.
 */

import { bytesToHex, hmacSha256Bytes, sha256Hex } from './crypto.js';
import {
  MAX_PART_SIZE_BYTES,
  MAX_PRESIGN_TTL_SECONDS,
  MIN_PRESIGN_TTL_SECONDS,
} from './config.js';

const STRICT_SUBMISSION_KEY_RE =
  /^submissions\/sub_[a-z0-9_]+\/[A-Za-z0-9._-]+$/;

export interface R2Credentials {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
}

export interface PresignPutRequest {
  credentials: R2Credentials;
  key: string;
  contentLength: number;
  expiresInSeconds: number;
  queryParams?: Record<string, string>;
  now?: Date;
}

export interface PresignResult {
  url: string;
  expiresAt: string;
  signedHeaders: string[];
}

export function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function encodeObjectPath(bucket: string, key: string): string {
  const cleanKey = key.replace(/^\/+/, '');
  const segments = [bucket, ...cleanKey.split('/')].map((seg) =>
    encodeRfc3986(seg),
  );
  return `/${segments.join('/')}`;
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString();
  const dateStamp = iso.slice(0, 10).replace(/-/g, '');
  const timeStamp = iso.slice(11, 19).replace(/:/g, '');
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

export function getR2Credentials(
  env: {
    R2_ACCOUNT_ID?: string;
    R2_ACCESS_KEY_ID?: string;
    R2_SECRET_ACCESS_KEY?: string;
  },
  bucketName: string,
): R2Credentials | null {
  const accountId = (env.R2_ACCOUNT_ID || '').trim();
  const accessKeyId = (env.R2_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = (env.R2_SECRET_ACCESS_KEY || '').trim();
  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    return null;
  }
  return { accountId, accessKeyId, secretAccessKey, bucketName };
}

export async function createPresignedR2PutUrl(
  req: PresignPutRequest,
): Promise<PresignResult> {
  const { credentials, key } = req;

  if (!STRICT_SUBMISSION_KEY_RE.test(key) || key.includes('..')) {
    throw new Error(
      'Invalid R2 object key: presigned PUT keys must match submissions/sub_<id>/<filename>',
    );
  }
  if (
    !Number.isInteger(req.expiresInSeconds) ||
    req.expiresInSeconds < MIN_PRESIGN_TTL_SECONDS ||
    req.expiresInSeconds > MAX_PRESIGN_TTL_SECONDS
  ) {
    throw new Error(
      `expiresInSeconds must be an integer between ${MIN_PRESIGN_TTL_SECONDS} and ${MAX_PRESIGN_TTL_SECONDS}`,
    );
  }
  if (
    !Number.isSafeInteger(req.contentLength) ||
    req.contentLength <= 0 ||
    req.contentLength > MAX_PART_SIZE_BYTES
  ) {
    throw new Error(
      `contentLength must be a positive safe integer <= ${MAX_PART_SIZE_BYTES}`,
    );
  }

  const method = 'PUT' as const;
  const now = req.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(now);
  const region = 'auto';
  const service = 's3';
  const host = `${credentials.accountId}.r2.cloudflarestorage.com`;
  const canonicalUri = encodeObjectPath(credentials.bucketName, key);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;

  // Always sign both content-length and host so R2 rejects payloads of any other byte size.
  const headerPairs: Array<[string, string]> = [
    ['content-length', String(req.contentLength)],
    ['host', host],
  ];

  const signedHeadersList = headerPairs.map(([k]) => k);
  const signedHeaders = signedHeadersList.join(';');
  const canonicalHeaders =
    headerPairs.map(([k, v]) => `${k}:${v.trim()}`).join('\n') + '\n';

  const queryPairs: Array<[string, string]> = [
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${credentials.accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(req.expiresInSeconds)],
    ['X-Amz-SignedHeaders', signedHeaders],
  ];

  if (req.queryParams) {
    for (const [k, v] of Object.entries(req.queryParams)) {
      queryPairs.push([k, v]);
    }
  }

  const encodedQueryPairs = queryPairs
    .map(([k, v]): [string, string] => [encodeRfc3986(k), encodeRfc3986(v)])
    .sort((a, b) => {
      if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
      if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
      return 0;
    });

  const canonicalQueryString = encodedQueryPairs
    .map(([k, v]) => `${k}=${v}`)
    .join('&');

  const payloadHash = 'UNSIGNED-PAYLOAD';
  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const canonicalRequestHash = await sha256Hex(canonicalRequest);
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    canonicalRequestHash,
  ].join('\n');

  const kDate = await hmacSha256Bytes(
    `AWS4${credentials.secretAccessKey}`,
    dateStamp,
  );
  const kRegion = await hmacSha256Bytes(kDate, region);
  const kService = await hmacSha256Bytes(kRegion, service);
  const kSigning = await hmacSha256Bytes(kService, 'aws4_request');
  const signature = bytesToHex(await hmacSha256Bytes(kSigning, stringToSign));

  const url = `https://${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;
  const expiresAt = new Date(
    now.getTime() + req.expiresInSeconds * 1000,
  ).toISOString();

  return {
    url,
    expiresAt,
    signedHeaders: signedHeadersList,
  };
}

export async function presignPutObject(params: {
  credentials: R2Credentials;
  key: string;
  contentLength: number;
  expiresInSeconds: number;
  now?: Date;
}): Promise<PresignResult> {
  return createPresignedR2PutUrl({
    credentials: params.credentials,
    key: params.key,
    contentLength: params.contentLength,
    expiresInSeconds: params.expiresInSeconds,
    now: params.now,
  });
}

export async function presignUploadPart(params: {
  credentials: R2Credentials;
  key: string;
  uploadId: string;
  partNumber: number;
  contentLength: number;
  expiresInSeconds: number;
  now?: Date;
}): Promise<PresignResult> {
  if (!params.uploadId) {
    throw new Error('uploadId is required for multipart part presigning');
  }
  if (
    !Number.isInteger(params.partNumber) ||
    params.partNumber < 1 ||
    params.partNumber > 10_000
  ) {
    throw new Error('partNumber must be an integer between 1 and 10000');
  }
  return createPresignedR2PutUrl({
    credentials: params.credentials,
    key: params.key,
    contentLength: params.contentLength,
    expiresInSeconds: params.expiresInSeconds,
    queryParams: {
      partNumber: String(params.partNumber),
      uploadId: params.uploadId,
    },
    now: params.now,
  });
}
