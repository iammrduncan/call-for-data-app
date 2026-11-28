const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function generateSubmissionId(now: Date = new Date()): string {
  const ts = now.getTime().toString(36).padStart(9, '0');
  const random = new Uint8Array(10);
  crypto.getRandomValues(random);
  return `sub_${ts}_${bytesToHex(random)}`;
}

export function generateUploadToken(): string {
  const random = new Uint8Array(32);
  crypto.getRandomValues(random);
  return `cfd_tok_${bytesToBase64Url(random)}`;
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

export async function hmacSha256Bytes(
  key: Uint8Array | string,
  message: string,
): Promise<Uint8Array> {
  const rawKey = typeof key === 'string' ? encoder.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message));
  return new Uint8Array(sig);
}

export async function timingSafeEqualStrings(
  a: string,
  b: string,
): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  let diff = 0;
  for (let i = 0; i < hashA.length; i += 1) {
    diff |= hashA[i]! ^ hashB[i]!;
  }
  return diff === 0 && a.length === b.length;
}
