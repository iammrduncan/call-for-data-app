import type { AppConfig, Env } from './types.js';

export const TURNSTILE_VERIFY_URL =
  'https://challenges.cloudflare.com/turnstile/v0/siteverify';

// Cloudflare's documented always-pass dummy secret key (must never be used in production).
const CLOUDFLARE_DUMMY_PASS_SECRET = '1x0000000000000000000000000000000AA';

export interface TurnstileVerificationResult {
  ok: boolean;
  status?: number;
  error?: string;
  errorCodes?: string[];
  bypassed?: boolean;
}

interface TurnstileSiteverifyResponse {
  success: boolean;
  'error-codes'?: string[];
  hostname?: string;
  challenge_ts?: string;
}

export async function verifyTurnstileToken(params: {
  env: Env;
  config: AppConfig;
  token: string;
  remoteIp?: string | null;
  fetchImpl?: typeof fetch;
}): Promise<TurnstileVerificationResult> {
  const { env, config, token, remoteIp } = params;
  const fetchFn = params.fetchImpl ?? fetch;

  if (config.devSkipTurnstile) {
    return { ok: true, bypassed: true };
  }

  const secret = (env.TURNSTILE_SECRET_KEY || '').trim();
  if (!secret) {
    return {
      ok: false,
      status: 503,
      error: 'Turnstile verification is not configured on the server.',
    };
  }

  if (
    config.environment !== 'development' &&
    secret === CLOUDFLARE_DUMMY_PASS_SECRET
  ) {
    return {
      ok: false,
      status: 503,
      error:
        'Refusing to accept Cloudflare Turnstile dummy test secret key in non-development environment.',
    };
  }

  const trimmedToken = token.trim();
  if (!trimmedToken) {
    return {
      ok: false,
      status: 400,
      error: 'Turnstile verification token is required.',
    };
  }

  const form = new URLSearchParams();
  form.set('secret', secret);
  form.set('response', trimmedToken);
  if (remoteIp && remoteIp.trim()) {
    form.set('remoteip', remoteIp.trim());
  }

  let res: Response;
  try {
    res = await fetchFn(TURNSTILE_VERIFY_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
  } catch {
    return {
      ok: false,
      status: 502,
      error: 'Failed to reach Cloudflare Turnstile verification service.',
    };
  }

  if (!res.ok) {
    return {
      ok: false,
      status: 502,
      error: `Turnstile verification service returned HTTP ${res.status}.`,
    };
  }

  let data: TurnstileSiteverifyResponse;
  try {
    data = (await res.json()) as TurnstileSiteverifyResponse;
  } catch {
    return {
      ok: false,
      status: 502,
      error: 'Invalid response from Turnstile verification service.',
    };
  }

  if (!data.success) {
    return {
      ok: false,
      status: 403,
      error: 'Turnstile verification failed. Please retry the challenge.',
      errorCodes: Array.isArray(data['error-codes']) ? data['error-codes'] : [],
    };
  }

  if (config.turnstileExpectedHostname) {
    const actualHostname = (data.hostname || '').trim().toLowerCase();
    if (!actualHostname || actualHostname !== config.turnstileExpectedHostname) {
      return {
        ok: false,
        status: 403,
        error: 'Turnstile token hostname mismatch.',
        errorCodes: ['hostname-mismatch'],
      };
    }
  }

  return { ok: true };
}
