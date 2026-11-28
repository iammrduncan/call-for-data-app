export interface PortalConfig {
  turnstileSiteKey: string;
  turnstileEnabled: boolean;
  maxUploadBytes: number;
  maxBatchFiles?: number;
  multipartThresholdBytes: number;
  partSizeBytes: number;
  presignTtlSeconds: number;
  allowedExtensions?: string[];
  consentVersion: string;
  consentText: string;
  contactEmail: string;
}

export interface CreateSubmissionRequest {
  handle: string;
  email: string;
  creditOptIn?: boolean;
  notes?: string;
  filename: string;
  sizeBytes: number;
  consentAccepted: boolean;
  consentVersion: string;
  secretsScrubbedConfirmed: boolean;
  turnstileToken: string;
}

export interface CreateBatchFileInput {
  filename: string;
  sizeBytes: number;
}

export interface CreateBatchSubmissionsRequest {
  handle: string;
  email: string;
  creditOptIn?: boolean;
  notes?: string;
  files: CreateBatchFileInput[];
  consentAccepted: boolean;
  consentVersion: string;
  secretsScrubbedConfirmed: boolean;
  turnstileToken: string;
}

export interface CreateBatchSubmissionsResponse {
  consentVersion: string;
  submissions: CreateSubmissionResponse[];
}

export interface CreateSingleSubmissionResponse {
  submissionId: string;
  uploadToken: string;
  uploadMode: 'single';
  r2Prefix: string;
  r2Key: string;
  expiresAt: string;
  uploadUrl: string;
  signedHeaders: string[];
  deletionInstructions: string;
}

export interface CreateMultipartSubmissionResponse {
  submissionId: string;
  uploadToken: string;
  uploadMode: 'multipart';
  r2Prefix: string;
  r2Key: string;
  partSizeBytes: number;
  totalParts: number;
  expiresAt: string;
  deletionInstructions: string;
}

export type CreateSubmissionResponse =
  | CreateSingleSubmissionResponse
  | CreateMultipartSubmissionResponse;

export interface PresignedPart {
  partNumber: number;
  url: string;
  expectedBytes: number;
  expiresAt: string;
}

export interface Receipt {
  submissionId: string;
  handle: string;
  email: string;
  creditOptIn?: boolean;
  filename: string;
  declaredSizeBytes: number;
  uploadedSizeBytes: number | null;
  uploadMode: 'single' | 'multipart';
  status: 'pending' | 'uploading' | 'completed' | 'aborted' | 'deleted';
  r2Prefix: string;
  consentVersion: string;
  consentAcceptedAt: string;
  createdAt: string;
  completedAt: string | null;
  deletionInstructions: string;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function parseResponse<T>(res: Response): Promise<T> {
  let payload: unknown;
  try {
    payload = await res.json();
  } catch {
    payload = null;
  }

  if (!res.ok) {
    const msg =
      payload &&
      typeof payload === 'object' &&
      'error' in payload &&
      typeof (payload as { error: unknown }).error === 'string'
        ? (payload as { error: string }).error
        : `Request failed with HTTP ${res.status}`;
    throw new ApiError(msg, res.status, payload);
  }
  return payload as T;
}

export class CallForDataApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: { baseUrl?: string; fetchImpl?: typeof fetch } = {}) {
    this.baseUrl = (options.baseUrl ?? '').replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? fetch.bind(globalThis);
  }

  async getConfig(signal?: AbortSignal): Promise<PortalConfig> {
    const res = await this.fetchImpl(`${this.baseUrl}/api/config`, {
      method: 'GET',
      signal,
    });
    return parseResponse<PortalConfig>(res);
  }

  async createSubmission(
    payload: CreateSubmissionRequest,
    signal?: AbortSignal,
  ): Promise<CreateSubmissionResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/api/submissions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    return parseResponse<CreateSubmissionResponse>(res);
  }

  async createBatchSubmissions(
    payload: CreateBatchSubmissionsRequest,
    signal?: AbortSignal,
  ): Promise<CreateBatchSubmissionsResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/api/submissions/batch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    return parseResponse<CreateBatchSubmissionsResponse>(res);
  }

  async requestPartUrls(
    submissionId: string,
    uploadToken: string,
    partNumbers: number[],
    signal?: AbortSignal,
  ): Promise<{ submissionId: string; parts: PresignedPart[] }> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/submissions/${encodeURIComponent(submissionId)}/parts`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${uploadToken}`,
        },
        body: JSON.stringify({ partNumbers }),
        signal,
      },
    );
    return parseResponse<{ submissionId: string; parts: PresignedPart[] }>(res);
  }

  async completeSubmission(
    submissionId: string,
    uploadToken: string,
    parts?: Array<{ partNumber: number; etag: string }>,
    signal?: AbortSignal,
  ): Promise<{ receipt: Receipt }> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/submissions/${encodeURIComponent(submissionId)}/complete`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${uploadToken}`,
        },
        body: JSON.stringify(parts ? { parts } : {}),
        signal,
      },
    );
    return parseResponse<{ receipt: Receipt }>(res);
  }

  async abortSubmission(
    submissionId: string,
    uploadToken: string,
  ): Promise<{ aborted: boolean; submissionId: string; status: string }> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/submissions/${encodeURIComponent(submissionId)}/abort`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${uploadToken}`,
        },
      },
    );
    return parseResponse<{ aborted: boolean; submissionId: string; status: string }>(
      res,
    );
  }

  async getReceipt(
    submissionId: string,
    uploadToken: string,
    signal?: AbortSignal,
  ): Promise<{ receipt: Receipt }> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/submissions/${encodeURIComponent(submissionId)}/receipt`,
      {
        method: 'GET',
        headers: {
          authorization: `Bearer ${uploadToken}`,
        },
        signal,
      },
    );
    return parseResponse<{ receipt: Receipt }>(res);
  }
}
