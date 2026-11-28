import { readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = resolve(__dirname, '../migrations');

/**
 * Real SQLite-backed D1Database test double executing all D1 SQL migrations in order.
 */
export class MockD1Database {
  public readonly sqlite: DatabaseSync;
  private closed = false;

  constructor() {
    this.sqlite = new DatabaseSync(':memory:');
    const files = readdirSync(MIGRATIONS_DIR)
      .filter((f) => f.endsWith('.sql'))
      .sort();
    for (const file of files) {
      const sql = readFileSync(resolve(MIGRATIONS_DIR, file), 'utf8');
      this.sqlite.exec(sql);
    }
  }

  prepare(query: string): D1PreparedStatement {
    return new MockD1PreparedStatement(
      this.sqlite,
      query,
      [],
    ) as unknown as D1PreparedStatement;
  }

  async batch<T = unknown>(
    statements: D1PreparedStatement[],
  ): Promise<D1Result<T>[]> {
    const out: D1Result<T>[] = [];
    for (const stmt of statements) {
      out.push(await stmt.all<T>());
    }
    return out;
  }

  async exec(query: string): Promise<D1ExecResult> {
    this.sqlite.exec(query);
    return { count: 1, duration: 0 };
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.sqlite.close();
    }
  }
}

class MockD1PreparedStatement {
  constructor(
    private readonly sqlite: DatabaseSync,
    private readonly query: string,
    private readonly values: unknown[],
  ) {}

  bind(...values: unknown[]): MockD1PreparedStatement {
    return new MockD1PreparedStatement(this.sqlite, this.query, values);
  }

  async first<T = unknown>(colName?: string): Promise<T | null> {
    const stmt = this.sqlite.prepare(this.query);
    const row = stmt.get(...(this.values as never[])) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    if (colName) {
      return (row[colName] as T) ?? null;
    }
    return { ...row } as T;
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.sqlite.prepare(this.query);
    const info = stmt.run(...(this.values as never[]));
    return {
      results: [],
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: Number(info.changes ?? 0),
        last_row_id: Number(info.lastInsertRowid ?? 0),
        changed_db: Number(info.changes ?? 0) > 0,
        changes: Number(info.changes ?? 0),
      },
    };
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const stmt = this.sqlite.prepare(this.query);
    const rows = stmt.all(...(this.values as never[])) as Array<
      Record<string, unknown>
    >;
    return {
      results: rows.map((r) => ({ ...r })) as T[],
      success: true,
      meta: {
        duration: 0,
        size_after: 0,
        rows_read: rows.length,
        rows_written: 0,
        last_row_id: 0,
        changed_db: false,
        changes: 0,
      },
    };
  }
}

interface StoredObject {
  key: string;
  size: number;
  etag: string;
  customMetadata?: Record<string, string>;
}

interface ActiveMultipart {
  key: string;
  uploadId: string;
  customMetadata?: Record<string, string>;
  parts: Map<number, { etag: string; size: number }>;
  aborted: boolean;
  completed: boolean;
}

/**
 * In-memory R2Bucket test double with multipart upload lifecycle and paginated prefix listing.
 */
export class MockR2Bucket {
  public readonly objects = new Map<string, StoredObject>();
  public readonly multiparts = new Map<string, ActiveMultipart>();
  public listPageSizeOverride: number | null = null;
  private uploadCounter = 0;

  putTestObject(key: string, size: number, etag = '"test-etag"'): void {
    this.objects.set(key, { key, size, etag });
  }

  recordUploadedPart(
    uploadId: string,
    partNumber: number,
    size: number,
    etag: string,
  ): void {
    const mp = this.multiparts.get(uploadId);
    if (!mp || mp.aborted || mp.completed) {
      throw new Error(`Multipart upload ${uploadId} is not active`);
    }
    // Mirror real Cloudflare R2: S3 presigned UploadPart returns HTTP `ETag: "<hex>"`,
    // while R2's internal part ledger stores the unquoted hex string and Workers'
    // `R2MultipartUpload.complete()` strictly compares against the unquoted value (10025).
    const unquoted =
      etag.length >= 2 && etag.startsWith('"') && etag.endsWith('"')
        ? etag.slice(1, -1)
        : etag;
    mp.parts.set(partNumber, { etag: unquoted, size });
  }

  async head(key: string): Promise<R2Object | null> {
    const obj = this.objects.get(key);
    if (!obj) return null;
    return {
      key: obj.key,
      size: obj.size,
      etag: obj.etag,
      httpEtag: obj.etag,
      version: '1',
      uploaded: new Date(),
      checksums: { toJSON: () => ({}) },
      storageClass: 'Standard',
      customMetadata: obj.customMetadata,
      writeHttpMetadata: () => {},
    } as unknown as R2Object;
  }

  async delete(keys: string | string[]): Promise<void> {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) {
      this.objects.delete(k);
    }
  }

  async list(options?: R2ListOptions): Promise<R2Objects> {
    const prefix = options?.prefix ?? '';
    const requestedLimit = options?.limit ?? 1000;
    const limit = this.listPageSizeOverride
      ? Math.min(requestedLimit, this.listPageSizeOverride)
      : requestedLimit;
    const cursorKey = options?.cursor;

    const matching = [...this.objects.values()]
      .filter((o) => o.key.startsWith(prefix))
      .filter((o) => (cursorKey ? o.key > cursorKey : true))
      .sort((a, b) => a.key.localeCompare(b.key));

    const slice = matching.slice(0, limit);
    const truncated = matching.length > slice.length;
    const nextCursor = slice.length > 0 ? slice[slice.length - 1]!.key : undefined;

    const objects = slice.map(
      (obj) =>
        ({
          key: obj.key,
          size: obj.size,
          etag: obj.etag,
          httpEtag: obj.etag,
          version: '1',
          uploaded: new Date(),
          checksums: { toJSON: () => ({}) },
          storageClass: 'Standard',
          customMetadata: obj.customMetadata,
          writeHttpMetadata: () => {},
        }) as unknown as R2Object,
    );

    return (
      truncated && nextCursor
        ? { objects, truncated: true, cursor: nextCursor, delimitedPrefixes: [] }
        : { objects, truncated: false, delimitedPrefixes: [] }
    ) as R2Objects;
  }

  async createMultipartUpload(
    key: string,
    options?: R2MultipartOptions,
  ): Promise<R2MultipartUpload> {
    this.uploadCounter += 1;
    const uploadId = `mpu_${this.uploadCounter}_${key.replace(/[^A-Za-z0-9]/g, '_')}`;
    const mp: ActiveMultipart = {
      key,
      uploadId,
      customMetadata: options?.customMetadata,
      parts: new Map(),
      aborted: false,
      completed: false,
    };
    this.multiparts.set(uploadId, mp);
    return this.buildMultipartHandle(mp);
  }

  resumeMultipartUpload(key: string, uploadId: string): R2MultipartUpload {
    const mp = this.multiparts.get(uploadId);
    if (!mp || mp.key !== key) {
      throw new Error(`No multipart upload found for ${key} (${uploadId})`);
    }
    return this.buildMultipartHandle(mp);
  }

  private buildMultipartHandle(mp: ActiveMultipart): R2MultipartUpload {
    const bucket = this;
    return {
      key: mp.key,
      uploadId: mp.uploadId,
      async uploadPart(
        partNumber: number,
        value: ArrayBuffer | Uint8Array | string,
      ): Promise<R2UploadedPart> {
        if (mp.aborted || mp.completed) {
          throw new Error('Multipart upload is closed');
        }
        const size =
          typeof value === 'string' ? value.length : value.byteLength;
        const etag = `etag-part-${partNumber}`;
        mp.parts.set(partNumber, { etag, size });
        return { partNumber, etag };
      },
      async abort(): Promise<void> {
        mp.aborted = true;
        mp.parts.clear();
      },
      async complete(uploadedParts: R2UploadedPart[]): Promise<R2Object> {
        if (mp.aborted || mp.completed) {
          throw new Error('Multipart upload is closed');
        }
        let totalSize = 0;
        for (const p of uploadedParts) {
          const recorded = mp.parts.get(p.partNumber);
          if (!recorded || recorded.etag !== p.etag) {
            throw new Error(
              'completeMultipartUpload: One or more of the specified parts could not be found. (10025)',
            );
          }
          totalSize += recorded.size;
        }
        mp.completed = true;
        const etag = `"mp-complete-${uploadedParts.length}"`;
        bucket.objects.set(mp.key, {
          key: mp.key,
          size: totalSize,
          etag,
          customMetadata: mp.customMetadata,
        });
        return (await bucket.head(mp.key))!;
      },
    } as unknown as R2MultipartUpload;
  }
}
