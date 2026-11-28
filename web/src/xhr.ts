import {
  UploadAbortedError,
  UploadHttpError,
  type PutBlobResult,
} from './uploader.js';

export function xhrPutBlob(params: {
  url: string;
  blob: Blob;
  onProgress: (loadedBytes: number) => void;
  signal?: AbortSignal;
}): Promise<PutBlobResult> {
  return new Promise((resolve, reject) => {
    if (params.signal?.aborted) {
      reject(new UploadAbortedError());
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(params.url);
    } catch {
      reject(new Error('Refusing upload to invalid presigned URL.'));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing to upload archive over non-HTTPS URL.'));
      return;
    }

    const xhr = new XMLHttpRequest();
    xhr.open('PUT', parsedUrl.toString(), true);

    const onAbort = () => {
      xhr.abort();
      reject(new UploadAbortedError());
    };

    params.signal?.addEventListener('abort', onAbort, { once: true });

    xhr.upload.onprogress = (ev: ProgressEvent<EventTarget>) => {
      if (ev.lengthComputable) {
        params.onProgress(ev.loaded);
      }
    };

    xhr.onload = () => {
      params.signal?.removeEventListener('abort', onAbort);
      if (xhr.status >= 200 && xhr.status < 300) {
        params.onProgress(params.blob.size);
        const rawEtag =
          xhr.getResponseHeader('ETag') || xhr.getResponseHeader('etag');
        let etag = rawEtag ? rawEtag.trim() : '';
        if (etag.startsWith('W/') || etag.startsWith('w/')) {
          etag = etag.slice(2).trim();
        }
        if (etag.length >= 2 && etag.startsWith('"') && etag.endsWith('"')) {
          etag = etag.slice(1, -1).trim();
        }
        resolve({ etag: etag || null });
      } else {
        reject(
          new UploadHttpError(
            `R2 upload failed with HTTP ${xhr.status}`,
            xhr.status,
          ),
        );
      }
    };

    xhr.onerror = () => {
      params.signal?.removeEventListener('abort', onAbort);
      reject(new Error('Network error while uploading directly to R2.'));
    };

    xhr.onabort = () => {
      params.signal?.removeEventListener('abort', onAbort);
      reject(new UploadAbortedError());
    };

    xhr.send(params.blob);
  });
}
