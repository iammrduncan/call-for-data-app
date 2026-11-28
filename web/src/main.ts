import {
  CallForDataApiClient,
  type PortalConfig,
  type Receipt,
} from './api.js';
import { mountTurnstile, type TurnstileController } from './turnstile.js';
import {
  buildBatchReceiptsDownload,
  buildReceiptDownload,
  DEFAULT_ALLOWED_EXTENSIONS,
  formatBytes,
  formatDuration,
  getMaxBatchFiles,
  isAllowedArchiveFilename,
  mergeQueuedFiles,
  UploadAbortedError,
  uploadBatchSubmissions,
  validateBatchSubmissionForm,
  validateFileSelection,
  type BatchFileProgress,
  type BatchUploadResult,
} from './uploader.js';
import { xhrPutBlob } from './xhr.js';

const api = new CallForDataApiClient();

let config: PortalConfig | null = null;
let selectedFiles: File[] = [];
let turnstileToken = '';
let turnstileCtrl: TurnstileController | null = null;
let activeAbortController: AbortController | null = null;
let lastReceipts: Receipt[] = [];

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing DOM element #${id}`);
  return node as T;
}

const configErrorEl = el<HTMLDivElement>('config-error');
const devBannerEl = el<HTMLDivElement>('dev-banner');
const limitPillEl = el<HTMLSpanElement>('limit-pill');
const uploadSectionEl = el<HTMLElement>('upload-section');
const progressSectionEl = el<HTMLElement>('progress-section');
const receiptSectionEl = el<HTMLElement>('receipt-section');

const formEl = el<HTMLFormElement>('submission-form');
const checkScrubbedEl = el<HTMLInputElement>('check-scrubbed');
const checkReviewedEl = el<HTMLInputElement>('check-reviewed');
const handleEl = el<HTMLInputElement>('handle');
const emailEl = el<HTMLInputElement>('email');
const creditOptInEl = document.getElementById('credit-opt-in') as HTMLInputElement | null;
const notesEl = el<HTMLTextAreaElement>('notes');
const consentAcceptedEl = el<HTMLInputElement>('consent-accepted');
const consentTextEl = el<HTMLParagraphElement>('consent-text');
const consentVersionBadgeEl = el<HTMLSpanElement>('consent-version-badge');
const turnstileWrapperEl = el<HTMLDivElement>('turnstile-wrapper');
const turnstileContainerEl = el<HTMLDivElement>('turnstile-container');
const formErrorEl = el<HTMLDivElement>('form-error');
const submitBtnEl = el<HTMLButtonElement>('submit-btn');

const dropzoneEl = el<HTMLDivElement>('dropzone');
const fileInputEl = el<HTMLInputElement>('file-input');
const dropzoneEmptyEl = el<HTMLDivElement>('dropzone-empty');
const dropzoneHintEl = el<HTMLSpanElement>('dropzone-hint');
const dropzoneSelectedEl = el<HTMLDivElement>('dropzone-selected');
const selectedSummaryEl = el<HTMLSpanElement>('selected-summary');
const selectedFileListEl = el<HTMLUListElement>('selected-file-list');
const addMoreFilesBtnEl = el<HTMLButtonElement>('add-more-files-btn');
const clearFileBtnEl = el<HTMLButtonElement>('clear-file-btn');

const progressSubIdEl = el<HTMLSpanElement>('progress-submission-id');
const progressBarEl = el<HTMLProgressElement>('progress-bar');
const progressPercentEl = el<HTMLSpanElement>('progress-percent');
const progressBytesEl = el<HTMLSpanElement>('progress-bytes');
const progressSpeedEl = el<HTMLSpanElement>('progress-speed');
const progressEtaEl = el<HTMLSpanElement>('progress-eta');
const progressStatusEl = el<HTMLParagraphElement>('progress-status');
const progressFileListEl = el<HTMLUListElement>('progress-file-list');
const abortBtnEl = el<HTMLButtonElement>('abort-btn');

const receiptHeadingEl = el<HTMLHeadingElement>('receipt-heading');
const receiptSingleEl = el<HTMLDivElement>('receipt-single');
const receiptBatchEl = el<HTMLDivElement>('receipt-batch');
const receiptBatchLabelEl = el<HTMLSpanElement>('receipt-batch-label');
const receiptBatchSummaryEl = el<HTMLElement>('receipt-batch-summary');
const copyAllIdsBtnEl = el<HTMLButtonElement>('copy-all-ids-btn');
const receiptBatchListEl = el<HTMLUListElement>('receipt-batch-list');
const receiptIdEl = el<HTMLElement>('receipt-id');
const receiptDetailsEl = el<HTMLDListElement>('receipt-details');
const receiptDeletionEl = el<HTMLParagraphElement>('receipt-deletion-instructions');
const copyIdBtnEl = el<HTMLButtonElement>('copy-id-btn');
const copyCliBtnEl = document.getElementById('copy-cli-btn') as HTMLButtonElement | null;
const cliCommandsEl = document.getElementById('cli-commands');
const copyAgentPromptBtnEl = document.getElementById('copy-agent-prompt-btn') as HTMLButtonElement | null;
const agentPromptEl = document.getElementById('agent-prompt');
const downloadReceiptBtnEl = el<HTMLButtonElement>('download-receipt-btn');
const newUploadBtnEl = el<HTMLButtonElement>('new-upload-btn');

function showError(target: HTMLElement, message: string | null) {
  if (!message) {
    target.textContent = '';
    target.classList.add('hidden');
  } else {
    target.textContent = message;
    target.classList.remove('hidden');
  }
}

function triggerJsonDownload(dl: {
  filename: string;
  content: string;
  mimeType: string;
}) {
  const blob = new Blob([dl.content], { type: dl.mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = dl.filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function describeFileTag(file: File): { text: string; isError: boolean } {
  if (!config) {
    return { text: 'Ready', isError: false };
  }
  const allowedExts = config.allowedExtensions?.length
    ? config.allowedExtensions
    : DEFAULT_ALLOWED_EXTENSIONS;
  if (!isAllowedArchiveFilename(file.name, allowedExts)) {
    return { text: 'Unsupported type', isError: true };
  }
  if (file.size <= 0) {
    return { text: 'Empty (0 B)', isError: true };
  }
  if (file.size > config.maxUploadBytes) {
    return {
      text: `Too large (max ${formatBytes(config.maxUploadBytes)})`,
      isError: true,
    };
  }
  if (file.size > config.multipartThresholdBytes) {
    const parts = Math.ceil(file.size / config.partSizeBytes);
    return { text: `Multipart · ${parts} parts`, isError: false };
  }
  return { text: 'Direct upload', isError: false };
}

function renderSelectedFiles() {
  showError(formErrorEl, null);

  if (selectedFiles.length === 0) {
    fileInputEl.value = '';
    selectedFileListEl.textContent = '';
    dropzoneEmptyEl.classList.remove('hidden');
    dropzoneSelectedEl.classList.add('hidden');
    submitBtnEl.textContent = 'Upload archive';
    return;
  }

  const totalBytes = selectedFiles.reduce((sum, f) => sum + f.size, 0);
  const maxBatch = getMaxBatchFiles(config);
  const plural = selectedFiles.length === 1 ? 'file' : 'files';
  selectedSummaryEl.textContent =
    `${selectedFiles.length} ${plural} · ${formatBytes(totalBytes)} total (max ${maxBatch})`;

  selectedFileListEl.textContent = '';
  selectedFiles.forEach((file, idx) => {
    const li = document.createElement('li');
    li.className = 'file-queue-item';

    const mainCol = document.createElement('div');
    mainCol.className = 'file-queue-main';

    const nameEl = document.createElement('strong');
    nameEl.className = 'file-queue-name';
    nameEl.textContent = file.name;

    const metaRow = document.createElement('div');
    metaRow.className = 'file-queue-meta';

    const sizeEl = document.createElement('span');
    sizeEl.className = 'mono';
    sizeEl.textContent = formatBytes(file.size);

    const tag = describeFileTag(file);
    const modeEl = document.createElement('span');
    modeEl.className = tag.isError ? 'meta-tag meta-tag-error' : 'meta-tag';
    modeEl.textContent = tag.text;

    metaRow.append(sizeEl, modeEl);
    mainCol.append(nameEl, metaRow);

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn-text file-queue-remove';
    removeBtn.textContent = 'Remove';
    removeBtn.setAttribute('aria-label', `Remove ${file.name}`);
    removeBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      selectedFiles = selectedFiles.filter((_, i) => i !== idx);
      renderSelectedFiles();
    });

    li.append(mainCol, removeBtn);
    selectedFileListEl.appendChild(li);
  });

  if (config) {
    const selectionErr = validateFileSelection(selectedFiles, config);
    if (selectionErr) {
      showError(formErrorEl, selectionErr);
    }
  }

  submitBtnEl.textContent =
    selectedFiles.length === 1
      ? 'Upload archive'
      : `Upload ${selectedFiles.length} archives`;

  dropzoneEmptyEl.classList.add('hidden');
  dropzoneSelectedEl.classList.remove('hidden');
}

function addFilesToQueue(incoming: FileList | File[]) {
  const list = Array.from(incoming);
  if (list.length === 0) return;
  const merged = mergeQueuedFiles(selectedFiles, list);
  selectedFiles = merged.files;
  fileInputEl.value = '';
  renderSelectedFiles();
}

function renderProgressFileList(items: readonly BatchFileProgress[]) {
  if (items.length <= 1) {
    progressFileListEl.classList.add('hidden');
    progressFileListEl.textContent = '';
    return;
  }

  progressFileListEl.classList.remove('hidden');
  progressFileListEl.textContent = '';

  for (const item of items) {
    const li = document.createElement('li');
    li.className = 'progress-file-item';

    const row = document.createElement('div');
    row.className = 'progress-file-row';

    const nameEl = document.createElement('span');
    nameEl.className = 'progress-file-name';
    nameEl.textContent = item.filename;

    const pill = document.createElement('span');
    if (item.status === 'completed') {
      pill.className = 'status-pill status-pill-ok';
      pill.textContent = 'Completed';
    } else if (item.status === 'failed') {
      pill.className = 'status-pill status-pill-err';
      pill.textContent = 'Failed';
    } else if (item.status === 'aborted') {
      pill.className = 'status-pill status-pill-muted';
      pill.textContent = 'Cancelled';
    } else if (item.status === 'completing') {
      pill.className = 'status-pill';
      pill.textContent = 'Finalizing…';
    } else if (item.status === 'uploading') {
      pill.className = 'status-pill';
      pill.textContent = `${item.percent.toFixed(1)}%`;
    } else {
      pill.className = 'status-pill status-pill-muted';
      pill.textContent = 'Queued';
    }

    row.append(nameEl, pill);

    const bar = document.createElement('progress');
    bar.className = 'progress-native progress-mini';
    bar.max = 100;
    bar.value = Math.max(0, Math.min(100, item.percent));

    li.append(row, bar);
    progressFileListEl.appendChild(li);
  }
}

function renderSingleReceipt(receipt: Receipt) {
  lastReceipts = [receipt];
  receiptHeadingEl.textContent = 'Upload complete — save your receipt now';
  receiptSingleEl.classList.remove('hidden');
  receiptBatchEl.classList.add('hidden');

  receiptIdEl.textContent = receipt.submissionId;
  receiptDeletionEl.textContent = receipt.deletionInstructions;

  const entries: Array<[string, string]> = [
    ['Handle', receipt.handle],
    ['Public Credit Opt-In', receipt.creditOptIn ? 'Yes (credit by handle)' : 'No (private)'],
    ['Email', receipt.email],
    ['Archive File', receipt.filename],
    [
      'Uploaded Size',
      formatBytes(receipt.uploadedSizeBytes ?? receipt.declaredSizeBytes),
    ],
    ['Upload Mode', receipt.uploadMode],
    ['R2 Prefix', receipt.r2Prefix],
    ['Consent Version', receipt.consentVersion],
    ['Completed At (UTC)', receipt.completedAt ?? receipt.createdAt],
  ];

  receiptDetailsEl.textContent = '';
  for (const [label, value] of entries) {
    const wrapper = document.createElement('div');
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    wrapper.append(dt, dd);
    receiptDetailsEl.appendChild(wrapper);
  }

  downloadReceiptBtnEl.textContent = 'Download receipt (.json)';
  downloadReceiptBtnEl.disabled = false;
  downloadReceiptBtnEl.classList.remove('hidden');
  newUploadBtnEl.textContent = 'Upload another file';

  uploadSectionEl.classList.add('hidden');
  progressSectionEl.classList.add('hidden');
  receiptSectionEl.classList.remove('hidden');
}

function renderBatchResults(result: BatchUploadResult) {
  if (
    result.items.length === 1 &&
    result.receipts.length === 1 &&
    !result.aborted &&
    result.failedCount === 0
  ) {
    renderSingleReceipt(result.receipts[0]!);
    return;
  }

  lastReceipts = [...result.receipts];
  receiptSingleEl.classList.add('hidden');
  receiptBatchEl.classList.remove('hidden');

  const total = result.items.length;
  const completed = result.receipts.length;
  const failed = result.failedCount;
  const cancelled = result.items.filter((it) => it.status === 'aborted').length;
  const completedBytes = result.receipts.reduce(
    (sum, r) => sum + (r.uploadedSizeBytes ?? r.declaredSizeBytes),
    0,
  );

  if (completed === total && failed === 0 && !result.aborted) {
    receiptHeadingEl.textContent = `All ${total} uploads complete — save your receipts now`;
    receiptBatchLabelEl.textContent = 'Completed submissions';
  } else if (completed > 0) {
    receiptHeadingEl.textContent = 'Batch finished with warnings — save completed receipts now';
    receiptBatchLabelEl.textContent = 'Partial batch summary';
  } else {
    receiptHeadingEl.textContent = 'Upload batch did not complete';
    receiptBatchLabelEl.textContent = 'Batch summary';
  }

  const parts: string[] = [`${completed} of ${total} completed`];
  if (completed > 0) parts[0] += ` (${formatBytes(completedBytes)})`;
  if (failed > 0) parts.push(`${failed} failed`);
  if (cancelled > 0) parts.push(`${cancelled} cancelled`);
  receiptBatchSummaryEl.textContent = parts.join(' · ');

  copyAllIdsBtnEl.disabled = completed === 0;
  copyAllIdsBtnEl.classList.toggle('hidden', completed === 0);

  receiptBatchListEl.textContent = '';
  for (const item of result.items) {
    const li = document.createElement('li');
    li.className = 'receipt-batch-item';

    const head = document.createElement('div');
    head.className = 'receipt-batch-head';

    const nameEl = document.createElement('strong');
    nameEl.className = 'file-queue-name';
    nameEl.textContent = item.filename;

    const pill = document.createElement('span');
    if (item.status === 'completed') {
      pill.className = 'status-pill status-pill-ok';
      pill.textContent = 'Completed';
    } else if (item.status === 'failed') {
      pill.className = 'status-pill status-pill-err';
      pill.textContent = 'Failed';
    } else {
      pill.className = 'status-pill status-pill-muted';
      pill.textContent = 'Cancelled';
    }

    head.append(nameEl, pill);
    li.appendChild(head);

    if (item.receipt) {
      const receipt = item.receipt;
      const meta = document.createElement('div');
      meta.className = 'receipt-batch-meta mono';
      const idCode = document.createElement('code');
      idCode.textContent = receipt.submissionId;
      const sizeSpan = document.createElement('span');
      sizeSpan.className = 'muted';
      sizeSpan.textContent = `${formatBytes(receipt.uploadedSizeBytes ?? receipt.declaredSizeBytes)} · ${receipt.uploadMode}`;
      meta.append(idCode, sizeSpan);

      const actions = document.createElement('div');
      actions.className = 'receipt-batch-actions';

      const copyOneBtn = document.createElement('button');
      copyOneBtn.type = 'button';
      copyOneBtn.className = 'btn-text';
      copyOneBtn.textContent = 'Copy ID';
      copyOneBtn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(receipt.submissionId);
          copyOneBtn.textContent = 'Copied!';
          setTimeout(() => {
            copyOneBtn.textContent = 'Copy ID';
          }, 1800);
        } catch {
          copyOneBtn.textContent = 'Copy failed';
        }
      });

      const dlOneBtn = document.createElement('button');
      dlOneBtn.type = 'button';
      dlOneBtn.className = 'btn-text';
      dlOneBtn.textContent = 'Download (.json)';
      dlOneBtn.addEventListener('click', () => {
        triggerJsonDownload(buildReceiptDownload(receipt));
      });

      actions.append(copyOneBtn, dlOneBtn);
      li.append(meta, actions);
    } else if (item.error) {
      const errP = document.createElement('p');
      errP.className = 'receipt-batch-error';
      errP.textContent = item.error;
      li.appendChild(errP);
    }

    receiptBatchListEl.appendChild(li);
  }

  const contact = config?.contactEmail || 'shannon@iammrduncan.com';
  receiptDeletionEl.textContent =
    completed > 0
      ? `Save your ${completed} Submission ID(s) above. To request deletion later, email ${contact} from your registered address with the Submission ID(s) you want purged from R2 and excluded from future dataset builds. Data already baked into a trained model checkpoint cannot be removed from that checkpoint.`
      : `No files were finalized. Any incomplete uploads were aborted on the server.`;

  if (completed === 0) {
    downloadReceiptBtnEl.disabled = true;
    downloadReceiptBtnEl.classList.add('hidden');
  } else if (completed === 1) {
    downloadReceiptBtnEl.textContent = 'Download receipt (.json)';
    downloadReceiptBtnEl.disabled = false;
    downloadReceiptBtnEl.classList.remove('hidden');
  } else {
    downloadReceiptBtnEl.textContent = `Download all receipts (${completed}) (.json)`;
    downloadReceiptBtnEl.disabled = false;
    downloadReceiptBtnEl.classList.remove('hidden');
  }
  newUploadBtnEl.textContent = 'Upload more files';

  uploadSectionEl.classList.add('hidden');
  progressSectionEl.classList.add('hidden');
  receiptSectionEl.classList.remove('hidden');
}

async function initPortal() {
  submitBtnEl.disabled = true;
  try {
    config = await api.getConfig();
  } catch (err) {
    showError(
      configErrorEl,
      `Could not load portal configuration from /api/config: ${err instanceof Error ? err.message : String(err)}`,
    );
    return;
  }

  const maxBatch = getMaxBatchFiles(config);
  const allowedExts = config.allowedExtensions?.length
    ? config.allowedExtensions
    : DEFAULT_ALLOWED_EXTENSIONS;
  limitPillEl.textContent = `Max ${formatBytes(config.maxUploadBytes)} per file · up to ${maxBatch} files`;
  dropzoneHintEl.textContent =
    `Accepted: ${allowedExts.join(', ')} · up to ${formatBytes(config.maxUploadBytes)} per file · up to ${maxBatch} files per batch`;
  consentTextEl.textContent = config.consentText;
  consentVersionBadgeEl.textContent = config.consentVersion;

  if (!config.turnstileEnabled) {
    devBannerEl.classList.remove('hidden');
    turnstileWrapperEl.classList.add('hidden');
  } else if (
    !config.turnstileSiteKey ||
    config.turnstileSiteKey === 'REPLACE_WITH_TURNSTILE_SITE_KEY'
  ) {
    showError(
      configErrorEl,
      'Turnstile site key is not yet configured in worker/wrangler.toml.',
    );
  } else {
    try {
      turnstileCtrl = await mountTurnstile({
        container: turnstileContainerEl,
        siteKey: config.turnstileSiteKey,
        onToken: (tok) => {
          turnstileToken = tok;
          if (tok) showError(formErrorEl, null);
        },
        onError: (msg) => showError(formErrorEl, msg),
      });
    } catch (err) {
      showError(
        configErrorEl,
        err instanceof Error ? err.message : 'Failed to initialize Turnstile.',
      );
    }
  }

  submitBtnEl.disabled = false;
}

dropzoneEl.addEventListener('click', (e) => {
  const target = e.target as HTMLElement;
  if (target.closest('.file-queue-actions') || target.closest('.file-queue-remove')) {
    return;
  }
  fileInputEl.click();
});

dropzoneEl.addEventListener('keydown', (e) => {
  if (e.target !== dropzoneEl) return;
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    fileInputEl.click();
  }
});

dropzoneEl.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropzoneEl.classList.add('drag-over');
});

dropzoneEl.addEventListener('dragleave', () => {
  dropzoneEl.classList.remove('drag-over');
});

dropzoneEl.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzoneEl.classList.remove('drag-over');
  if (e.dataTransfer?.files?.length) {
    addFilesToQueue(e.dataTransfer.files);
  }
});

fileInputEl.addEventListener('change', () => {
  if (fileInputEl.files?.length) {
    addFilesToQueue(fileInputEl.files);
  }
});

addMoreFilesBtnEl.addEventListener('click', (e) => {
  e.stopPropagation();
  fileInputEl.click();
});

clearFileBtnEl.addEventListener('click', (e) => {
  e.stopPropagation();
  selectedFiles = [];
  renderSelectedFiles();
});

formEl.addEventListener('submit', async (e) => {
  e.preventDefault();
  showError(formErrorEl, null);

  if (!config) {
    showError(formErrorEl, 'Portal configuration is not loaded yet.');
    return;
  }

  const formState = {
    handle: handleEl.value,
    email: emailEl.value,
    creditOptIn: Boolean(creditOptInEl?.checked),
    notes: notesEl.value,
    secretsScrubbedChecked: checkScrubbedEl.checked,
    filesReviewedChecked: checkReviewedEl.checked,
    consentAccepted: consentAcceptedEl.checked,
    turnstileToken,
  };

  const validationError = validateBatchSubmissionForm(
    formState,
    selectedFiles,
    config,
  );
  if (validationError) {
    showError(formErrorEl, validationError);
    return;
  }

  const filesToUpload = [...selectedFiles];
  activeAbortController = new AbortController();
  submitBtnEl.disabled = true;
  abortBtnEl.disabled = false;

  uploadSectionEl.classList.add('hidden');
  receiptSectionEl.classList.add('hidden');
  progressSectionEl.classList.remove('hidden');
  progressSubIdEl.textContent =
    filesToUpload.length === 1
      ? 'initializing…'
      : `initializing ${filesToUpload.length} files…`;
  progressBarEl.value = 0;
  progressPercentEl.textContent = '0%';
  progressBytesEl.textContent = `0 B / ${formatBytes(filesToUpload.reduce((s, f) => s + f.size, 0))}`;
  progressSpeedEl.textContent = '—';
  progressEtaEl.textContent = 'ETA —';
  progressFileListEl.classList.add('hidden');
  progressFileListEl.textContent = '';

  try {
    const result = await uploadBatchSubmissions({
      api,
      config,
      form: formState,
      files: filesToUpload,
      signal: activeAbortController.signal,
      putBlobImpl: xhrPutBlob,
      onProgress: (snap) => {
        const active = snap.files[snap.activeIndex];
        if (snap.totalFiles === 1) {
          if (active?.submissionId) {
            progressSubIdEl.textContent = active.submissionId;
          }
        } else {
          const idPart = active?.submissionId ? ` · ${active.submissionId}` : '';
          progressSubIdEl.textContent =
            `File ${Math.min(snap.activeIndex + 1, snap.totalFiles)} of ${snap.totalFiles}${idPart}`;
        }
        progressBarEl.value = Math.max(0, Math.min(100, snap.percent));
        progressPercentEl.textContent = `${snap.percent.toFixed(1)}%`;
        progressBytesEl.textContent = `${formatBytes(snap.uploadedBytes)} / ${formatBytes(snap.totalBytes)}`;
        progressSpeedEl.textContent = `${formatBytes(snap.bytesPerSecond)}/s`;
        progressEtaEl.textContent = `ETA ${formatDuration(snap.etaSeconds)}`;
        progressStatusEl.textContent = snap.message;
        renderProgressFileList(snap.files);
      },
    });
    if (result.items.length === 1 && result.receipts.length === 0 && result.failedCount === 1) {
      throw new Error(result.items[0]?.error || 'Upload failed unexpectedly.');
    }
    renderBatchResults(result);
  } catch (err) {
    progressSectionEl.classList.add('hidden');
    uploadSectionEl.classList.remove('hidden');
    turnstileCtrl?.reset();
    if (err instanceof UploadAbortedError) {
      showError(formErrorEl, 'Upload cancelled and aborted on the server.');
    } else {
      showError(
        formErrorEl,
        err instanceof Error ? err.message : 'Upload failed unexpectedly.',
      );
    }
  } finally {
    activeAbortController = null;
    submitBtnEl.disabled = false;
  }
});

abortBtnEl.addEventListener('click', () => {
  abortBtnEl.disabled = true;
  progressStatusEl.textContent = 'Cancelling and aborting upload…';
  activeAbortController?.abort();
});

copyAgentPromptBtnEl?.addEventListener('click', async () => {
  const text = agentPromptEl?.textContent?.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copyAgentPromptBtnEl.textContent = 'Copied';
    setTimeout(() => {
      copyAgentPromptBtnEl.textContent = 'Copy prompt';
    }, 1800);
  } catch {
    copyAgentPromptBtnEl.textContent = 'Copy failed';
  }
});

copyCliBtnEl?.addEventListener('click', async () => {
  const text = cliCommandsEl?.textContent?.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copyCliBtnEl.textContent = 'Copied';
    setTimeout(() => {
      copyCliBtnEl.textContent = 'Copy';
    }, 1800);
  } catch {
    copyCliBtnEl.textContent = 'Copy failed';
  }
});

copyIdBtnEl.addEventListener('click', async () => {
  const only = lastReceipts[0];
  if (!only) return;
  try {
    await navigator.clipboard.writeText(only.submissionId);
    copyIdBtnEl.textContent = 'Copied!';
    setTimeout(() => {
      copyIdBtnEl.textContent = 'Copy ID';
    }, 1800);
  } catch {
    copyIdBtnEl.textContent = 'Select & copy manually';
  }
});

copyAllIdsBtnEl.addEventListener('click', async () => {
  if (lastReceipts.length === 0) return;
  const text = lastReceipts.map((r) => `${r.submissionId}\t${r.filename}`).join('\n');
  try {
    await navigator.clipboard.writeText(text);
    copyAllIdsBtnEl.textContent = 'Copied all!';
    setTimeout(() => {
      copyAllIdsBtnEl.textContent = 'Copy all IDs';
    }, 1800);
  } catch {
    copyAllIdsBtnEl.textContent = 'Copy failed';
  }
});

downloadReceiptBtnEl.addEventListener('click', () => {
  if (lastReceipts.length === 0) return;
  if (lastReceipts.length === 1) {
    triggerJsonDownload(buildReceiptDownload(lastReceipts[0]!));
  } else {
    triggerJsonDownload(buildBatchReceiptsDownload(lastReceipts));
  }
});

newUploadBtnEl.addEventListener('click', () => {
  lastReceipts = [];
  selectedFiles = [];
  renderSelectedFiles();
  notesEl.value = '';
  if (creditOptInEl) creditOptInEl.checked = false;
  checkScrubbedEl.checked = false;
  checkReviewedEl.checked = false;
  consentAcceptedEl.checked = false;
  turnstileCtrl?.reset();
  receiptSectionEl.classList.add('hidden');
  uploadSectionEl.classList.remove('hidden');
});

void initPortal();
