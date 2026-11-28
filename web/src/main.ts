import {
  CallForDataApiClient,
  type PortalConfig,
  type Receipt,
} from './api.js';
import { mountTurnstile, type TurnstileController } from './turnstile.js';
import {
  buildReceiptDownload,
  DEFAULT_ALLOWED_EXTENSIONS,
  formatBytes,
  formatDuration,
  isAllowedArchiveFilename,
  UploadAbortedError,
  uploadSubmission,
  validateSubmissionForm,
} from './uploader.js';
import { xhrPutBlob } from './xhr.js';

const api = new CallForDataApiClient();

let config: PortalConfig | null = null;
let selectedFile: File | null = null;
let turnstileToken = '';
let turnstileCtrl: TurnstileController | null = null;
let activeAbortController: AbortController | null = null;
let lastReceipt: Receipt | null = null;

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
const dropzoneSelectedEl = el<HTMLDivElement>('dropzone-selected');
const selectedFilenameEl = el<HTMLElement>('selected-filename');
const selectedFilesizeEl = el<HTMLElement>('selected-filesize');
const selectedModeEl = el<HTMLSpanElement>('selected-mode');
const clearFileBtnEl = el<HTMLButtonElement>('clear-file-btn');

const progressSubIdEl = el<HTMLSpanElement>('progress-submission-id');
const progressBarEl = el<HTMLProgressElement>('progress-bar');
const progressPercentEl = el<HTMLSpanElement>('progress-percent');
const progressBytesEl = el<HTMLSpanElement>('progress-bytes');
const progressSpeedEl = el<HTMLSpanElement>('progress-speed');
const progressEtaEl = el<HTMLSpanElement>('progress-eta');
const progressStatusEl = el<HTMLParagraphElement>('progress-status');
const abortBtnEl = el<HTMLButtonElement>('abort-btn');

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

function setSelectedFile(file: File | null) {
  selectedFile = file;
  showError(formErrorEl, null);

  if (!file) {
    fileInputEl.value = '';
    dropzoneEmptyEl.classList.remove('hidden');
    dropzoneSelectedEl.classList.add('hidden');
    return;
  }

  selectedFilenameEl.textContent = file.name;
  selectedFilesizeEl.textContent = formatBytes(file.size);

  if (config) {
    const allowedExts = config.allowedExtensions?.length
      ? config.allowedExtensions
      : DEFAULT_ALLOWED_EXTENSIONS;
    if (!isAllowedArchiveFilename(file.name, allowedExts)) {
      selectedModeEl.textContent = 'Unsupported file type';
      selectedModeEl.className = 'meta-tag';
      showError(
        formErrorEl,
        `Unsupported file type. Allowed formats: ${allowedExts.join(', ')} (.tar.gz recommended).`,
      );
    } else if (file.size > config.maxUploadBytes) {
      selectedModeEl.textContent = `Too large (max ${formatBytes(config.maxUploadBytes)})`;
      selectedModeEl.className = 'meta-tag';
      showError(
        formErrorEl,
        `File exceeds maximum upload limit of ${formatBytes(config.maxUploadBytes)}.`,
      );
    } else if (file.size > config.multipartThresholdBytes) {
      const parts = Math.ceil(file.size / config.partSizeBytes);
      selectedModeEl.textContent = `Multipart · ${parts} parts`;
      selectedModeEl.className = 'meta-tag';
    } else {
      selectedModeEl.textContent = 'Direct upload';
      selectedModeEl.className = 'meta-tag';
    }
  }

  dropzoneEmptyEl.classList.add('hidden');
  dropzoneSelectedEl.classList.remove('hidden');
}

function renderReceipt(receipt: Receipt) {
  lastReceipt = receipt;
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

  receiptDetailsEl.innerHTML = '';
  for (const [label, value] of entries) {
    const wrapper = document.createElement('div');
    const dt = document.createElement('dt');
    dt.textContent = label;
    const dd = document.createElement('dd');
    dd.textContent = value;
    wrapper.append(dt, dd);
    receiptDetailsEl.appendChild(wrapper);
  }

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

  limitPillEl.textContent = `Max ${formatBytes(config.maxUploadBytes)} per upload`;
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
  if ((e.target as HTMLElement).closest('#clear-file-btn')) return;
  fileInputEl.click();
});

dropzoneEl.addEventListener('keydown', (e) => {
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
  const file = e.dataTransfer?.files?.[0] ?? null;
  if (file) setSelectedFile(file);
});

fileInputEl.addEventListener('change', () => {
  setSelectedFile(fileInputEl.files?.[0] ?? null);
});

clearFileBtnEl.addEventListener('click', (e) => {
  e.stopPropagation();
  setSelectedFile(null);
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

  const validationError = validateSubmissionForm(formState, selectedFile, config);
  if (validationError) {
    showError(formErrorEl, validationError);
    return;
  }

  const file = selectedFile!;
  activeAbortController = new AbortController();
  submitBtnEl.disabled = true;
  abortBtnEl.disabled = false;

  uploadSectionEl.classList.add('hidden');
  receiptSectionEl.classList.add('hidden');
  progressSectionEl.classList.remove('hidden');
  progressSubIdEl.textContent = 'initializing…';

  try {
    const receipt = await uploadSubmission({
      api,
      config,
      form: formState,
      file,
      signal: activeAbortController.signal,
      putBlobImpl: xhrPutBlob,
      onProgress: (snap) => {
        if (snap.submissionId) {
          progressSubIdEl.textContent = snap.submissionId;
        }
        progressBarEl.value = Math.max(0, Math.min(100, snap.percent));
        progressPercentEl.textContent = `${snap.percent.toFixed(1)}%`;
        progressBytesEl.textContent = `${formatBytes(snap.uploadedBytes)} / ${formatBytes(snap.totalBytes)}`;
        progressSpeedEl.textContent = `${formatBytes(snap.bytesPerSecond)}/s`;
        progressEtaEl.textContent = `ETA ${formatDuration(snap.etaSeconds)}`;
        progressStatusEl.textContent = snap.message;
      },
    });
    renderReceipt(receipt);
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
  if (!lastReceipt) return;
  try {
    await navigator.clipboard.writeText(lastReceipt.submissionId);
    copyIdBtnEl.textContent = 'Copied!';
    setTimeout(() => {
      copyIdBtnEl.textContent = 'Copy ID';
    }, 1800);
  } catch {
    copyIdBtnEl.textContent = 'Select & copy manually';
  }
});

downloadReceiptBtnEl.addEventListener('click', () => {
  if (!lastReceipt) return;
  const dl = buildReceiptDownload(lastReceipt);
  const blob = new Blob([dl.content], { type: dl.mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = dl.filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
});

newUploadBtnEl.addEventListener('click', () => {
  lastReceipt = null;
  setSelectedFile(null);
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
