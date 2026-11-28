declare global {
  interface Window {
    turnstile?: {
      render: (
        container: HTMLElement,
        options: {
          sitekey: string;
          theme?: 'light' | 'dark' | 'auto';
          callback?: (token: string) => void;
          'expired-callback'?: () => void;
          'error-callback'?: () => void;
        },
      ) => string;
      reset: (widgetId?: string) => void;
      remove: (widgetId?: string) => void;
    };
  }
}

const TURNSTILE_SCRIPT_SRC =
  'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

let scriptPromise: Promise<void> | null = null;

function loadTurnstileScript(): Promise<void> {
  if (window.turnstile) return Promise.resolve();
  if (scriptPromise) return scriptPromise;

  scriptPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${TURNSTILE_SCRIPT_SRC}"]`,
    );
    if (existing) {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener(
        'error',
        () => reject(new Error('Failed to load Cloudflare Turnstile script.')),
        { once: true },
      );
      return;
    }

    const script = document.createElement('script');
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () =>
      reject(new Error('Failed to load Cloudflare Turnstile script.'));
    document.head.appendChild(script);
  });

  return scriptPromise;
}

export interface TurnstileController {
  reset: () => void;
  destroy: () => void;
}

export async function mountTurnstile(params: {
  container: HTMLElement;
  siteKey: string;
  onToken: (token: string) => void;
  onError?: (message: string) => void;
}): Promise<TurnstileController> {
  await loadTurnstileScript();
  if (!window.turnstile) {
    throw new Error('Cloudflare Turnstile global did not initialize.');
  }

  params.container.replaceChildren();
  const widgetId = window.turnstile.render(params.container, {
    sitekey: params.siteKey,
    theme: 'light',
    callback: (token) => params.onToken(token),
    'expired-callback': () => params.onToken(''),
    'error-callback': () => {
      params.onToken('');
      params.onError?.(
        'Turnstile verification encountered an error. Please retry the widget.',
      );
    },
  });

  return {
    reset: () => {
      params.onToken('');
      window.turnstile?.reset(widgetId);
    },
    destroy: () => {
      params.onToken('');
      window.turnstile?.remove(widgetId);
    },
  };
}
