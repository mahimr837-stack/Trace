export type ToastVariant = 'error' | 'info' | 'success';

export interface ToastItem {
  id: string;
  message: string;
  variant: ToastVariant;
  createdAt: number;
}

type ToastListener = (toasts: ToastItem[]) => void;

const listeners = new Set<ToastListener>();
let activeToasts: ToastItem[] = [];

const DEFAULT_TOAST_DURATION_MS = 6_000;
const DEDUPE_WINDOW_MS = 1_500;

function notifyListeners(): void {
  const snapshot = [...activeToasts];
  for (const listener of listeners) {
    try {
      listener(snapshot);
    } catch {
      // Ignore subscriber errors
    }
  }
}

export function getActiveToasts(): ToastItem[] {
  return [...activeToasts];
}

export function dismissToast(id: string): void {
  const next = activeToasts.filter((toast) => toast.id !== id);
  if (next.length !== activeToasts.length) {
    activeToasts = next;
    notifyListeners();
  }
}

export function clearAllToasts(): void {
  if (activeToasts.length === 0) return;
  activeToasts = [];
  notifyListeners();
}

export function showToast(
  message: string,
  variant: ToastVariant = 'info',
  durationMs = DEFAULT_TOAST_DURATION_MS,
): ToastItem {
  const trimmed = message.trim();
  const now = Date.now();

  const existingRecent = activeToasts.find(
    (t) =>
      t.message === trimmed &&
      t.variant === variant &&
      now - t.createdAt < DEDUPE_WINDOW_MS,
  );
  if (existingRecent) {
    return existingRecent;
  }

  const toast: ToastItem = {
    id: `toast-${now}-${Math.random().toString(36).slice(2, 7)}`,
    message: trimmed,
    variant,
    createdAt: now,
  };

  activeToasts = [...activeToasts.slice(-3), toast];
  notifyListeners();

  if (durationMs > 0 && typeof setTimeout === 'function') {
    const timer = setTimeout(() => {
      dismissToast(toast.id);
    }, durationMs);
    if (
      typeof timer === 'object' &&
      timer !== null &&
      'unref' in timer &&
      typeof (timer as { unref?: unknown }).unref === 'function'
    ) {
      (timer as { unref: () => void }).unref();
    }
  }

  return toast;
}

export function subscribeToToasts(listener: ToastListener): () => void {
  listeners.add(listener);
  listener(getActiveToasts());
  return () => {
    listeners.delete(listener);
  };
}
