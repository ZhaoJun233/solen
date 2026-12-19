import { readonly, ref } from 'vue';

// Non-reactive, non-serializable module closure storage for Bearer credentials (M5).
// Never copied into Vue reactive proxies, localStorage, sessionStorage, cookies, or URLs.
let bearerToken: string | null = null;
let currentAuthEpoch = 1;

const inFlightControllers = new Set<AbortController>();
const lockListeners = new Set<() => void>();

const unlocked = ref(false);
const lockNotice = ref<string | null>(null);

export function getAuthEpoch(): number {
  return currentAuthEpoch;
}

export function isEpochCurrent(epoch: number): boolean {
  return epoch === currentAuthEpoch;
}

export function getBearerTokenForEpoch(epoch: number): string | null {
  if (epoch !== currentAuthEpoch) {
    return null;
  }
  return bearerToken;
}

export function hasActiveToken(): boolean {
  return bearerToken !== null && unlocked.value;
}

export function setSessionToken(token: string): number {
  currentAuthEpoch += 1;
  bearerToken = token;
  unlocked.value = true;
  lockNotice.value = null;
  return currentAuthEpoch;
}

export function clearLockNotice(): void {
  lockNotice.value = null;
}

export function registerInFlight(controller: AbortController): () => void {
  inFlightControllers.add(controller);
  return () => {
    inFlightControllers.delete(controller);
  };
}

export function onSessionLock(listener: () => void): () => void {
  lockListeners.add(listener);
  return () => {
    lockListeners.delete(listener);
  };
}

export function lockSession(notice?: string): number {
  currentAuthEpoch += 1;
  bearerToken = null;
  unlocked.value = false;
  lockNotice.value = notice ?? null;

  for (const controller of Array.from(inFlightControllers)) {
    try {
      controller.abort();
    } catch {
      // Ignore abort errors on already-settled controllers.
    }
  }
  inFlightControllers.clear();

  for (const listener of Array.from(lockListeners)) {
    try {
      listener();
    } catch {
      // Listeners must not block credential teardown.
    }
  }

  return currentAuthEpoch;
}

/**
 * Lock only if the failing response belongs to the active authentication epoch.
 * Prevents a stale 401 from an older session from evicting a newly unlocked session.
 */
export function lockSessionIfEpochMatches(epoch: number, notice: string): boolean {
  if (epoch !== currentAuthEpoch) {
    return false;
  }
  lockSession(notice);
  return true;
}

export function useAuthSession() {
  return {
    unlocked: readonly(unlocked),
    lockNotice: readonly(lockNotice),
    clearLockNotice,
    lockSession,
  };
}

// Clear in-memory credentials deterministically when navigating away or closing the tab.
if (typeof window !== 'undefined') {
  const teardown = () => {
    lockSession();
  };
  window.addEventListener('pagehide', teardown);
  window.addEventListener('beforeunload', teardown);
}
