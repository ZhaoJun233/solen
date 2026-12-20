import { computed, readonly, shallowRef, ref } from 'vue';
import { getAuthEpoch, hasActiveToken, isEpochCurrent, onSessionLock } from '../api/auth-session';
import { fetchHealthz, fetchReadyz, fetchStatus } from '../api/client';
import {
  SolenApiError,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from '../api/types';

const BASE_INTERVAL_MS = 10_000;
const MAX_BACKOFF_MS = 60_000;

export function createStatusPoller(options?: {
  baseIntervalMs?: number;
  maxBackoffMs?: number;
}) {
  const baseInterval = options?.baseIntervalMs ?? BASE_INTERVAL_MS;
  const maxBackoff = options?.maxBackoffMs ?? MAX_BACKOFF_MS;

  const health = shallowRef<HealthResponse | null>(null);
  const ready = shallowRef<ReadyResponse | null>(null);
  const status = shallowRef<StatusResponse | null>(null);
  const loading = ref(false);
  const error = ref<string | null>(null);
  const lastSuccessAt = ref<number | null>(null);
  const backoffMs = ref<number>(baseInterval);

  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let inFlightEpoch: number | null = null;
  let consecutiveFailures = 0;

  function clearTimer(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function scheduleNext(): void {
    clearTimer();
    if (!running || !hasActiveToken()) {
      return;
    }
    if (typeof document !== 'undefined' && document.hidden) {
      return;
    }
    timer = setTimeout(() => {
      void refresh();
    }, backoffMs.value);
  }

  async function refresh(): Promise<void> {
    const epoch = getAuthEpoch();
    if (inFlightEpoch === epoch || !hasActiveToken()) {
      return;
    }
    inFlightEpoch = epoch;
    loading.value = true;
    clearTimer();

    try {
      const [statusResult, readyResult, healthResult] = await Promise.all([
        fetchStatus(),
        fetchReadyz(),
        fetchHealthz(),
      ]);

      if (!isEpochCurrent(epoch)) {
        return;
      }

      status.value = statusResult;
      ready.value = readyResult;
      health.value = healthResult;
      error.value = null;
      lastSuccessAt.value = Date.now();
      consecutiveFailures = 0;
      backoffMs.value = baseInterval;
    } catch (err) {
      if (!isEpochCurrent(epoch)) {
        return;
      }
      if (err instanceof SolenApiError) {
        if (err.code === 'request_aborted' || err.code === 'stale_auth_epoch') {
          return;
        }
        error.value = err.message;
      } else {
        error.value = '刷新运行状态失败，稍后将自动重试。';
      }
      consecutiveFailures += 1;
      backoffMs.value = Math.min(baseInterval * 2 ** consecutiveFailures, maxBackoff);
    } finally {
      if (inFlightEpoch === epoch) {
        inFlightEpoch = null;
        loading.value = false;
        if (isEpochCurrent(epoch)) scheduleNext();
      }
    }
  }

  function onVisibilityChange(): void {
    if (!running || !hasActiveToken()) {
      return;
    }
    if (typeof document !== 'undefined' && document.hidden) {
      clearTimer();
    } else {
      void refresh();
    }
  }

  function seedStatus(initial: StatusResponse): void {
    status.value = initial;
    lastSuccessAt.value = Date.now();
    error.value = null;
  }

  function start(): void {
    if (running) {
      return;
    }
    running = true;
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }
    void refresh();
  }

  function stop(clearCache = false): void {
    running = false;
    clearTimer();
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibilityChange);
    }
    if (clearCache) {
      inFlightEpoch = null;
      loading.value = false;
      health.value = null;
      status.value = null;
      ready.value = null;
      error.value = null;
      lastSuccessAt.value = null;
      consecutiveFailures = 0;
      backoffMs.value = baseInterval;
    }
  }

  const unsubscribeLock = onSessionLock(() => {
    stop(true);
  });

  function dispose(): void {
    stop(true);
    unsubscribeLock();
  }

  return {
    health: computed(() => health.value),
    ready: computed(() => ready.value),
    status: computed(() => status.value),
    loading: readonly(loading),
    error: readonly(error),
    lastSuccessAt: readonly(lastSuccessAt),
    backoffMs: readonly(backoffMs),
    seedStatus,
    refresh,
    start,
    stop,
    dispose,
  };
}
