import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { hasActiveToken, lockSession, setSessionToken } from '../../src/api/auth-session';
import { createStatusPoller } from '../../src/composables/useStatusPoller';

const HEALTH_DTO = {
  status: 'ok',
  service: 'solend',
  version: '0.1.0-alpha.1',
  timestamp_unix: 1_766_140_000,
};

const READY_DTO = {
  status: 'ready',
  service: 'solend',
  version: '0.1.0-alpha.1',
  timestamp_unix: 1_766_140_000,
  components: { storage: true },
};

const STATUS_DTO = {
  service: 'solend',
  version: '0.1.0-alpha.1',
  timestamp_unix: 1_766_140_000,
  ready: true,
  components: { storage: true },
  runtime: {
    active_actors: 1,
    channel_count: 1,
    provider_count: 1,
    tool_count: 3,
    reminders_compiled: true,
    reminders_enabled: false,
    backpressure: { dropped_turns: 0, mailbox_full: 0 },
    rss_kib: null,
    token_budget: null,
  },
  channels: [],
  providers: [],
};

function makeJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function hangingUnauthorizedResponse() {
  const cancel = vi.fn().mockResolvedValue(undefined);
  const json = vi.fn(() => new Promise<never>(() => {}));
  const response = {
    status: 401,
    ok: false,
    headers: new Headers({ 'content-type': 'application/json; charset=utf-8' }),
    body: { locked: false, cancel },
    json,
  } as unknown as Response;
  return { response, cancel, json };
}

describe('single-flight status poller with visibility pause and lock teardown (S3)', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    lockSession();
    setSessionToken('synthetic-poller-token');
  });

  afterEach(() => {
    lockSession();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('prevents overlapping in-flight refresh requests (single-flight)', async () => {
    let resolveStatus!: (res: Response) => void;
    const statusPromise = new Promise<Response>((resolve) => {
      resolveStatus = resolve;
    });

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/status')) return statusPromise;
      if (url.endsWith('/readyz')) return Promise.resolve(makeJson(READY_DTO));
      return Promise.resolve(makeJson(HEALTH_DTO));
    });

    const poller = createStatusPoller({ baseIntervalMs: 5000 });
    const first = poller.refresh();
    const second = poller.refresh();

    expect(fetchSpy).toHaveBeenCalledTimes(3);

    resolveStatus(makeJson(STATUS_DTO));
    await Promise.all([first, second]);

    expect(poller.status.value?.runtime.active_actors).toBe(1);
    expect(poller.lastSuccessAt.value).not.toBeNull();
    poller.dispose();
  });

  it('resumes polling immediately and ignores the previous epoch finishing late', async () => {
    const pending: Array<(response: Response) => void> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') return new Promise<Response>(resolve => pending.push(resolve));
      return makeJson(path === '/readyz' ? READY_DTO : HEALTH_DTO);
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000 });
    try {
      poller.start();
      expect(pending).toHaveLength(1);
      lockSession();
      expect(poller.loading.value).toBe(false);
      setSessionToken('synthetic-next-token');
      poller.start();
      expect(pending).toHaveLength(2);
      pending[0]?.(makeJson(STATUS_DTO));
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.loading.value).toBe(true);
      expect(poller.status.value).toBeNull();
      await poller.refresh();
      expect(pending).toHaveLength(2);
      pending[1]?.(makeJson(STATUS_DTO));
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.loading.value).toBe(false);
      expect(poller.status.value?.ready).toBe(true);
      await vi.advanceTimersByTimeAsync(1000);
      expect(pending).toHaveLength(3);
      pending[2]?.(makeJson(STATUS_DTO));
      await vi.advanceTimersByTimeAsync(0);
    } finally {
      poller.dispose();
    }
  });

  it('locks on 401 response headers and schedules no further poll', async () => {
    let statusCalls = 0;
    let resolveStatus!: (response: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementation(input => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') {
        statusCalls += 1;
        return new Promise<Response>((resolve) => { resolveStatus = resolve; });
      }
      return Promise.resolve(makeJson(path === '/readyz' ? READY_DTO : HEALTH_DTO));
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000 });
    try {
      poller.start();
      expect(statusCalls).toBe(1);
      const { response, cancel, json } = hangingUnauthorizedResponse();
      resolveStatus(response);
      await vi.advanceTimersByTimeAsync(0);
      expect(hasActiveToken()).toBe(false);
      expect(poller.loading.value).toBe(false);
      expect(cancel).toHaveBeenCalledOnce();
      expect(json).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(statusCalls).toBe(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      poller.dispose();
    }
  });

  it('ignores a stale-epoch 401 while a newer session is polling', async () => {
    const pending: Array<(response: Response) => void> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(input => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') {
        return new Promise<Response>((resolve) => { pending.push(resolve); });
      }
      return Promise.resolve(makeJson(path === '/readyz' ? READY_DTO : HEALTH_DTO));
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000 });
    try {
      poller.start();
      expect(pending).toHaveLength(1);
      lockSession();
      setSessionToken('synthetic-next-token');
      poller.start();
      expect(pending).toHaveLength(2);
      const { response, cancel, json } = hangingUnauthorizedResponse();
      pending[0]?.(response);
      await vi.advanceTimersByTimeAsync(0);
      expect(hasActiveToken()).toBe(true);
      expect(poller.loading.value).toBe(true);
      expect(cancel).toHaveBeenCalledOnce();
      expect(json).not.toHaveBeenCalled();
      pending[1]?.(makeJson(STATUS_DTO));
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.loading.value).toBe(false);
      expect(poller.status.value?.ready).toBe(true);
      await vi.advanceTimersByTimeAsync(1000);
      expect(pending).toHaveLength(3);
      pending[2]?.(makeJson(STATUS_DTO));
      await vi.advanceTimersByTimeAsync(0);
    } finally {
      poller.dispose();
    }
  });

  it('aborts sibling requests on first failure and keeps single-flight until all settle', async () => {
    let statusCalls = 0;
    let readyCalls = 0;
    const statusAborted = vi.fn();
    const pending = { reject: null as ((err: unknown) => void) | null };
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') {
        statusCalls += 1;
        if (statusCalls > 1) return Promise.resolve(makeJson(STATUS_DTO));
        return new Promise<Response>((_, reject) => {
          init?.signal?.addEventListener('abort', () => {
            statusAborted();
            pending.reject = reject;
          }, { once: true });
        });
      }
      if (path === '/readyz') {
        readyCalls += 1;
        if (readyCalls === 1) {
          return Promise.resolve(
            new Response('<html>bad</html>', { status: 502, headers: { 'content-type': 'text/html' } }),
          );
        }
        return Promise.resolve(makeJson(READY_DTO));
      }
      return Promise.resolve(makeJson(HEALTH_DTO));
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000 });
    try {
      poller.start();
      expect(statusCalls).toBe(1);
      await vi.advanceTimersByTimeAsync(0);
      expect(statusAborted).toHaveBeenCalledOnce();
      expect(poller.loading.value).toBe(true);
      await poller.refresh();
      expect(statusCalls).toBe(1);
      const rejectStatus = pending.reject;
      expect(rejectStatus).not.toBeNull();
      rejectStatus?.(new DOMException('Aborted', 'AbortError'));
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.loading.value).toBe(false);
      expect(poller.error.value).toContain('非 JSON');
      expect(poller.backoffMs.value).toBe(2000);
      await poller.refresh();
      expect(statusCalls).toBe(2);
      expect(poller.error.value).toBeNull();
    } finally {
      poller.dispose();
    }
  });

  it('reports request_timeout as a failure and backs off exponentially before retrying', async () => {
    let statusCalls = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') {
        statusCalls += 1;
        if (statusCalls === 1) {
          const response = makeJson(STATUS_DTO);
          vi.spyOn(response, 'json').mockImplementationOnce(() => new Promise((_, reject) => {
            init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
          }));
          return Promise.resolve(response);
        }
        return Promise.resolve(makeJson(STATUS_DTO));
      }
      return Promise.resolve(makeJson(path === '/readyz' ? READY_DTO : HEALTH_DTO));
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000, maxBackoffMs: 8000 });
    try {
      poller.seedStatus(STATUS_DTO as never);
      poller.start();
      await vi.advanceTimersByTimeAsync(12_000);
      expect(poller.error.value).toContain('超时');
      expect(poller.backoffMs.value).toBe(2000);
      expect(statusCalls).toBe(1);
      await vi.advanceTimersByTimeAsync(1999);
      expect(statusCalls).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(statusCalls).toBe(2);
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.error.value).toBeNull();
      expect(poller.backoffMs.value).toBe(1000);
      expect(vi.getTimerCount()).toBe(1);
      poller.dispose();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      poller.dispose();
    }
  });

  it('cancels a streaming non-JSON status response once and backs off without overlap', async () => {
    let statusCalls = 0;
    const cancel = vi.fn().mockResolvedValue(undefined);
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const path = new URL(String(input)).pathname;
      if (path === '/api/v1/status') {
        statusCalls += 1;
        if (statusCalls === 1) {
          return Promise.resolve({
            status: 502,
            ok: false,
            url: '',
            headers: new Headers({ 'content-type': 'text/html' }),
            body: { locked: false, cancel },
            json: vi.fn(),
          } as unknown as Response);
        }
        return Promise.resolve(makeJson(STATUS_DTO));
      }
      return Promise.resolve(makeJson(path === '/readyz' ? READY_DTO : HEALTH_DTO));
    });
    const poller = createStatusPoller({ baseIntervalMs: 1000 });
    try {
      poller.start();
      await vi.advanceTimersByTimeAsync(0);
      expect(cancel).toHaveBeenCalledOnce();
      expect(poller.error.value).toContain('非 JSON');
      expect(poller.backoffMs.value).toBe(2000);
      expect(statusCalls).toBe(1);
      await vi.advanceTimersByTimeAsync(1999);
      expect(statusCalls).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(statusCalls).toBe(2);
      await vi.advanceTimersByTimeAsync(0);
      expect(poller.error.value).toBeNull();
    } finally {
      poller.dispose();
    }
  });

  it('backs off exponentially on transient failure and clears cached status on lock', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/status')) {
        return Promise.resolve(
          makeJson(
            { error: { kind: 'transient', code: 'temporarily_unavailable', message: 'busy' } },
            503,
          ),
        );
      }
      if (url.endsWith('/readyz')) return Promise.resolve(makeJson(READY_DTO));
      return Promise.resolve(makeJson(HEALTH_DTO));
    });

    const poller = createStatusPoller({ baseIntervalMs: 1000, maxBackoffMs: 8000 });
    poller.seedStatus(STATUS_DTO as never);
    await poller.refresh();

    expect(poller.backoffMs.value).toBe(2000);
    expect(poller.error.value).toContain('暂时不可用');

    lockSession();
    expect(poller.status.value).toBeNull();
    expect(poller.lastSuccessAt.value).toBeNull();
    expect(poller.error.value).toBeNull();
    poller.dispose();
  });
});
