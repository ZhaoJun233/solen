import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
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
