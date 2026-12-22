import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  getAuthEpoch,
  getBearerTokenForEpoch,
  hasActiveToken,
  lockSession,
  lockSessionIfEpochMatches,
  onSessionLock,
  registerInFlight,
  setSessionToken,
} from '../../src/api/auth-session';
import { mount } from '@vue/test-utils';
import UnlockView from '../../src/views/UnlockView.vue';
import { fetchHealthz, fetchProtectedJson, fetchReadyz, fetchStatus, unlockWithToken } from '../../src/api/client';
import { SolenApiError } from '../../src/api/types';
import { THEME_STORAGE_KEY, setThemePreference } from '../../src/state/theme';

const SYNTHETIC_TOKEN = 'synthetic-control-token-10001';
const SYNTHETIC_STATUS = {
  service: 'solend',
  version: '0.1.0-alpha.1',
  timestamp_unix: 1_766_140_000,
  ready: true,
  components: { storage: true },
  runtime: {
    active_actors: 2,
    channel_count: 1,
    provider_count: 1,
    tool_count: 4,
    reminders_compiled: true,
    reminders_enabled: true,
    backpressure: { dropped_turns: 0, mailbox_full: 0 },
    rss_kib: null,
    token_budget: null,
  },
  channels: [{ kind: 'qq_private', label: 'QQ 机器人' }],
  providers: [
    {
      id: 'openai-primary',
      kind: 'openai_compatible',
      default_model: 'gpt-4.1-mini',
      priority: 1,
      supports_vision: true,
      circuit_state: 'closed',
    },
  ],
};

function jsonResponse(body: unknown, status = 200): Response {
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

describe('authEpoch, non-persistence, and 401/503 session boundaries (M5)', () => {
  beforeEach(() => {
    lockSession();
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  afterEach(() => {
    lockSession();
    vi.restoreAllMocks();
  });

  it('keeps bearer token strictly in memory closure with zero storage persistence', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse(SYNTHETIC_STATUS, 200));

    await unlockWithToken(SYNTHETIC_TOKEN);
    const epoch = getAuthEpoch();
    expect(hasActiveToken()).toBe(true);
    expect(getBearerTokenForEpoch(epoch)).toBe(SYNTHETIC_TOKEN);

    setThemePreference('dark');
    expect(Object.keys(window.localStorage)).toEqual([THEME_STORAGE_KEY]);
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
    expect(window.sessionStorage.length).toBe(0);
    expect(document.cookie).toBe('');
    expect(window.location.hash).not.toContain(SYNTHETIC_TOKEN);
  });

  it('aborts in-flight requests, increments authEpoch, and notifies listeners on manual lock', () => {
    const epochBefore = setSessionToken(SYNTHETIC_TOKEN);
    const controller = new AbortController();
    registerInFlight(controller);
    const listener = vi.fn();
    const unsub = onSessionLock(listener);

    const epochAfter = lockSession('manual lock');

    expect(epochAfter).toBeGreaterThan(epochBefore);
    expect(hasActiveToken()).toBe(false);
    expect(getBearerTokenForEpoch(epochBefore)).toBeNull();
    expect(getBearerTokenForEpoch(epochAfter)).toBeNull();
    expect(controller.signal.aborted).toBe(true);
    expect(listener).toHaveBeenCalledTimes(1);
    unsub();
  });

  it('prevents a stale 401 from an older authEpoch from kicking a newly unlocked session', () => {
    const oldEpoch = setSessionToken('synthetic-old-token');
    const newEpoch = setSessionToken(SYNTHETIC_TOKEN);

    const kicked = lockSessionIfEpochMatches(oldEpoch, 'stale 401');
    expect(kicked).toBe(false);
    expect(hasActiveToken()).toBe(true);
    expect(getBearerTokenForEpoch(newEpoch)).toBe(SYNTHETIC_TOKEN);
  });

  it('locks session on current-epoch 401 from protected endpoint', async () => {
    setSessionToken(SYNTHETIC_TOKEN);
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        { error: { kind: 'policy_denied', code: 'unauthorized', message: 'Unauthorized' } },
        401,
      ),
    );

    await expect(fetchStatus()).rejects.toBeInstanceOf(SolenApiError);
    expect(hasActiveToken()).toBe(false);
  });

  it('locks immediately on a current-epoch 401 header without reading the response body', async () => {
    const epochBefore = setSessionToken(SYNTHETIC_TOKEN);
    const { response, cancel, json } = hangingUnauthorizedResponse();
    let signal: AbortSignal | undefined;
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_input, init) => {
      signal = init?.signal ?? undefined;
      return response;
    });

    await expect(fetchStatus()).rejects.toMatchObject({
      status: 401,
      code: 'unauthorized',
      message: '访问令牌无效或已失效，请重新输入控制令牌解锁。',
    });
    expect(hasActiveToken()).toBe(false);
    expect(getAuthEpoch()).toBeGreaterThan(epochBefore);
    expect(cancel).toHaveBeenCalledOnce();
    expect(json).not.toHaveBeenCalled();
    expect(signal?.aborted).toBe(true);
  });

  it('discards a stale-epoch 401 header without locking or disturbing the newer session', async () => {
    setSessionToken('synthetic-old-token');
    let resolveFetch!: (response: Response) => void;
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementationOnce(
      () => new Promise<Response>((resolve) => { resolveFetch = resolve; }),
    );
    const oldRequest = fetchProtectedJson('/api/v1/status', { method: 'GET' });
    const oldSignal = fetchSpy.mock.calls[0]?.[1]?.signal;
    const newEpoch = setSessionToken(SYNTHETIC_TOKEN);
    const listener = vi.fn();
    const unsub = onSessionLock(listener);
    const { response, cancel, json } = hangingUnauthorizedResponse();
    try {
      resolveFetch(response);
      await expect(oldRequest).rejects.toMatchObject({
        status: 0,
        code: 'stale_auth_epoch',
        kind: 'cancelled',
      });
      expect(getAuthEpoch()).toBe(newEpoch);
      expect(hasActiveToken()).toBe(true);
      expect(getBearerTokenForEpoch(newEpoch)).toBe(SYNTHETIC_TOKEN);
      expect(listener).not.toHaveBeenCalled();
      expect(cancel).toHaveBeenCalledOnce();
      expect(json).not.toHaveBeenCalled();
      expect(oldSignal?.aborted).toBe(true);
    } finally {
      unsub();
    }
  });

  it('rejects an unlock probe 401 immediately without locking or reading the body', async () => {
    lockSession();
    const epochBefore = getAuthEpoch();
    const { response, cancel, json } = hangingUnauthorizedResponse();
    let signal: AbortSignal | undefined;
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_input, init) => {
      signal = init?.signal ?? undefined;
      return response;
    });

    await expect(unlockWithToken(SYNTHETIC_TOKEN)).rejects.toMatchObject({
      status: 401,
      code: 'unauthorized',
      message: '访问令牌无效或已失效，请重新输入控制令牌解锁。',
    });
    expect(hasActiveToken()).toBe(false);
    expect(getAuthEpoch()).toBe(epochBefore);
    expect(cancel).toHaveBeenCalledOnce();
    expect(json).not.toHaveBeenCalled();
    expect(signal?.aborted).toBe(true);
  });

  it('distinguishes all three 503 classes without false session eviction', async () => {
    setSessionToken(SYNTHETIC_TOKEN);

    // 1. /readyz 503 not_ready is a valid readiness DTO and must NOT kick session.
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        {
          status: 'not_ready',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_001,
          components: { storage: false },
        },
        503,
      ),
    );
    const ready = await fetchReadyz();
    expect(ready.status).toBe('not_ready');
    expect(hasActiveToken()).toBe(true);

    // 2. Protected 503 temporarily_unavailable returns transient error and keeps session unlocked.
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        { error: { kind: 'transient', code: 'temporarily_unavailable', message: 'busy' } },
        503,
      ),
    );
    await expect(fetchStatus()).rejects.toMatchObject({
      status: 503,
      code: 'temporarily_unavailable',
    });
    expect(hasActiveToken()).toBe(true);

    // 3. Protected 503 control_auth_unconfigured MUST lock the session.
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      jsonResponse(
        { error: { kind: 'policy_denied', code: 'control_auth_unconfigured', message: 'unset' } },
        503,
      ),
    );
    await expect(fetchStatus()).rejects.toMatchObject({
      status: 503,
      code: 'control_auth_unconfigured',
    });
    expect(hasActiveToken()).toBe(false);
  });

  it.each(['lock', 'external', 'timeout'])('cancels a pending JSON body on %s', async cause => {
    vi.useFakeTimers();
    try {
      setSessionToken(SYNTHETIC_TOKEN);
      const external = new AbortController();
      const response = jsonResponse({}, cause === 'external' ? 503 : 200);
      const read = vi.spyOn(response, 'json');
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_, init) => {
        read.mockImplementationOnce(() => new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Cancelled', 'AbortError')));
        }));
        return response;
      });
      const request = fetchProtectedJson('/api/v1/status', { method: 'GET', signal: external.signal });
      await vi.advanceTimersByTimeAsync(0);
      expect(read).toHaveBeenCalledOnce();
      const signal = fetchSpy.mock.calls[0]?.[1]?.signal;
      expect(signal?.aborted).toBe(false);
      if (cause === 'lock') lockSession();
      else if (cause === 'external') external.abort();
      else vi.advanceTimersByTime(12_000);
      expect(signal?.aborted).toBe(true);
      await expect(request).rejects.toMatchObject(
        cause === 'timeout'
          ? { code: 'request_timeout', kind: 'transient', message: expect.stringContaining('超时') }
          : { code: 'request_aborted', kind: 'cancelled' },
      );
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps request_aborted when an external signal cancels before the timeout', async () => {
    vi.useFakeTimers();
    try {
      setSessionToken(SYNTHETIC_TOKEN);
      const external = new AbortController();
      const response = jsonResponse({});
      vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_, init) => {
        vi.spyOn(response, 'json').mockImplementationOnce(() => new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Cancelled', 'AbortError')));
        }));
        return response;
      });
      const request = fetchProtectedJson('/api/v1/status', { method: 'GET', signal: external.signal });
      await vi.advanceTimersByTimeAsync(11_000);
      external.abort();
      await expect(request).rejects.toMatchObject({ code: 'request_aborted', kind: 'cancelled' });
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('reports stale_auth_epoch when a timeout races a session lock', async () => {
    vi.useFakeTimers();
    try {
      setSessionToken(SYNTHETIC_TOKEN);
      const response = jsonResponse({});
      vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_, init) => {
        vi.spyOn(response, 'json').mockImplementationOnce(() => new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => {
            lockSession();
            reject(new DOMException('Aborted', 'AbortError'));
          });
        }));
        return response;
      });
      const request = fetchProtectedJson('/api/v1/status', { method: 'GET' });
      const expectation = expect(request).rejects.toMatchObject({ code: 'stale_auth_epoch', kind: 'cancelled' });
      await vi.advanceTimersByTimeAsync(12_000);
      await expectation;
      expect(hasActiveToken()).toBe(false);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('returns request_timeout for a natural public probe timeout and request_aborted on external cancel', async () => {
    vi.useFakeTimers();
    try {
      const response = jsonResponse({
        status: 'ok', service: 'solend', version: '0.1.0', timestamp_unix: 1,
      });
      vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_, init) => {
        vi.spyOn(response, 'json').mockImplementationOnce(() => new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
        }));
        return response;
      });
      const request = fetchHealthz();
      const expectation = expect(request).rejects.toMatchObject({ code: 'request_timeout', kind: 'transient' });
      await vi.advanceTimersByTimeAsync(12_000);
      await expectation;

      const external = new AbortController();
      const second = jsonResponse({
        status: 'ok', service: 'solend', version: '0.1.0', timestamp_unix: 1,
      });
      vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_, init) => {
        vi.spyOn(second, 'json').mockImplementationOnce(() => new Promise((_, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
        }));
        return second;
      });
      const cancelled = fetchHealthz(external.signal);
      const cancelExpectation = expect(cancelled).rejects.toMatchObject({ code: 'request_aborted', kind: 'cancelled' });
      await vi.advanceTimersByTimeAsync(100);
      external.abort();
      await cancelExpectation;
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('clears unsubmitted credentials synchronously on navigation and repeated locks', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(jsonResponse({
      status: 'ok', service: 'solend', version: 'test', timestamp_unix: 1,
    }));
    const wrapper = mount(UnlockView, { props: { lockNotice: null } });
    try {
      const field = wrapper.get<HTMLInputElement>('input');
      for (const event of ['beforeunload', 'pagehide', 'pageshow', 'lock', 'lock']) {
        await field.setValue('synthetic-draft');
        if (event === 'lock') lockSession();
        else window.dispatchEvent(new Event(event));
        expect(field.element.value, event).toBe('');
        await wrapper.get('form').trigger('submit');
        expect(fetchSpy).toHaveBeenCalledTimes(1);
      }
    } finally {
      wrapper.unmount();
    }
  });

  it('clears credentials on pagehide event', () => {
    setSessionToken(SYNTHETIC_TOKEN);
    expect(hasActiveToken()).toBe(true);
    window.dispatchEvent(new Event('pagehide'));
    expect(hasActiveToken()).toBe(false);
  });
});
