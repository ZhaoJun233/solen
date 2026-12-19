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
import { fetchReadyz, fetchStatus, unlockWithToken } from '../../src/api/client';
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

  it('clears credentials on pagehide event', () => {
    setSessionToken(SYNTHETIC_TOKEN);
    expect(hasActiveToken()).toBe(true);
    window.dispatchEvent(new Event('pagehide'));
    expect(hasActiveToken()).toBe(false);
  });
});
