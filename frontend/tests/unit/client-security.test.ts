import { afterEach, describe, expect, it, vi } from 'vitest';
import { hasActiveToken, lockSession, setSessionToken } from '../../src/api/auth-session';
import {
  encodePathSegment,
  fetchHealthz,
  fetchReadyz,
  fetchStatus,
  isJsonMediaType,
  normalizeSameOriginUrl,
} from '../../src/api/client';

describe('same-origin URL normalization, dot-segment rejection, and fetch isolation (M5 / O2)', () => {
  afterEach(() => {
    lockSession();
    vi.restoreAllMocks();
  });

  it('accepts valid same-origin probe and control-plane API paths', () => {
    const origin = 'http://127.0.0.1:18245';
    expect(normalizeSameOriginUrl('/healthz', origin).href).toBe('http://127.0.0.1:18245/healthz');
    expect(normalizeSameOriginUrl('/readyz', origin).href).toBe('http://127.0.0.1:18245/readyz');
    expect(normalizeSameOriginUrl('/api/v1/status', origin).href).toBe(
      'http://127.0.0.1:18245/api/v1/status',
    );
  });

  it('rejects cross-origin URLs, protocol-relative URLs, dot segments, backslashes, and control chars', () => {
    const origin = 'http://127.0.0.1:18245';
    const forbidden = [
      'https://example.com/api/v1/status',
      '//example.com/api/v1/status',
      '/api/v1/../healthz',
      '/api/v1/./status',
      '/api/v1/%2e%2e/healthz',
      '/api/v1/%2e/status',
      '/api/v1/status\\bad',
      '/api/v1/status\nInjected',
      '/metrics',
      '/other/path',
    ];
    for (const candidate of forbidden) {
      expect(() => normalizeSameOriginUrl(candidate, origin), candidate).toThrow();
    }
  });

  it('hard-blocks /api/v1/memory/facts at the client layer (O2)', () => {
    expect(() => normalizeSameOriginUrl('/api/v1/memory/facts', 'http://127.0.0.1:18245')).toThrow(
      /长期记忆/,
    );
  });

  it('validates dynamic path segments with single encoding and dot-segment rejection', () => {
    expect(encodePathSegment('group:10001')).toBe('group%3A10001');
    for (const bad of ['', '.', '..', 'bad\x00nul', 'bad\nline']) {
      expect(() => encodePathSegment(bad), bad).toThrow();
    }
  });

  it('always calls fetch with credentials: omit and redirect: error, rejecting non-JSON proxy HTML', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('<html>502 Bad Gateway</html>', {
        status: 502,
        headers: { 'content-type': 'text/html' },
      }),
    );

    await expect(fetchHealthz()).rejects.toMatchObject({
      status: 502,
      code: 'unexpected_non_json_error',
    });

    const callInit = fetchSpy.mock.calls[0]?.[1];
    expect(callInit?.credentials).toBe('omit');
    expect(callInit?.redirect).toBe('error');

    setSessionToken('synthetic-token-10001');
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('<html>200 Unexpected HTML</html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      }),
    );
    await expect(fetchStatus()).rejects.toMatchObject({
      code: 'unexpected_content_type',
    });
  });

  it('parses only strict single application/json media types (B-04b)', () => {
    for (const valid of [
      'application/json',
      'APPLICATION/JSON',
      ' application/json ',
      'application/json; charset=utf-8',
      'application/json;charset=UTF-8',
      'application/json; charset="utf-8"',
      'Application/JSON; Charset="UTF-8"',
      'application/json; charset=us-ascii',
    ]) {
      expect(isJsonMediaType(valid), valid).toBe(true);
    }
    for (const invalid of [
      null,
      '',
      '   ',
      'application/json-seq',
      'application/problem+json',
      'text/json',
      'application/json, text/plain',
      'application/json, application/json',
      'application/json;',
      'application/json;;charset=utf-8',
      'application/json; charset',
      'application/json; charset=',
      'application/json; charset=""',
      'application/json; charset="utf-8',
      'application/json; charset=utf-8;',
      'application/json; charset=utf-8; charset=utf-8',
      'application/json; charset=utf-8; foo=bar',
      'application/json; charset = utf-8',
      'application/json; charset="utf-8" extra',
      'application/json; charset=utf-8, text/plain',
      'application/json\n',
      'application/json; charset=utf-8\r\nX-Injected: 1',
      'application/json/extra',
    ]) {
      expect(isJsonMediaType(invalid), String(invalid)).toBe(false);
    }
  });

  it('rejects suffix, comma-joined and missing media types on public and protected JSON endpoints', async () => {
    const statusBody = {
      service: 'solend',
      version: '0.1.0',
      timestamp_unix: 1,
      ready: true,
      components: { storage: true },
      channels: [],
      providers: [],
      runtime: {
        active_actors: 1,
        channel_count: 0,
        provider_count: 0,
        tool_count: 0,
        reminders_compiled: true,
        reminders_enabled: true,
        backpressure: { dropped_turns: 0, mailbox_full: 0 },
        rss_kib: null,
        token_budget: null,
      },
    };
    const encoded = (body: unknown, contentType: string | null, status = 200): Response => {
      const headers = new Headers();
      if (contentType !== null) headers.set('content-type', contentType);
      return new Response(new TextEncoder().encode(JSON.stringify(body)), { status, headers });
    };
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    setSessionToken('synthetic-token-10001');
    for (const contentType of ['application/json-seq', 'application/json, text/plain', null]) {
      fetchSpy.mockResolvedValueOnce(encoded(statusBody, contentType));
      await expect(fetchStatus(), String(contentType)).rejects.toMatchObject({
        code: 'unexpected_content_type',
      });
      fetchSpy.mockResolvedValueOnce(
        encoded({ status: 'ok', service: 'solend', version: '0.1.0', timestamp_unix: 1 }, contentType),
      );
      await expect(fetchHealthz(), String(contentType)).rejects.toMatchObject({
        code: 'unexpected_content_type',
      });
      fetchSpy.mockResolvedValueOnce(
        encoded(
          { status: 'ready', service: 'solend', version: '0.1.0', timestamp_unix: 1, components: {} },
          contentType,
        ),
      );
      await expect(fetchReadyz(), String(contentType)).rejects.toMatchObject({
        code: 'unexpected_non_json_error',
      });
    }
    fetchSpy.mockResolvedValueOnce(encoded(statusBody, 'application/json; charset=utf-8'));
    await expect(fetchStatus()).resolves.toMatchObject({ service: 'solend' });
  });

  it('cancels a streaming non-JSON protected response once without reclassifying it (B-06)', async () => {
    setSessionToken('synthetic-token-10001');
    const cancel = vi.fn().mockResolvedValue(undefined);
    const json = vi.fn(() => new Promise<never>(() => {}));
    const response = {
      status: 502,
      ok: false,
      url: '',
      headers: new Headers({ 'content-type': 'text/html' }),
      body: { locked: false, cancel },
      json,
    } as unknown as Response;
    let signal: AbortSignal | undefined;
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_input, init) => {
      signal = init?.signal ?? undefined;
      return response;
    });
    await expect(fetchStatus()).rejects.toMatchObject({
      status: 502,
      code: 'unexpected_non_json_error',
    });
    expect(cancel).toHaveBeenCalledOnce();
    expect(json).not.toHaveBeenCalled();
    expect(signal?.aborted).toBe(true);
    expect(hasActiveToken()).toBe(true);
  });

  it.each([
    ['healthz 502 html', () => fetchHealthz(), 502, 'text/html', 'unexpected_non_json_error'],
    ['readyz 503 plain', () => fetchReadyz(), 503, 'text/plain', 'unexpected_non_json_error'],
    ['readyz 200 json-seq', () => fetchReadyz(), 200, 'application/json-seq', 'unexpected_non_json_error'],
    ['status 200 json-seq', () => fetchStatus(), 200, 'application/json-seq', 'unexpected_content_type'],
  ] as const)(
    'cancels a streaming non-JSON response once on %s',
    async (_label, request, status, contentType, expectedCode) => {
      setSessionToken('synthetic-token-10001');
      const cancel = vi.fn().mockResolvedValue(undefined);
      const json = vi.fn(() => new Promise<never>(() => {}));
      const response = {
        status,
        ok: status >= 200 && status < 300,
        url: '',
        headers: new Headers({ 'content-type': contentType }),
        body: { locked: false, cancel },
        json,
      } as unknown as Response;
      let signal: AbortSignal | undefined;
      vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (_input, init) => {
        signal = init?.signal ?? undefined;
        return response;
      });
      await expect(request()).rejects.toMatchObject({ code: expectedCode });
      expect(cancel).toHaveBeenCalledOnce();
      expect(json).not.toHaveBeenCalled();
      expect(signal?.aborted).toBe(true);
    },
  );

  it('keeps protected 401 priority and cancels a non-JSON streaming 401 exactly once', async () => {
    setSessionToken('synthetic-token-10001');
    const cancel = vi.fn().mockResolvedValue(undefined);
    const json = vi.fn(() => new Promise<never>(() => {}));
    const response = {
      status: 401,
      ok: false,
      url: '',
      headers: new Headers({ 'content-type': 'text/plain' }),
      body: { locked: false, cancel },
      json,
    } as unknown as Response;
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(response);
    await expect(fetchStatus()).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
    expect(cancel).toHaveBeenCalledOnce();
    expect(json).not.toHaveBeenCalled();
    expect(hasActiveToken()).toBe(false);
  });

  it('cancels the body once when JSON parsing fails', async () => {
    setSessionToken('synthetic-token-10001');
    const okCancel = vi.fn().mockResolvedValue(undefined);
    const okResponse = {
      status: 200,
      ok: true,
      url: '',
      headers: new Headers({ 'content-type': 'application/json' }),
      body: { locked: false, cancel: okCancel },
      json: vi.fn(() => Promise.reject(new SyntaxError('bad json'))),
    } as unknown as Response;
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(okResponse);
    await expect(fetchStatus()).rejects.toBeInstanceOf(SyntaxError);
    expect(okCancel).toHaveBeenCalledOnce();

    const badCancel = vi.fn().mockResolvedValue(undefined);
    const badResponse = {
      status: 502,
      ok: false,
      url: '',
      headers: new Headers({ 'content-type': 'application/json' }),
      body: { locked: false, cancel: badCancel },
      json: vi.fn(() => Promise.reject(new SyntaxError('bad json'))),
    } as unknown as Response;
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(badResponse);
    await expect(fetchStatus()).rejects.toMatchObject({
      status: 502,
      code: 'unexpected_non_json_error',
    });
    expect(badCancel).toHaveBeenCalledOnce();
  });
});
