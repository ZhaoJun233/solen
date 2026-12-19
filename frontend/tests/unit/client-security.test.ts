import { afterEach, describe, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
import {
  encodePathSegment,
  fetchHealthz,
  fetchStatus,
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
});
