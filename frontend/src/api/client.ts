import {
  getAuthEpoch,
  getBearerTokenForEpoch,
  isEpochCurrent,
  lockSessionIfEpochMatches,
  registerInFlight,
  setSessionToken,
} from './auth-session';
import {
  SolenApiError,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from './types';
import {
  validateHealthResponse,
  validateReadyResponse,
  validateStatusResponse,
} from './validators';

const ALLOWED_PREFIXES = ['/healthz', '/readyz', '/api/v1/'] as const;
const FORBIDDEN_PATHS = ['/api/v1/memory/facts'] as const;
const DEFAULT_TIMEOUT_MS = 12_000;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Normalizes and validates a request path against strict same-origin and dot-segment rules (M5).
 */
export function normalizeSameOriginUrl(path: string, baseOrigin?: string): URL {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\') || hasControlChars(path)) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_same_origin_path',
      kind: 'permanent',
      message: '请求路径不符合同源安全规范。',
    });
  }

  const rawPathname = path.split(/[?#]/, 1)[0] ?? '';
  for (const rawSeg of rawPathname.split('/')) {
    if (rawSeg === '.' || rawSeg === '..') {
      throw new SolenApiError({
        status: 400,
        code: 'dot_segment_rejected',
        kind: 'permanent',
        message: '请求路径禁止包含点段（. 或 ..）。',
      });
    }
    let decoded = rawSeg;
    try {
      decoded = decodeURIComponent(rawSeg);
    } catch {
      throw new SolenApiError({
        status: 400,
        code: 'invalid_percent_encoding',
        kind: 'permanent',
        message: '请求路径包含无效的百分比编码。',
      });
    }
    if (decoded === '.' || decoded === '..' || decoded.includes('/') || decoded.includes('\\')) {
      throw new SolenApiError({
        status: 400,
        code: 'dot_segment_rejected',
        kind: 'permanent',
        message: '请求路径禁止包含点段或路径分隔符。',
      });
    }
  }

  const origin = baseOrigin ?? window.location.origin;
  const baseUrl = new URL(origin);
  const resolved = new URL(path, baseUrl);

  if (resolved.origin !== baseUrl.origin || resolved.protocol !== baseUrl.protocol) {
    throw new SolenApiError({
      status: 400,
      code: 'cross_origin_rejected',
      kind: 'permanent',
      message: '已拒绝跨源请求。',
    });
  }

  const allowed = ALLOWED_PREFIXES.some(
    (prefix) => resolved.pathname === prefix || resolved.pathname.startsWith(prefix),
  );
  if (!allowed) {
    throw new SolenApiError({
      status: 400,
      code: 'disallowed_path_prefix',
      kind: 'permanent',
      message: '请求路径不在允许的控制面端点范围内。',
    });
  }

  // O2 hard guardrail: never request long-term memory facts from the browser.
  if (FORBIDDEN_PATHS.some((forbidden) => resolved.pathname === forbidden || resolved.pathname.startsWith(`${forbidden}/`))) {
    throw new SolenApiError({
      status: 403,
      code: 'memory_endpoint_disabled',
      kind: 'policy_denied',
      message: '首版控制台已停用长期记忆读取接口（O2）。',
    });
  }

  return resolved;
}

/**
 * Single-encodes a dynamic path segment while rejecting dot segments, control characters,
 * or non-round-trippable values.
 */
export function encodePathSegment(raw: string): string {
  if (!raw || raw === '.' || raw === '..' || hasControlChars(raw) || raw.includes('\0')) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_path_segment',
      kind: 'permanent',
      message: '路径参数非法，已拒绝提交。',
    });
  }
  const encoded = encodeURIComponent(raw);
  if (decodeURIComponent(encoded) !== raw) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_path_segment',
      kind: 'permanent',
      message: '路径参数无法可靠往返编码，已拒绝提交。',
    });
  }
  return encoded;
}

function isJsonContentType(response: Response): boolean {
  const ct = response.headers.get('content-type') ?? '';
  return ct.toLowerCase().startsWith('application/json');
}

function parseRetryAfter(response: Response): number | undefined {
  const raw = response.headers.get('retry-after');
  if (!raw) {
    return undefined;
  }
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

function friendlyErrorMessage(status: number, code: string, fallback: string): string {
  if (status === 401 || code === 'unauthorized') {
    return '访问令牌无效或已失效，请重新输入控制令牌解锁。';
  }
  if (status === 503 && code === 'control_auth_unconfigured') {
    return '服务端尚未配置控制面访问令牌（SOLEN_CONTROL_TOKEN），请联系运维配置后重试。';
  }
  if (status === 503 && code === 'service_shutting_down') {
    return '服务正在优雅停机，请稍候重试。';
  }
  if (status === 503 && code === 'temporarily_unavailable') {
    return '控制面暂时不可用，将自动退避重试。';
  }
  if (status === 429) {
    return '请求过于频繁，请稍候重试。';
  }
  if (status === 501 || code === 'feature_disabled') {
    return '当前构建或配置未启用此功能。';
  }
  return fallback || `请求失败（HTTP ${status}）。`;
}

async function parseErrorResponse(response: Response): Promise<SolenApiError> {
  const retryAfterSecs = parseRetryAfter(response);
  if (isJsonContentType(response)) {
    try {
      const payload: unknown = await response.json();
      if (
        typeof payload === 'object' &&
        payload !== null &&
        'error' in payload &&
        typeof (payload as { error: unknown }).error === 'object' &&
        (payload as { error: unknown }).error !== null
      ) {
        const errObj = (payload as { error: Record<string, unknown> }).error;
        const code = typeof errObj.code === 'string' ? errObj.code : `http_${response.status}`;
        const kind = typeof errObj.kind === 'string' ? errObj.kind : 'internal';
        const rawMessage = typeof errObj.message === 'string' ? errObj.message : '';
        return new SolenApiError({
          status: response.status,
          code,
          kind,
          message: friendlyErrorMessage(response.status, code, rawMessage),
          retryAfterSecs,
        });
      }
    } catch {
      // Fall through to non-JSON / malformed error handling.
    }
  }
  return new SolenApiError({
    status: response.status,
    code: 'unexpected_non_json_error',
    kind: 'internal',
    message: `服务端返回非 JSON 响应（HTTP ${response.status}），已拒绝按成功处理。`,
    retryAfterSecs,
  });
}

async function fetchWithTimeout(
  url: URL,
  init: RequestInit,
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const unregister = registerInFlight(controller);
  const timer = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    return await fetch(url.toString(), {
      ...init,
      credentials: 'omit',
      redirect: 'error',
      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new SolenApiError({
        status: 0,
        code: 'request_aborted',
        kind: 'cancelled',
        message: '请求已中止或超时。',
      });
    }
    throw new SolenApiError({
      status: 0,
      code: 'network_error',
      kind: 'transient',
      message: '无法连接同源控制面，请确认服务运行正常。',
    });
  } finally {
    clearTimeout(timer);
    unregister();
  }
}

/**
 * Unauthenticated liveness probe (`GET /healthz`).
 */
export async function fetchHealthz(): Promise<HealthResponse> {
  const url = normalizeSameOriginUrl('/healthz');
  const response = await fetchWithTimeout(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  if (!response.ok) {
    throw await parseErrorResponse(response);
  }
  if (!isJsonContentType(response)) {
    throw new SolenApiError({
      status: response.status,
      code: 'unexpected_content_type',
      kind: 'internal',
      message: '存活探针未返回 application/json。',
    });
  }
  return validateHealthResponse(await response.json());
}

/**
 * Unauthenticated readiness probe (`GET /readyz`).
 * Both 200 `ready` and 503 `not_ready` are valid readiness DTOs and NEVER lock the session.
 */
export async function fetchReadyz(): Promise<ReadyResponse> {
  const url = normalizeSameOriginUrl('/readyz');
  const response = await fetchWithTimeout(url, {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  if ((response.status === 200 || response.status === 503) && isJsonContentType(response)) {
    const raw: unknown = await response.json();
    return validateReadyResponse(raw);
  }
  throw await parseErrorResponse(response);
}

async function fetchProtectedJson(
  path: string,
  options: { method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'; tokenOverride?: string; body?: string },
): Promise<{ data: unknown; epoch: number }> {
  const url = normalizeSameOriginUrl(path);
  const epoch = getAuthEpoch();
  const token = options.tokenOverride ?? getBearerTokenForEpoch(epoch);
  if (!token) {
    throw new SolenApiError({
      status: 401,
      code: 'unauthorized',
      kind: 'policy_denied',
      message: '尚未解锁控制台，请先输入访问令牌。',
    });
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    Authorization: `Bearer ${token}`,
  };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const response = await fetchWithTimeout(url, {
    method: options.method,
    headers,
    body: options.body,
  });

  if (!response.ok) {
    const apiErr = await parseErrorResponse(response);
    // Only kick the active session if this request used the session token (not a probe unlock attempt)
    // and belongs to the current authEpoch.
    if (!options.tokenOverride) {
      if (apiErr.status === 401) {
        lockSessionIfEpochMatches(epoch, apiErr.message);
      } else if (apiErr.status === 503 && apiErr.code === 'control_auth_unconfigured') {
        lockSessionIfEpochMatches(epoch, apiErr.message);
      }
    }
    throw apiErr;
  }

  if (!isJsonContentType(response)) {
    throw new SolenApiError({
      status: response.status,
      code: 'unexpected_content_type',
      kind: 'internal',
      message: '控制面接口未返回 application/json。',
    });
  }

  const data: unknown = await response.json();
  if (!options.tokenOverride && !isEpochCurrent(epoch)) {
    throw new SolenApiError({
      status: 0,
      code: 'stale_auth_epoch',
      kind: 'cancelled',
      message: '认证会话已切换，已丢弃过期响应。',
    });
  }

  return { data, epoch };
}

/**
 * Verifies a candidate Bearer token against `GET /api/v1/status` and promotes it into
 * the in-memory closure only after verification succeeds.
 */
export async function unlockWithToken(candidateToken: string): Promise<StatusResponse> {
  const trimmed = candidateToken.trim();
  if (!trimmed || /[\r\n]/.test(trimmed)) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_token_input',
      kind: 'permanent',
      message: '请输入有效的单行控制面访问令牌。',
    });
  }
  const { data } = await fetchProtectedJson('/api/v1/status', {
    method: 'GET',
    tokenOverride: trimmed,
  });
  const status = validateStatusResponse(data);
  setSessionToken(trimmed);
  return status;
}

export async function fetchStatus(): Promise<StatusResponse> {
  const { data } = await fetchProtectedJson('/api/v1/status', { method: 'GET' });
  return validateStatusResponse(data);
}

/**
 * Downloads `GET /api/v1/openapi.json` via authenticated `fetch` + `Blob`
 * (never attaches credentials to an `<a href>`).
 */
export async function exportOpenApiSpec(): Promise<{ filename: string; bytes: number }> {
  const { data } = await fetchProtectedJson('/api/v1/openapi.json', { method: 'GET' });
  const pretty = `${JSON.stringify(data, null, 2)}\n`;
  const blob = new Blob([pretty], { type: 'application/json;charset=utf-8' });
  const objectUrl = URL.createObjectURL(blob);
  const filename = 'solen-openapi.json';
  try {
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
  return { filename, bytes: blob.size };
}
