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
  type ClearContextResponse,
  type ConversationCursor,
  type ConversationDetailResponse,
  type ConversationPatchRequest,
  type ConversationRecord,
  type ConversationsListResponse,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from './types';
import {
  validateClearContextResponse,
  validateConversationDetailResponse,
  validateConversationPatchRequest,
  validateConversationRecord,
  validateConversationsListResponse,
  validateHealthResponse,
  validateOpenApiDocument,
  validateReadyResponse,
  validateStatusResponse,
} from './validators';

const ALLOWED_PREFIXES = ['/healthz', '/readyz', '/api/v1/'] as const;
const FORBIDDEN_PATHS = ['/api/v1/memory/facts'] as const;
const DEFAULT_TIMEOUT_MS = 12_000;
const MAX_PATCH_BODY_BYTES = 65_536;
const MAX_NON_JSON_DRAIN_BYTES = 262_144;
const NON_JSON_DRAIN_GRACE_MS = 25;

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

const MEDIA_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function isQuotedString(value: string): boolean {
  if (value.length < 2 || value.charCodeAt(0) !== 0x22 || value.charCodeAt(value.length - 1) !== 0x22) {
    return false;
  }
  for (let i = 1; i < value.length - 1; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x5c) {
      i += 1;
      if (i >= value.length - 1) return false;
      const escaped = value.charCodeAt(i);
      if (escaped !== 0x09 && (escaped < 0x20 || escaped > 0xff || escaped === 0x7f)) return false;
      continue;
    }
    const valid = code === 0x09 || (code >= 0x20 && code <= 0xff && code !== 0x7f && code !== 0x22);
    if (!valid) return false;
  }
  return true;
}

/**
 * Accepts a single strict `application/json` media type (RFC 9110), allowing only a
 * well-formed `charset` parameter; rejects suffixes, comma-joined values and malformed parameters.
 */
export function isJsonMediaType(raw: string | null): boolean {
  if (raw === null) return false;
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09) || code === 0x7f) return false;
  }
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const parts = trimmed.split(';');
  if ((parts[0] ?? '').trim().toLowerCase() !== 'application/json') return false;
  const seen = new Set<string>();
  for (let i = 1; i < parts.length; i += 1) {
    const param = (parts[i] ?? '').trim();
    if (!param) return false;
    const separator = param.indexOf('=');
    if (separator <= 0 || separator === param.length - 1) return false;
    const name = param.slice(0, separator);
    const value = param.slice(separator + 1);
    if (!MEDIA_TOKEN.test(name)) return false;
    const lowerName = name.toLowerCase();
    if (lowerName !== 'charset' || seen.has(lowerName)) return false;
    seen.add(lowerName);
    let charset: string;
    if (MEDIA_TOKEN.test(value)) {
      charset = value;
    } else if (isQuotedString(value)) {
      charset = value.slice(1, -1);
    } else {
      return false;
    }
    if (!MEDIA_TOKEN.test(charset)) return false;
  }
  return true;
}

function isJsonContentType(response: Response): boolean {
  return isJsonMediaType(response.headers.get('content-type'));
}

function parseRetryAfter(response: Response): number | undefined {
  const raw = response.headers.get('retry-after');
  if (!raw) {
    return undefined;
  }
  const parsed = /^\d+$/.test(raw.trim()) ? Number(raw) : NaN;
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : undefined;
}

function friendlyErrorMessage(status: number, code: string): string {
  if (status === 401 || code === 'unauthorized') {
    return '访问令牌无效或已失效，请重新输入控制令牌解锁。';
  }
  if (status === 403 && code === 'protected_control_secret') return '当前控制令牌受保护，无法删除。';
  if (status === 403 && code === 'official_reminder_forbidden') return 'QQ 官方通道禁止读取或取消提醒。';
  if (status === 501 && code === 'feature_disabled') return '定时提醒未编译或未启用。';
  if (status === 409 && code === 'reload_in_progress') return '已有重载正在进行，请稍后重试。';
  if (status === 409 && code === 'duplicate_tool_name') return '工具名称重复，请修正配置后再加载。';
  if (status === 400 && code === 'config_file_not_configured') return '未指定配置文件，无法重载 MCP。';
  if (status === 403 && code === 'official_domain_forbidden') {
    return 'QQ 官方通道受隔离策略保护，不允许此操作（如开启主动插话）。';
  }
  if (status === 404 && code === 'conversation_not_found') {
    return '未找到对应对话，可能已被移除或尚未同步。';
  }
  if (status === 400 && code === 'invalid_cursor') {
    return '分页游标无效，请返回第一页重新加载。';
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
  return `请求失败（HTTP ${status}）。`;
}

function parseErrorResponse(response: Response, payload: unknown): SolenApiError {
  const retryAfterSecs = parseRetryAfter(response);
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
    return new SolenApiError({
      status: response.status,
      code,
      kind,
      message: friendlyErrorMessage(response.status, code),
      retryAfterSecs,
    });
  }
  return new SolenApiError({
    status: response.status,
    code: 'unexpected_non_json_error',
    kind: 'internal',
    message: `服务端返回非 JSON 响应（HTTP ${response.status}），已拒绝按成功处理。`,
    retryAfterSecs,
  });
}

function discardResponseBody(response: Response, controller: AbortController): void {
  // Cancel the unread stream and abort the request so the connection closes without waiting for a stalled body.
  try {
    const body = response.body;
    if (body && !body.locked) {
      void body.cancel().catch(() => {});
    }
  } catch {
    // Synthetic or already-closed streams may not support cancellation.
  }
  try {
    controller.abort();
  } catch {
    // Already aborted by a concurrent session lock.
  }
}

async function drainCompletedNonJsonBody(response: Response): Promise<void> {
  // Completed small bodies are drained through a tee clone before cancellation so browser tooling can
  // still inspect the response; streaming or oversized bodies are cancelled immediately instead.
  if (!response.url || typeof response.clone !== 'function' || !response.body || response.body.locked) {
    return;
  }
  const header = response.headers.get('content-length');
  if (header === null || !/^\d+$/.test(header.trim())) {
    return;
  }
  const length = Number(header);
  if (!Number.isSafeInteger(length) || length <= 0 || length > MAX_NON_JSON_DRAIN_BYTES) {
    return;
  }
  let clone: Response | null = null;
  try {
    clone = response.clone();
  } catch {
    return;
  }
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    await Promise.race([
      clone.arrayBuffer(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, NON_JSON_DRAIN_GRACE_MS);
      }),
    ]);
  } catch {
    // The caller cancels and aborts the original response immediately after this returns.
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

async function fetchJsonWithTimeout(
  url: URL,
  init: RequestInit,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  externalSignal?: AbortSignal,
  stopOnUnauthorized = false,
): Promise<{ response: Response; data: unknown }> {
  const controller = new AbortController();
  const unregister = registerInFlight(controller);

  const onExternalAbort = () => {
    controller.abort();
  };
  externalSignal?.addEventListener('abort', onExternalAbort, { once: true });

  let timedOut = false;
  let response: Response | null = null;
  let responseHandled = false;
  const discardOnce = (): void => {
    if (response === null || responseHandled) {
      return;
    }
    responseHandled = true;
    discardResponseBody(response, controller);
  };
  const timer = setTimeout(() => {
    if (!controller.signal.aborted) {
      timedOut = true;
      controller.abort();
    }
  }, timeoutMs);

  try {
    if (externalSignal?.aborted) controller.abort();
    controller.signal.throwIfAborted();
    response = await fetch(url.toString(), {
      ...init,
      credentials: 'omit',
      redirect: 'error',
      signal: controller.signal,
    });
    // A known 401 is terminal for protected requests; waiting for a stalled error body would delay lockout.
    if (stopOnUnauthorized && response.status === 401) {
      discardOnce();
      throw new SolenApiError({
        status: 401,
        code: 'unauthorized',
        kind: 'policy_denied',
        message: friendlyErrorMessage(401, 'unauthorized'),
      });
    }
    // Headers can arrive long before the body. Callers reject invalid media types without reading the body.
    if (!isJsonContentType(response)) {
      await drainCompletedNonJsonBody(response);
      discardOnce();
      return { response, data: undefined };
    }
    let data: unknown;
    let parsed = false;
    try {
      data = await response.json();
      parsed = true;
    } catch (err) {
      if (response.ok || !(err instanceof SyntaxError)) throw err;
      // Preserve HTTP error handling for malformed error envelopes.
    }
    if (parsed) {
      responseHandled = true;
    }
    controller.signal.throwIfAborted();
    return { response, data };
  } catch (err) {
    if (err instanceof SolenApiError) throw err;
    if (err instanceof SyntaxError) throw err;
    if (timedOut && !externalSignal?.aborted) {
      throw new SolenApiError({
        status: 0,
        code: 'request_timeout',
        kind: 'transient',
        message: '请求超时，未能及时收到控制面响应，请稍后重试。',
      });
    }
    if (controller.signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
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
    discardOnce();
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
    unregister();
  }
}

/**
 * Unauthenticated liveness probe (`GET /healthz`).
 */
export async function fetchHealthz(signal?: AbortSignal): Promise<HealthResponse> {
  const url = normalizeSameOriginUrl('/healthz');
  const { response, data } = await fetchJsonWithTimeout(
    url,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    DEFAULT_TIMEOUT_MS,
    signal,
  );
  if (!response.ok) {
    throw parseErrorResponse(response, data);
  }
  if (!isJsonContentType(response)) {
    throw new SolenApiError({
      status: response.status,
      code: 'unexpected_content_type',
      kind: 'internal',
      message: '存活探针未返回 application/json。',
    });
  }
  return validateHealthResponse(data);
}

/**
 * Unauthenticated readiness probe (`GET /readyz`).
 * Both 200 `ready` and 503 `not_ready` are valid readiness DTOs and NEVER lock the session.
 */
export async function fetchReadyz(signal?: AbortSignal): Promise<ReadyResponse> {
  const url = normalizeSameOriginUrl('/readyz');
  const { response, data } = await fetchJsonWithTimeout(
    url,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    DEFAULT_TIMEOUT_MS,
    signal,
  );
  if ((response.status === 200 || response.status === 503) && isJsonContentType(response)) {
    return validateReadyResponse(data);
  }
  throw parseErrorResponse(response, data);
}

export async function fetchProtectedJson(
  path: string,
  options: {
    method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
    tokenOverride?: string;
    body?: string;
    signal?: AbortSignal;
  },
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

  let response: Response;
  let data: unknown;
  try {
    ({ response, data } = await fetchJsonWithTimeout(
      url,
      {
        method: options.method,
        headers,
        body: options.body,
      },
      DEFAULT_TIMEOUT_MS,
      options.signal,
      true,
    ));
  } catch (err) {
    if (err instanceof SolenApiError && err.code === 'request_timeout' && !isEpochCurrent(epoch)) {
      throw new SolenApiError({
        status: 0,
        code: 'stale_auth_epoch',
        kind: 'cancelled',
        message: '认证会话已切换，已丢弃过期响应。',
      });
    }
    if (err instanceof SolenApiError && err.status === 401 && !options.tokenOverride) {
      // Only the active session is evicted; a stale 401 must not disturb a newer unlock.
      if (!lockSessionIfEpochMatches(epoch, err.message)) {
        throw new SolenApiError({
          status: 0,
          code: 'stale_auth_epoch',
          kind: 'cancelled',
          message: '认证会话已切换，已丢弃过期响应。',
        });
      }
    }
    throw err;
  }

  if (!response.ok) {
    const apiErr = parseErrorResponse(response, data);
    if (!options.tokenOverride && apiErr.status === 503 && apiErr.code === 'control_auth_unconfigured') {
      lockSessionIfEpochMatches(epoch, apiErr.message);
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
export async function unlockWithToken(candidateToken: string, onVerified?: (status: StatusResponse) => void): Promise<StatusResponse> {
  const trimmed = candidateToken.trim();
  if (!trimmed || /[\r\n]/.test(trimmed)) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_token_input',
      kind: 'permanent',
      message: '请输入有效的单行控制面访问令牌。',
    });
  }
  const { data, epoch } = await fetchProtectedJson('/api/v1/status', {
    method: 'GET', tokenOverride: trimmed,
  });
  if (!isEpochCurrent(epoch)) {
    throw new SolenApiError({ status: 0, code: 'stale_auth_epoch', kind: 'cancelled', message: '会话已切换，请重新解锁。' });
  }
  const status = validateStatusResponse(data);
  setSessionToken(trimmed);
  // Vue unmounts the unlock form on the next tick, before its await continuation.
  onVerified?.(status);
  return status;
}

export async function fetchStatus(signal?: AbortSignal): Promise<StatusResponse> {
  const { data } = await fetchProtectedJson('/api/v1/status', { method: 'GET', signal });
  return validateStatusResponse(data);
}

export type ConversationChannelFilter = 'all' | 'qq_private' | 'feishu' | 'qq_official';

export interface FetchConversationsParams {
  channel?: ConversationChannelFilter;
  muted?: boolean;
  limit?: number;
  cursor?: ConversationCursor | null;
  signal?: AbortSignal;
}

/**
 * Queries `GET /api/v1/conversations` using channel-level isolation filters (O4)
 * and paired keyset pagination cursors (`cursor_last_active_unix` + `cursor_conversation_key`).
 */
export async function fetchConversations(
  params: FetchConversationsParams = {},
): Promise<ConversationsListResponse> {
  const query = new URLSearchParams();
  const limit = params.limit ?? 50;
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_limit',
      kind: 'permanent',
      message: '分页数量必须在 1..100 之间。',
    });
  }
  query.set('limit', String(limit));

  if (params.channel && params.channel !== 'all') {
    query.set('channel', params.channel);
  }
  if (params.muted !== undefined) {
    query.set('muted', params.muted ? 'true' : 'false');
  }
  if (params.cursor) {
    query.set('cursor_last_active_unix', String(params.cursor.cursor_last_active_unix));
    query.set('cursor_conversation_key', params.cursor.cursor_conversation_key);
  }

  const { data } = await fetchProtectedJson(`/api/v1/conversations?${query.toString()}`, {
    method: 'GET',
    signal: params.signal,
  });
  return validateConversationsListResponse(data);
}

function sameTarget<T extends { conversation_key: string }>(result: T, key: string): T {
  if (result.conversation_key !== key) {
    throw new SolenApiError({ status: 502, code: 'invalid_target', kind: 'internal', message: '响应目标不一致，请刷新。' });
  }
  return result;
}

export async function fetchConversationDetail(
  conversationKey: string,
  signal?: AbortSignal,
): Promise<ConversationDetailResponse> {
  const encodedKey = encodePathSegment(conversationKey);
  const { data } = await fetchProtectedJson(`/api/v1/conversations/${encodedKey}`, {
    method: 'GET',
    signal,
  });
  return sameTarget(validateConversationDetailResponse(data), conversationKey);
}

export async function patchConversation(
  conversationKey: string,
  patch: ConversationPatchRequest,
): Promise<ConversationRecord> {
  const validated = validateConversationPatchRequest(patch, conversationKey);
  const encodedKey = encodePathSegment(conversationKey);
  const body = JSON.stringify(validated);
  if (new TextEncoder().encode(body).byteLength > MAX_PATCH_BODY_BYTES) {
    throw new SolenApiError({
      status: 413,
      code: 'payload_too_large',
      kind: 'permanent',
      message: '请求体超出服务端 64 KiB 上限。',
    });
  }
  const { data } = await fetchProtectedJson(`/api/v1/conversations/${encodedKey}`, {
    method: 'PATCH',
    body,
  });
  return sameTarget(validateConversationRecord(data, 'patched_conversation'), conversationKey);
}

export async function clearConversationContext(
  conversationKey: string,
): Promise<ClearContextResponse> {
  const encodedKey = encodePathSegment(conversationKey);
  const { data } = await fetchProtectedJson(`/api/v1/conversations/${encodedKey}/clear-context`, {
    method: 'POST',
    body: '{}',
  });
  return sameTarget(validateClearContextResponse(data), conversationKey);
}

/**
 * Downloads `GET /api/v1/openapi.json` via authenticated `fetch` + `Blob`
 * (never attaches credentials to an `<a href>`).
 */
export async function exportOpenApiSpec(): Promise<{ filename: string; bytes: number }> {
  const { data } = await fetchProtectedJson('/api/v1/openapi.json', { method: 'GET' });
  const spec = validateOpenApiDocument(data);
  const pretty = `${JSON.stringify(spec, null, 2)}\n`;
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
