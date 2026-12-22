import {
  SolenApiError,
  isOfficialConversationKey,
  type ChannelKind,
  type CircuitState,
  type ClearContextResponse,
  type ConversationCursor,
  type ConversationDetailResponse,
  type ConversationPacingOverride,
  type ConversationPatchRequest,
  type ConversationRecord,
  type ConversationsListResponse,
  type ControlTokenBudget,
  type HealthResponse,
  type OpenApiDocumentResponse,
  type ReadyResponse,
  type StatusResponse,
} from './types';

const CHANNEL_KINDS = new Set<string>(['qq_private', 'qq_official', 'feishu', 'local']);
const PROVIDER_KINDS = new Set<string>(['openai_compatible', 'anthropic', 'gemini']);
const CIRCUIT_STATES = new Set<string>(['closed', 'open', 'half_open', 'unknown']);

export const MAX_CONVERSATION_TEXT_SCALARS = 128;
export const MAX_GROUP_DEBOUNCE_MS = 5_000;
export const MAX_GROUP_DEBOUNCE_MESSAGES = 32;
export const MAX_GROUP_INTERJECTION_PROBABILITY = 20;
export const MIN_GROUP_INTERJECTION_COOLDOWN_SECS = 30;
const MAX_U32 = 4_294_967_295;

const ALLOWED_PATCH_KEYS = new Set<string>(['muted', 'persona_id', 'model_override', 'pacing']);
const KNOWN_PACING_KEYS = new Set<string>([
  'debounce_ms',
  'debounce_max_messages',
  'interjection_enabled',
  'interjection_probability',
  'interjection_cooldown_secs',
]);

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isFiniteInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value);
}

function isSafeNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

const UTC_DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

function requireSafeNonNegativeInt(raw: unknown, field: string): number {
  if (!isSafeNonNegativeInt(raw)) {
    failContract(`status.runtime.token_budget.${field} 必须是非负安全整数`);
  }
  return raw;
}

function parseOptionalBudgetLimit(raw: unknown, field: string): number | null {
  if (raw === null) {
    return null;
  }
  return requireSafeNonNegativeInt(raw, field);
}

function parseControlTokenBudget(raw: unknown): ControlTokenBudget | null {
  if (raw === null) {
    return null;
  }
  if (!isRecord(raw)) {
    failContract('status.runtime.token_budget 必须是对象或 null');
  }
  if (typeof raw.window_utc_day !== 'string' || !UTC_DAY_PATTERN.test(raw.window_utc_day)) {
    failContract('status.runtime.token_budget.window_utc_day 必须是 YYYY-MM-DD');
  }
  const maxOutputTokensPerCall = parseOptionalBudgetLimit(
    raw.max_output_tokens_per_call,
    'max_output_tokens_per_call',
  );
  if (maxOutputTokensPerCall !== null && maxOutputTokensPerCall > MAX_U32) {
    failContract(`status.runtime.token_budget.max_output_tokens_per_call 不能超过 ${MAX_U32}`);
  }
  return {
    window_utc_day: raw.window_utc_day,
    daily_limit: requireSafeNonNegativeInt(raw.daily_limit, 'daily_limit'),
    used_tokens: requireSafeNonNegativeInt(raw.used_tokens, 'used_tokens'),
    reserved_tokens: requireSafeNonNegativeInt(raw.reserved_tokens, 'reserved_tokens'),
    settled_tokens: requireSafeNonNegativeInt(raw.settled_tokens, 'settled_tokens'),
    unresolved_tokens: requireSafeNonNegativeInt(raw.unresolved_tokens, 'unresolved_tokens'),
    remaining_tokens: requireSafeNonNegativeInt(raw.remaining_tokens, 'remaining_tokens'),
    active_reserved_attempts: requireSafeNonNegativeInt(
      raw.active_reserved_attempts,
      'active_reserved_attempts',
    ),
    unresolved_attempts: requireSafeNonNegativeInt(raw.unresolved_attempts, 'unresolved_attempts'),
    per_turn_max_tokens: parseOptionalBudgetLimit(raw.per_turn_max_tokens, 'per_turn_max_tokens'),
    max_output_tokens_per_call: maxOutputTokensPerCall,
  };
}

export function failContract(detail: string): never {
  throw new SolenApiError({
    status: 502,
    code: 'invalid_response_contract',
    kind: 'internal',
    message: `服务端返回格式异常：${detail}`,
  });
}

function parseComponents(raw: unknown): Record<string, boolean> {
  if (!isRecord(raw)) {
    failContract('components 必须是对象');
  }
  const out: Record<string, boolean> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v !== 'boolean') {
      failContract(`components.${k} 必须是布尔值`);
    }
    out[k] = v;
  }
  return out;
}

export function validateHealthResponse(raw: unknown): HealthResponse {
  if (!isRecord(raw)) {
    failContract('healthz 响应必须是对象');
  }
  if (
    raw.status !== 'ok' ||
    typeof raw.service !== 'string' ||
    typeof raw.version !== 'string' ||
    !isFiniteInt(raw.timestamp_unix)
  ) {
    failContract('healthz 缺少必填字段');
  }
  return {
    status: 'ok',
    service: raw.service,
    version: raw.version,
    timestamp_unix: raw.timestamp_unix,
  };
}

export function validateReadyResponse(raw: unknown): ReadyResponse {
  if (!isRecord(raw)) {
    failContract('readyz 响应必须是对象');
  }
  if (
    (raw.status !== 'ready' && raw.status !== 'not_ready') ||
    typeof raw.service !== 'string' ||
    typeof raw.version !== 'string' ||
    !isFiniteInt(raw.timestamp_unix)
  ) {
    failContract('readyz 缺少必填字段');
  }
  return {
    status: raw.status,
    service: raw.service,
    version: raw.version,
    timestamp_unix: raw.timestamp_unix,
    components: parseComponents(raw.components),
  };
}

export function validateStatusResponse(raw: unknown): StatusResponse {
  if (!isRecord(raw)) {
    failContract('status 响应必须是对象');
  }
  if (
    raw.service !== 'solend' ||
    typeof raw.version !== 'string' ||
    !isFiniteInt(raw.timestamp_unix) ||
    typeof raw.ready !== 'boolean'
  ) {
    failContract('status 顶层字段缺失或非法');
  }

  const components = parseComponents(raw.components);

  if (!isRecord(raw.runtime) || !isRecord(raw.runtime.backpressure)) {
    failContract('status.runtime 缺失');
  }
  const rt = raw.runtime;
  const bp = raw.runtime.backpressure;
  if (
    !isFiniteInt(rt.active_actors) ||
    !isFiniteInt(rt.channel_count) ||
    !isFiniteInt(rt.provider_count) ||
    !isFiniteInt(rt.tool_count) ||
    typeof rt.reminders_compiled !== 'boolean' ||
    typeof rt.reminders_enabled !== 'boolean' ||
    !isFiniteInt(bp.dropped_turns) ||
    !isFiniteInt(bp.mailbox_full)
  ) {
    failContract('status.runtime 数值或布尔字段缺失');
  }

  const rssRaw = rt.rss_kib;
  let rssKib: number | null;
  if (rssRaw === null) {
    rssKib = null;
  } else if (isSafeNonNegativeInt(rssRaw)) {
    rssKib = rssRaw;
  } else {
    failContract('status.runtime.rss_kib 缺失或类型非法');
  }

  const budgetRaw = rt.token_budget;
  if (budgetRaw === undefined) {
    failContract('status.runtime.token_budget 缺失');
  }
  const tokenBudget = parseControlTokenBudget(budgetRaw);

  if (!Array.isArray(raw.channels) || !Array.isArray(raw.providers)) {
    failContract('status.channels 或 providers 必须是数组');
  }

  const channels = raw.channels.map((item, idx) => {
    if (!isRecord(item) || typeof item.kind !== 'string' || !CHANNEL_KINDS.has(item.kind) || typeof item.label !== 'string') {
      failContract(`status.channels[${idx}] 字段非法`);
    }
    return {
      kind: item.kind as ChannelKind,
      label: item.label,
    };
  });

  const providers = raw.providers.map((item, idx) => {
    if (
      !isRecord(item) ||
      typeof item.id !== 'string' ||
      typeof item.kind !== 'string' ||
      !PROVIDER_KINDS.has(item.kind) ||
      typeof item.default_model !== 'string' ||
      !isFiniteInt(item.priority) ||
      typeof item.supports_vision !== 'boolean' ||
      typeof item.circuit_state !== 'string' ||
      !CIRCUIT_STATES.has(item.circuit_state)
    ) {
      failContract(`status.providers[${idx}] 字段非法`);
    }
    return {
      id: item.id,
      kind: item.kind as 'openai_compatible' | 'anthropic' | 'gemini',
      default_model: item.default_model,
      priority: item.priority,
      supports_vision: item.supports_vision,
      circuit_state: item.circuit_state as CircuitState,
    };
  });

  return {
    service: 'solend',
    version: raw.version,
    timestamp_unix: raw.timestamp_unix,
    ready: raw.ready,
    components,
    runtime: {
      active_actors: rt.active_actors,
      channel_count: rt.channel_count,
      provider_count: rt.provider_count,
      tool_count: rt.tool_count,
      reminders_compiled: rt.reminders_compiled,
      reminders_enabled: rt.reminders_enabled,
      backpressure: {
        dropped_turns: bp.dropped_turns,
        mailbox_full: bp.mailbox_full,
      },
      rss_kib: rssKib,
      token_budget: tokenBudget,
    },
    channels,
    providers,
  };
}

export function countUnicodeScalars(value: string): number {
  let count = 0;
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp >= 0xd800 && cp <= 0xdfff) {
      return -1;
    }
    count += 1;
  }
  return count;
}

export function hasUnicodeControlChar(value: string): boolean {
  for (const ch of value) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) {
      return true;
    }
  }
  return false;
}

export function validateConversationTextField(fieldLabel: string, value: string): string | null {
  const scalars = countUnicodeScalars(value);
  if (scalars < 0) {
    return `${fieldLabel} 包含无效的 Unicode 代理项字符。`;
  }
  if (scalars > MAX_CONVERSATION_TEXT_SCALARS) {
    return `${fieldLabel} 不能超过 ${MAX_CONVERSATION_TEXT_SCALARS} 个字符（当前 ${scalars}）。`;
  }
  if (hasUnicodeControlChar(value)) {
    return `${fieldLabel} 禁止包含控制字符或换行符。`;
  }
  return null;
}

export type PacingParseResult =
  | { state: 'unset'; value: ConversationPacingOverride }
  | { state: 'valid'; value: ConversationPacingOverride }
  | { state: 'corrupt'; reason: string };

/**
 * Parses `conversations.pacing_json` strictly (Fail-Closed).
 * Any malformed JSON, unknown structural field, wrong type, or out-of-range value
 * returns `{ state: 'corrupt' }` so the UI locks per-field editing and refuses silent overwrite.
 */
export function parsePacingJson(raw: string | undefined): PacingParseResult {
  if (raw === undefined) {
    return { state: 'unset', value: {} };
  }
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { state: 'corrupt', reason: 'pacing_json 内容为空或非字符串，禁止静默覆盖。' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { state: 'corrupt', reason: 'pacing_json JSON 语法损坏，禁止静默覆盖。' };
  }

  if (!isRecord(parsed)) {
    return { state: 'corrupt', reason: 'pacing_json 顶层必须是对象，禁止静默覆盖。' };
  }

  for (const key of Object.keys(parsed)) {
    if (!KNOWN_PACING_KEYS.has(key)) {
      const safeKey = key.replace(/[^A-Za-z0-9_.-]/g, '?').slice(0, 32);
      return {
        state: 'corrupt',
        reason: `pacing_json 包含未知结构字段（${safeKey}），禁止静默覆盖。`,
      };
    }
  }

  const out: ConversationPacingOverride = {};

  if ('debounce_ms' in parsed && parsed.debounce_ms !== undefined) {
    if (!isFiniteInt(parsed.debounce_ms) || parsed.debounce_ms < 0 || parsed.debounce_ms > MAX_GROUP_DEBOUNCE_MS) {
      return {
        state: 'corrupt',
        reason: `pacing_json.debounce_ms 超出允许范围（0..${MAX_GROUP_DEBOUNCE_MS}），禁止静默覆盖。`,
      };
    }
    out.debounce_ms = parsed.debounce_ms;
  }

  if ('debounce_max_messages' in parsed && parsed.debounce_max_messages !== undefined) {
    if (
      !isFiniteInt(parsed.debounce_max_messages) ||
      parsed.debounce_max_messages < 1 ||
      parsed.debounce_max_messages > MAX_GROUP_DEBOUNCE_MESSAGES
    ) {
      return {
        state: 'corrupt',
        reason: `pacing_json.debounce_max_messages 超出允许范围（1..${MAX_GROUP_DEBOUNCE_MESSAGES}），禁止静默覆盖。`,
      };
    }
    out.debounce_max_messages = parsed.debounce_max_messages;
  }

  if ('interjection_enabled' in parsed && parsed.interjection_enabled !== undefined) {
    if (typeof parsed.interjection_enabled !== 'boolean') {
      return {
        state: 'corrupt',
        reason: 'pacing_json.interjection_enabled 必须是布尔值，禁止静默覆盖。',
      };
    }
    out.interjection_enabled = parsed.interjection_enabled;
  }

  if ('interjection_probability' in parsed && parsed.interjection_probability !== undefined) {
    if (
      !isFiniteInt(parsed.interjection_probability) ||
      parsed.interjection_probability < 0 ||
      parsed.interjection_probability > MAX_GROUP_INTERJECTION_PROBABILITY
    ) {
      return {
        state: 'corrupt',
        reason: `pacing_json.interjection_probability 超出允许范围（0..${MAX_GROUP_INTERJECTION_PROBABILITY}），禁止静默覆盖。`,
      };
    }
    out.interjection_probability = parsed.interjection_probability;
  }

  if ('interjection_cooldown_secs' in parsed && parsed.interjection_cooldown_secs !== undefined) {
    if (
      !isFiniteInt(parsed.interjection_cooldown_secs) ||
      parsed.interjection_cooldown_secs < MIN_GROUP_INTERJECTION_COOLDOWN_SECS ||
      parsed.interjection_cooldown_secs > MAX_U32
    ) {
      return {
        state: 'corrupt',
        reason: `pacing_json.interjection_cooldown_secs 必须 >= ${MIN_GROUP_INTERJECTION_COOLDOWN_SECS}，禁止静默覆盖。`,
      };
    }
    out.interjection_cooldown_secs = parsed.interjection_cooldown_secs;
  }

  return { state: 'valid', value: out };
}

/**
 * Merges edited pacing fields onto an existing validated pacing object so sibling fields
 * are always preserved under whole-object replacement (`PATCH /api/v1/conversations/{key}`).
 */
export function mergePacingWholeObject(
  existing: ConversationPacingOverride,
  updates: Partial<{
    debounce_ms: number | null;
    debounce_max_messages: number | null;
    interjection_enabled: boolean | null;
    interjection_probability: number | null;
    interjection_cooldown_secs: number | null;
  }>,
): ConversationPacingOverride | null {
  const next: ConversationPacingOverride = { ...existing };
  const keys = Object.keys(updates) as (keyof typeof updates)[];
  for (const key of keys) {
    const val = updates[key];
    if (val === undefined) {
      continue;
    }
    if (val === null) {
      delete next[key];
    } else {
      (next as Record<string, unknown>)[key] = val;
    }
  }
  return Object.keys(next).length > 0 ? next : null;
}

export function validatePacingOverride(
  pacing: ConversationPacingOverride,
  conversationKey: string,
): string | null {
  for (const key of Object.keys(pacing)) {
    if (!KNOWN_PACING_KEYS.has(key)) {
      return `节奏设置包含未知字段：${key}`;
    }
  }
  if (
    pacing.debounce_ms !== undefined &&
    (!isFiniteInt(pacing.debounce_ms) || pacing.debounce_ms < 0 || pacing.debounce_ms > MAX_GROUP_DEBOUNCE_MS)
  ) {
    return `消息合并等待时间必须在 0..${MAX_GROUP_DEBOUNCE_MS} 毫秒之间。`;
  }
  if (
    pacing.debounce_max_messages !== undefined &&
    (!isFiniteInt(pacing.debounce_max_messages) ||
      pacing.debounce_max_messages < 1 ||
      pacing.debounce_max_messages > MAX_GROUP_DEBOUNCE_MESSAGES)
  ) {
    return `单批合并上限必须在 1..${MAX_GROUP_DEBOUNCE_MESSAGES} 条之间。`;
  }
  if (pacing.interjection_enabled !== undefined && typeof pacing.interjection_enabled !== 'boolean') {
    return '主动插话开关必须是布尔值。';
  }
  if (isOfficialConversationKey(conversationKey) && pacing.interjection_enabled === true) {
    return 'QQ 官方通道（official:）禁止开启主动插话（interjection_enabled）。';
  }
  if (
    pacing.interjection_probability !== undefined &&
    (!isFiniteInt(pacing.interjection_probability) ||
      pacing.interjection_probability < 0 ||
      pacing.interjection_probability > MAX_GROUP_INTERJECTION_PROBABILITY)
  ) {
    return `主动插话概率必须在 0..${MAX_GROUP_INTERJECTION_PROBABILITY}% 之间。`;
  }
  if (
    pacing.interjection_cooldown_secs !== undefined &&
    (!isFiniteInt(pacing.interjection_cooldown_secs) ||
      pacing.interjection_cooldown_secs < MIN_GROUP_INTERJECTION_COOLDOWN_SECS ||
      pacing.interjection_cooldown_secs > MAX_U32)
  ) {
    return `主动插话冷却时间不能低于 ${MIN_GROUP_INTERJECTION_COOLDOWN_SECS} 秒。`;
  }
  return null;
}

/**
 * Validates the write DTO for `PATCH /api/v1/conversations/{key}` strictly before submission:
 * denies empty objects, unknown fields, invalid Unicode scalars/control chars, and official interjection.
 */
export function validateConversationPatchRequest(
  patch: ConversationPatchRequest,
  conversationKey: string,
): ConversationPatchRequest {
  if (!isRecord(patch)) {
    throw new SolenApiError({
      status: 400,
      code: 'invalid_conversation_patch',
      kind: 'permanent',
      message: '对话更新请求体必须是对象。',
    });
  }

  const sanitized: ConversationPatchRequest = {};
  let fieldCount = 0;

  for (const [key, value] of Object.entries(patch)) {
    if (value === undefined) {
      continue;
    }
    if (!ALLOWED_PATCH_KEYS.has(key)) {
      throw new SolenApiError({
        status: 400,
        code: 'unknown_patch_field',
        kind: 'permanent',
        message: `对话更新请求包含未知字段（${key}）。`,
      });
    }
    fieldCount += 1;
    if (key === 'muted') {
      if (value !== null && typeof value !== 'boolean') {
        throw new SolenApiError({
          status: 400,
          code: 'invalid_conversation_patch',
          kind: 'permanent',
          message: '静音字段必须为布尔值或 null。',
        });
      }
      sanitized.muted = value;
    } else if (key === 'persona_id') {
      if (value !== null) {
        if (typeof value !== 'string') {
          throw new SolenApiError({
            status: 400,
            code: 'invalid_conversation_patch',
            kind: 'permanent',
            message: '角色设定必须为字符串或 null。',
          });
        }
        const err = validateConversationTextField('角色设定', value);
        if (err) {
          throw new SolenApiError({
            status: 400,
            code: 'invalid_conversation_patch',
            kind: 'permanent',
            message: err,
          });
        }
      }
      sanitized.persona_id = value;
    } else if (key === 'model_override') {
      if (value !== null) {
        if (typeof value !== 'string') {
          throw new SolenApiError({
            status: 400,
            code: 'invalid_conversation_patch',
            kind: 'permanent',
            message: '指定模型必须为字符串或 null。',
          });
        }
        const err = validateConversationTextField('指定模型', value);
        if (err) {
          throw new SolenApiError({
            status: 400,
            code: 'invalid_conversation_patch',
            kind: 'permanent',
            message: err,
          });
        }
      }
      sanitized.model_override = value;
    } else if (key === 'pacing') {
      if (value !== null) {
        if (!isRecord(value)) {
          throw new SolenApiError({
            status: 400,
            code: 'invalid_conversation_patch',
            kind: 'permanent',
            message: '节奏配置必须为对象或 null。',
          });
        }
        const err = validatePacingOverride(value as ConversationPacingOverride, conversationKey);
        if (err) {
          throw new SolenApiError({
            status: isOfficialConversationKey(conversationKey) && value.interjection_enabled === true ? 403 : 400,
            code:
              isOfficialConversationKey(conversationKey) && value.interjection_enabled === true
                ? 'official_domain_forbidden'
                : 'invalid_conversation_patch',
            kind:
              isOfficialConversationKey(conversationKey) && value.interjection_enabled === true
                ? 'policy_denied'
                : 'permanent',
            message: err,
          });
        }
        sanitized.pacing = { ...(value as ConversationPacingOverride) };
      } else {
        sanitized.pacing = null;
      }
    }
  }

  if (fieldCount === 0) {
    throw new SolenApiError({
      status: 400,
      code: 'empty_conversation_patch',
      kind: 'permanent',
      message: '未检测到任何有效更改，已拒绝提交空更新。',
    });
  }

  return sanitized;
}

export function validateConversationRecord(raw: unknown, context = 'conversation'): ConversationRecord {
  if (!isRecord(raw)) {
    failContract(`${context} 必须是对象`);
  }
  if (
    typeof raw.conversation_key !== 'string' ||
    raw.conversation_key.length === 0 ||
    typeof raw.channel_kind !== 'string' ||
    !CHANNEL_KINDS.has(raw.channel_kind) ||
    typeof raw.title_masked !== 'string' ||
    (raw.persona_id !== null && typeof raw.persona_id !== 'string') ||
    (raw.model_override !== null && typeof raw.model_override !== 'string') ||
    typeof raw.muted !== 'boolean' ||
    !isFiniteInt(raw.last_active_unix)
  ) {
    failContract(`${context} 必填字段缺失或类型非法`);
  }
  if (raw.pacing_json !== undefined && typeof raw.pacing_json !== 'string') {
    failContract(`${context}.pacing_json 必须是字符串或省略`);
  }

  const record: ConversationRecord = {
    conversation_key: raw.conversation_key,
    channel_kind: raw.channel_kind as ChannelKind,
    title_masked: raw.title_masked,
    persona_id: raw.persona_id,
    model_override: raw.model_override,
    muted: raw.muted,
    last_active_unix: raw.last_active_unix,
  };
  if (raw.pacing_json !== undefined) {
    record.pacing_json = raw.pacing_json;
  }
  return record;
}

export function validateConversationsListResponse(raw: unknown): ConversationsListResponse {
  if (!isRecord(raw) || !Array.isArray(raw.items)) {
    failContract('conversations 列表响应必须包含 items 数组');
  }
  const items = raw.items.map((item, idx) => validateConversationRecord(item, `items[${idx}]`));

  let nextCursor: ConversationCursor | null = null;
  if (raw.next_cursor !== null) {
    if (
      !isRecord(raw.next_cursor) ||
      !isFiniteInt(raw.next_cursor.cursor_last_active_unix) ||
      typeof raw.next_cursor.cursor_conversation_key !== 'string' ||
      raw.next_cursor.cursor_conversation_key.length === 0
    ) {
      failContract('conversations.next_cursor 字段缺失或非法');
    }
    nextCursor = {
      cursor_last_active_unix: raw.next_cursor.cursor_last_active_unix,
      cursor_conversation_key: raw.next_cursor.cursor_conversation_key,
    };
  }

  return {
    items,
    next_cursor: nextCursor,
  };
}

export function validateConversationDetailResponse(raw: unknown): ConversationDetailResponse {
  const base = validateConversationRecord(raw, 'conversation_detail');
  if (!isRecord(raw) || !isRecord(raw.summary)) {
    failContract('conversation_detail.summary 缺失');
  }
  const s = raw.summary;
  if (
    typeof s.present !== 'boolean' ||
    (s.covered_until_msg_id !== null && !isFiniteInt(s.covered_until_msg_id)) ||
    (s.updated_unix !== null && !isFiniteInt(s.updated_unix)) ||
    !isFiniteInt(s.chars) ||
    s.chars < 0
  ) {
    failContract('conversation_detail.summary 字段缺失或非法');
  }

  return {
    ...base,
    summary: {
      present: s.present,
      covered_until_msg_id: s.covered_until_msg_id,
      updated_unix: s.updated_unix,
      chars: s.chars,
    },
  };
}

export function validateClearContextResponse(raw: unknown): ClearContextResponse {
  if (!isRecord(raw) || raw.cleared !== true || typeof raw.conversation_key !== 'string') {
    failContract('clear-context 响应未确认清除或缺少必填字段');
  }
  return {
    cleared: true,
    conversation_key: raw.conversation_key,
  };
}

export function validateOpenApiDocument(raw: unknown): OpenApiDocumentResponse {
  if (!isRecord(raw)) {
    failContract('OpenAPI 文档必须是对象');
  }
  if (raw.openapi !== '3.1.0') {
    failContract('OpenAPI 文档版本必须为 3.1.0');
  }
  for (const field of ['info', 'paths', 'components'] as const) {
    const value = raw[field];
    if (!isRecord(value) || Object.keys(value).length === 0) {
      failContract(`OpenAPI 文档 ${field} 必须是非空对象`);
    }
  }
  return raw as OpenApiDocumentResponse;
}
