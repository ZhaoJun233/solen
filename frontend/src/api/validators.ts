import {
  SolenApiError,
  type ChannelKind,
  type CircuitState,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from './types';

const CHANNEL_KINDS = new Set<string>(['qq_private', 'qq_official', 'feishu', 'local']);
const PROVIDER_KINDS = new Set<string>(['openai_compatible', 'anthropic', 'gemini']);
const CIRCUIT_STATES = new Set<string>(['closed', 'open', 'half_open', 'unknown']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isFiniteInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value);
}

function failContract(detail: string): never {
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
    },
    channels,
    providers,
  };
}
