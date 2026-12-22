import type { components, paths } from './schema';

export type HealthResponse =
  paths['/healthz']['get']['responses']['200']['content']['application/json'];

export type ReadyResponse =
  paths['/readyz']['get']['responses']['200']['content']['application/json'];

export type StatusResponse =
  paths['/api/v1/status']['get']['responses']['200']['content']['application/json'];

export type ConversationsListResponse =
  paths['/api/v1/conversations']['get']['responses']['200']['content']['application/json'];

export type ConversationRecord = ConversationsListResponse['items'][number];
export type ConversationCursor = NonNullable<ConversationsListResponse['next_cursor']>;

export type ConversationDetailResponse =
  paths['/api/v1/conversations/{key}']['get']['responses']['200']['content']['application/json'];

export type ConversationSummaryWatermark = ConversationDetailResponse['summary'];

export type ConversationPatchRequest =
  paths['/api/v1/conversations/{key}']['patch']['requestBody']['content']['application/json'];

export type ConversationPacingOverride = NonNullable<ConversationPatchRequest['pacing']>;

export type ClearContextResponse =
  paths['/api/v1/conversations/{key}/clear-context']['post']['responses']['200']['content']['application/json'];

export type OpenApiDocumentResponse = Record<string, unknown> & {
  openapi: '3.1.0';
  info: Record<string, unknown>;
  paths: Record<string, unknown>;
  components: Record<string, unknown>;
};

export type ControlErrorEnvelope =
  components['responses']['ControlError']['content']['application/json'];

export type ChannelKind = StatusResponse['channels'][number]['kind'];
export type ProviderKind = StatusResponse['providers'][number]['kind'];
export type CircuitState = StatusResponse['providers'][number]['circuit_state'];
export type ProviderStatus = StatusResponse['providers'][number];
export type ChannelStatus = StatusResponse['channels'][number];
export type ControlTokenBudget = NonNullable<StatusResponse['runtime']['token_budget']>;

export interface ApiErrorInfo {
  status: number;
  code: string;
  kind: string;
  message: string;
  retryAfterSecs?: number;
}

export class SolenApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly kind: string;
  readonly retryAfterSecs?: number;

  constructor(info: ApiErrorInfo) {
    super(info.message);
    this.name = 'SolenApiError';
    this.status = info.status;
    this.code = info.code;
    this.kind = info.kind;
    this.retryAfterSecs = info.retryAfterSecs;
  }
}

export type RouteId =
  | 'overview'
  | 'topology'
  | 'conversations'
  | 'access-rules'
  | 'tools'
  | 'vault';

/**
 * Maps channel kinds to their isolated display names: OneBot / 飞书 / QQ 官方 / 本地.
 */
export function channelDisplayLabel(kind: ChannelKind): string {
  switch (kind) {
    case 'qq_private':
      return 'OneBot';
    case 'feishu':
      return '飞书';
    case 'qq_official':
      return 'QQ 官方';
    case 'local':
      return '本地';
  }
}

export const isolatedChannels = ['qq_private', 'feishu', 'qq_official'] as const;
const probes = { qq_private: 'onebot_v11', feishu: 'channel.feishu', qq_official: 'channel.qq_official' };

export function channelProbe(kind: typeof isolatedChannels[number], components?: ReadyResponse['components']) {
  const ready = components?.[probes[kind]];
  return ready === undefined ? '未知' : ready ? '就绪' : '未就绪';
}

export function circuitStateLabel(state: CircuitState): string {
  switch (state) {
    case 'closed':
      return '正常';
    case 'half_open':
      return '恢复中';
    case 'open':
      return '已暂停';
    case 'unknown':
      return '未知';
  }
}

export function providerKindLabel(kind: ProviderKind): string {
  switch (kind) {
    case 'openai_compatible':
      return 'OpenAI 兼容';
    case 'anthropic':
      return 'Anthropic';
    case 'gemini':
      return 'Gemini';
  }
}

/**
 * Matches `solen_core::channel::ConversationKey::is_official` (ASCII case-insensitive
 * `official:` prefix check without mutating the underlying key).
 */
export function isOfficialConversationKey(key: string): boolean {
  const colon = key.indexOf(':');
  if (colon <= 0) {
    return false;
  }
  return key.slice(0, colon).toLowerCase() === 'official';
}
