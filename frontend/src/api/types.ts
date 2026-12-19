import type { components, paths } from './schema';

export type HealthResponse =
  paths['/healthz']['get']['responses']['200']['content']['application/json'];

export type ReadyResponse =
  paths['/readyz']['get']['responses']['200']['content']['application/json'];

export type StatusResponse =
  paths['/api/v1/status']['get']['responses']['200']['content']['application/json'];

export type ControlErrorEnvelope =
  components['responses']['ControlError']['content']['application/json'];

export type ChannelKind = StatusResponse['channels'][number]['kind'];
export type CircuitState = StatusResponse['providers'][number]['circuit_state'];
export type ProviderStatus = StatusResponse['providers'][number];
export type ChannelStatus = StatusResponse['channels'][number];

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
