import { describe, expect, it } from 'vitest';
import { validateStatusResponse } from '../../src/api/validators';

type BudgetRecord = Record<string, unknown>;

interface LooseStatus {
  service: string;
  version: string;
  timestamp_unix: number;
  ready: boolean;
  components: Record<string, boolean>;
  runtime: {
    active_actors: number;
    channel_count: number;
    provider_count: number;
    tool_count: number;
    reminders_compiled: boolean;
    reminders_enabled: boolean;
    backpressure: { dropped_turns: number; mailbox_full: number };
    rss_kib?: unknown;
    token_budget?: unknown;
  };
  channels: unknown[];
  providers: Array<{
    id: string;
    kind: string;
    default_model: string;
    priority: number;
    supports_vision: boolean;
    circuit_state: string;
  }>;
}

function budgetRecord(overrides: BudgetRecord = {}): BudgetRecord {
  return {
    window_utc_day: '2026-12-21',
    daily_limit: 10_000,
    used_tokens: 3_200,
    reserved_tokens: 500,
    settled_tokens: 2_500,
    unresolved_tokens: 200,
    remaining_tokens: 6_800,
    active_reserved_attempts: 2,
    unresolved_attempts: 1,
    per_turn_max_tokens: 4_096,
    max_output_tokens_per_call: 1_024,
    ...overrides,
  };
}

function sampleStatus(
  overrides: { rss_kib?: unknown; token_budget?: unknown } = {},
): LooseStatus {
  return {
    service: 'solend',
    version: '0.1.0',
    timestamp_unix: 1_766_140_000,
    ready: true,
    components: { storage: true },
    runtime: {
      active_actors: 1,
      channel_count: 0,
      provider_count: 1,
      tool_count: 0,
      reminders_compiled: true,
      reminders_enabled: false,
      backpressure: { dropped_turns: 0, mailbox_full: 0 },
      rss_kib: overrides.rss_kib === undefined ? null : overrides.rss_kib,
      token_budget: overrides.token_budget === undefined ? null : overrides.token_budget,
    },
    channels: [],
    providers: [
      {
        id: 'primary',
        kind: 'openai_compatible',
        default_model: 'synthetic-model',
        priority: 1,
        supports_vision: false,
        circuit_state: 'unknown',
      },
    ],
  };
}

const BUDGET_NUMERIC_FIELDS = [
  'daily_limit',
  'used_tokens',
  'reserved_tokens',
  'settled_tokens',
  'unresolved_tokens',
  'remaining_tokens',
  'active_reserved_attempts',
  'unresolved_attempts',
  'per_turn_max_tokens',
  'max_output_tokens_per_call',
];

const BUDGET_KEYS = ['window_utc_day', ...BUDGET_NUMERIC_FIELDS];

describe('status telemetry contract for rss_kib and token_budget', () => {
  it('accepts explicit null telemetry and preserves unknown circuit state', () => {
    const parsed = validateStatusResponse(sampleStatus());
    expect(Object.hasOwn(parsed.runtime, 'rss_kib')).toBe(true);
    expect(Object.hasOwn(parsed.runtime, 'token_budget')).toBe(true);
    expect(parsed.runtime.rss_kib).toBeNull();
    expect(parsed.runtime.token_budget).toBeNull();
    expect(parsed.providers[0]?.circuit_state).toBe('unknown');
  });

  it('accepts non-null rss_kib and complete token_budget objects', () => {
    const budget = budgetRecord();
    const parsed = validateStatusResponse(
      sampleStatus({ rss_kib: 20_480, token_budget: budget }),
    );
    expect(parsed.runtime.rss_kib).toBe(20_480);
    expect(parsed.runtime.token_budget).toEqual(budget);

    const optionalNulls = budgetRecord({
      per_turn_max_tokens: null,
      max_output_tokens_per_call: null,
    });
    const parsedOptionals = validateStatusResponse(
      sampleStatus({ rss_kib: 0, token_budget: optionalNulls }),
    );
    expect(parsedOptionals.runtime.rss_kib).toBe(0);
    expect(parsedOptionals.runtime.token_budget).toEqual(optionalNulls);
  });

  it('rejects malformed rss_kib and token_budget contracts', () => {
    const cases: Array<[string, (status: LooseStatus) => void]> = [
      ['missing rss_kib', status => { delete status.runtime.rss_kib; }],
      ['negative rss_kib', status => { status.runtime.rss_kib = -1; }],
      ['string rss_kib', status => { status.runtime.rss_kib = '20480'; }],
      ['fractional rss_kib', status => { status.runtime.rss_kib = 1.5; }],
      ['unsafe rss_kib', status => { status.runtime.rss_kib = Number.MAX_SAFE_INTEGER + 1; }],
      ['missing token_budget', status => { delete status.runtime.token_budget; }],
      ['string token_budget', status => { status.runtime.token_budget = 'disabled'; }],
      ['array token_budget', status => { status.runtime.token_budget = []; }],
      ['numeric token_budget', status => { status.runtime.token_budget = 0; }],
      ['malformed window slash', status => {
        status.runtime.token_budget = budgetRecord({ window_utc_day: '2026/12/21' });
      }],
      ['malformed window datetime', status => {
        status.runtime.token_budget = budgetRecord({ window_utc_day: '2026-12-21T00:00:00Z' });
      }],
      ['numeric window_utc_day', status => {
        status.runtime.token_budget = budgetRecord({ window_utc_day: 20_261_221 });
      }],
      ['overflow max_output_tokens_per_call', status => {
        status.runtime.token_budget = budgetRecord({ max_output_tokens_per_call: 4_294_967_296 });
      }],
    ];
    for (const key of BUDGET_KEYS) {
      cases.push([`missing budget field ${key}`, status => {
        const budget = budgetRecord();
        delete budget[key];
        status.runtime.token_budget = budget;
      }]);
    }
    for (const field of BUDGET_NUMERIC_FIELDS) {
      cases.push([`negative ${field}`, status => {
        status.runtime.token_budget = budgetRecord({ [field]: -1 });
      }]);
      cases.push([`fractional ${field}`, status => {
        status.runtime.token_budget = budgetRecord({ [field]: 1.5 });
      }]);
      cases.push([`string ${field}`, status => {
        status.runtime.token_budget = budgetRecord({ [field]: '1' });
      }]);
      cases.push([`unsafe ${field}`, status => {
        status.runtime.token_budget = budgetRecord({ [field]: Number.MAX_SAFE_INTEGER + 1 });
      }]);
    }

    for (const [label, mutate] of cases) {
      const status = sampleStatus({ rss_kib: null, token_budget: budgetRecord() });
      mutate(status);
      expect(() => validateStatusResponse(status), label).toThrow(/服务端返回格式异常/);
    }
    expect(() => validateStatusResponse(sampleStatus({ rss_kib: -1 }))).toThrow(
      /status\.runtime\.rss_kib/,
    );
    expect(() =>
      validateStatusResponse(sampleStatus({ token_budget: budgetRecord({ daily_limit: -1 }) })),
    ).toThrow(/daily_limit/);
  });
});
