import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { NAV_GROUPS, parseHashRoute } from '../../src/router/hash-router';
import { channelDisplayLabel, type StatusResponse } from '../../src/api/types';
import AppShell from '../../src/components/AppShell.vue';
import OverviewView from '../../src/views/OverviewView.vue';
import UnlockView from '../../src/views/UnlockView.vue';

const SAMPLE_STATUS: StatusResponse = {
  service: 'solend',
  version: '0.1.0-alpha.1',
  timestamp_unix: 1_766_140_000,
  ready: true,
  components: {
    storage: true,
    engine: true,
  },
  runtime: {
    active_actors: 14,
    channel_count: 3,
    provider_count: 3,
    tool_count: 12,
    reminders_compiled: true,
    reminders_enabled: true,
    backpressure: {
      dropped_turns: 3,
      mailbox_full: 7,
    },
    rss_kib: null,
    token_budget: null,
  },
  channels: [
    { kind: 'qq_private', label: 'QQ 机器人' },
    { kind: 'feishu', label: '飞书机器人' },
    { kind: 'qq_official', label: 'QQ 官方频道' },
  ],
  providers: [
    {
      id: 'openai',
      kind: 'openai_compatible',
      default_model: 'gpt-4.1-mini',
      priority: 1,
      supports_vision: true,
      circuit_state: 'closed',
    },
    {
      id: 'anthropic',
      kind: 'anthropic',
      default_model: 'claude-3-7-sonnet',
      priority: 2,
      supports_vision: false,
      circuit_state: 'half_open',
    },
    {
      id: 'gemini',
      kind: 'gemini',
      default_model: 'gemini-2.5-flash',
      priority: 3,
      supports_vision: true,
      circuit_state: 'open',
    },
  ],
};

describe('O2, O4, and S3 invariants across navigation and overview', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('defines exactly 3 nav groups and 6 items with zero long-term memory entry (O2)', () => {
    expect(NAV_GROUPS).toHaveLength(3);
    const items = NAV_GROUPS.flatMap((g) => g.items);
    expect(items).toHaveLength(6);
    for (const item of items) {
      expect(item.id).not.toContain('memory');
      expect(item.label).not.toContain('记忆');
      expect(item.label).not.toContain('私域');
    }
    expect(parseHashRoute('#/memory')).toBe('overview');
  });

  it('maps channel kinds to independent isolated labels with zero private/私域 wording (O4)', () => {
    expect(channelDisplayLabel('qq_private')).toBe('OneBot');
    expect(channelDisplayLabel('feishu')).toBe('飞书');
    expect(channelDisplayLabel('qq_official')).toBe('QQ 官方');
    expect(channelDisplayLabel('local')).toBe('本地');
  });

  it('displays dropped_turns and mailbox_full separately without summing (S3)', () => {
    const wrapper = mount(OverviewView, {
      props: {
        status: SAMPLE_STATUS,
        ready: {
          status: 'ready',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_000,
          components: { storage: true, engine: true },
        },
        health: {
          status: 'ok',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_000,
        },
        loading: false,
        error: null,
        lastSuccessAt: Date.now(),
      },
    });

    expect(wrapper.get('[data-testid="metric-dropped-turns"]').text()).toBe('3');
    expect(wrapper.get('[data-testid="metric-mailbox-full"]').text()).toBe('7');
    expect(wrapper.text()).not.toContain('私域');
    expect(wrapper.text().toLowerCase()).not.toContain('private:');
    expect(wrapper.text()).toContain('OneBot');
    expect(wrapper.text()).toContain('飞书');
    expect(wrapper.text()).toContain('QQ 官方');
    expect(wrapper.text()).toContain('仅元数据投影');
  });

  it('advances the last-updated label past the 15s threshold and cleans its clock timer', async () => {
    vi.useFakeTimers();
    const base = new Date('2026-12-20T12:00:00Z').getTime();
    vi.setSystemTime(base);
    const wrapper = mount(OverviewView, {
      props: {
        status: SAMPLE_STATUS,
        ready: {
          status: 'ready',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_000,
          components: { storage: true, engine: true },
        },
        health: {
          status: 'ok',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_000,
        },
        loading: false,
        error: null,
        lastSuccessAt: base,
      },
    });
    try {
      expect(wrapper.text()).toContain('刚刚更新');
      await vi.advanceTimersByTimeAsync(16_000);
      expect(wrapper.text()).toMatch(/上次更新/);
      expect(wrapper.text()).not.toContain('刚刚更新');

      vi.setSystemTime(base + 40_000);
      window.dispatchEvent(new Event('visibilitychange'));
      await flushPromises();
      expect(wrapper.text()).toMatch(/上次更新/);
      wrapper.unmount();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('renders AppShell and UnlockView with zero 私域 or 长期记忆 copy', () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          status: 'ok',
          service: 'solend',
          version: '0.1.0-alpha.1',
          timestamp_unix: 1_766_140_000,
        }),
        { status: 200, headers: { 'content-type': 'application/json; charset=utf-8' } },
      ),
    );
    const shell = mount(AppShell, {
      props: {
        currentRoute: 'overview',
        status: SAMPLE_STATUS,
      },
    });
    expect(shell.text()).not.toContain('私域');
    expect(shell.text()).not.toContain('长期记忆');

    const unlock = mount(UnlockView, {
      props: { lockNotice: null },
    });
    expect(unlock.text()).not.toContain('私域');
    expect(unlock.text()).not.toContain('长期记忆');
  });
});
