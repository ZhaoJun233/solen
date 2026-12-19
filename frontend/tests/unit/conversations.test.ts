import topology from '../../src/views/TopologyView.vue?raw';
import conversations from '../../src/views/ConversationsView.vue?raw';
import settings from '../../src/components/ConversationSettings.vue?raw';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
import { fetchConversations } from '../../src/api/client';
import { channelProbe, circuitStateLabel } from '../../src/api/types';
import { parsePacingJson, mergePacingWholeObject, validateConversationPatchRequest as validate } from '../../src/api/validators';
import { createConversationsStore } from '../../src/composables/useConversations';

const key = 'group:10001';
const row = { conversation_key: key, channel_kind: 'qq_private', title_masked: '示例群', last_active_unix: 50,
  muted: false, persona_id: null, model_override: null };
const summary = { present: false, updated_unix: null, covered_until_msg_id: null, chars: 0 };
const json = (data: unknown) => new Response(JSON.stringify(data), { headers: { 'Content-Type': 'application/json' } });
beforeEach(() => {
  vi.stubGlobal('window', { location: { origin: 'https://example.com' } });
  setSessionToken('synthetic');
});
afterEach(() => { lockSession(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it('preserves pacing siblings under whole replacement', () => {
  const base = { debounce_ms: 5, interjection_enabled: false, debounce_max_messages: 32, interjection_probability: 0, interjection_cooldown_secs: 30 };
  const parsed = parsePacingJson(JSON.stringify(base));
  if (parsed.state !== 'valid') throw Error('unexpected corrupt pacing');
  expect(mergePacingWholeObject(parsed.value, { debounce_ms: 40 })).toEqual({ ...base, debounce_ms: 40 });
  expect(parsePacingJson(undefined).state).toBe('unset');
});
it.each(['', '{', '[]', 'null', '{"future":1}', '{"debounce_ms":5001}', '{"interjection_enabled":1}'])('locks damaged pacing %s but permits explicit reset', raw => {
  expect(parsePacingJson(raw).state).toBe('corrupt');
  expect(validate({ pacing: null }, key)).toEqual({ pacing: null });
});
it('guards official keys without changing ASCII case', () => {
  expect(() => validate({ pacing: { interjection_enabled: true } }, 'OfFiCiAl:group:10001')).toThrow(/禁止/);
  expect(validate({ pacing: { interjection_enabled: true } }, key).pacing?.interjection_enabled).toBe(true);
});
it('checks actual Unicode scalars, controls, and PATCH allowlist', () => {
  expect(validate({ persona_id: '🍀'.repeat(128) }, key)).toBeTruthy();
  for (const text of ['🍀'.repeat(129), '\ud800', '\u0085', '\n']) expect(() => validate({ model_override: text }, key)).toThrow();
  expect(() => validate({}, key)).toThrow();
  expect(() => validate({ ...row }, key)).toThrow();
});
it('pairs same-second cursors, resets on channel, mute and size changes', async () => {
  const requests: URLSearchParams[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async url => {
    const { pathname, searchParams } = new URL(String(url));
    if (!pathname.endsWith('/conversations')) return json({ ...row, conversation_key: decodeURIComponent(pathname.split('/').at(-1) ?? ''), summary });
    requests.push(searchParams);
    const next = searchParams.has('cursor_conversation_key');
    return json({ items: [{ ...row, conversation_key: next ? 'group:10002' : key }],
      next_cursor: next ? null : { cursor_last_active_unix: 50, cursor_conversation_key: key } });
  });
  const store = createConversationsStore({ limit: 1 });
  await store.loadPage(null);
  for (const reset of [() => store.setChannelFilter('feishu'), () => store.setMutedFilter('muted'), () => store.setLimit(25)]) {
    await store.goNextPage();
    expect(requests.at(-1)?.get('cursor_last_active_unix')).toBe('50');
    expect(requests.at(-1)?.get('cursor_conversation_key')).toBe(key);
    expect(store.selectedKey.value).toBe('group:10002');
    await reset();
    expect(store.currentPageIndex.value).toBe(0);
    expect(requests.at(-1)?.toString()).not.toContain('cursor');
  }
  expect(requests.at(-1)?.toString()).toBe('limit=25&channel=feishu&muted=true');
  for (const limit of [0, 101, 1.5]) await expect(fetchConversations({ limit })).rejects.toThrow();
  store.dispose();
});
it('rejects stale A → B → A even when fetch ignores abort, preserves summary on save', async () => {
  let resolveSlow: (value: Response) => void = () => { throw Error('request missing'); };
  const slow = new Promise<Response>(resolve => { resolveSlow = resolve; });
  const fetch = vi.spyOn(globalThis, 'fetch').mockReturnValueOnce(slow)
    .mockResolvedValueOnce(json({ ...row, conversation_key: 'group:10002', summary }))
    .mockResolvedValueOnce(json({ ...row, summary })).mockResolvedValueOnce(json({ ...row, muted: true }));
  const store = createConversationsStore();
  const pending = store.selectConversation(key);
  await store.selectConversation('group:10002');
  expect(fetch.mock.calls[0]?.[1]?.signal?.aborted).toBe(true);
  await expect(store.savePatch(key, { muted: true })).rejects.toThrow();
  await store.selectConversation(key);
  resolveSlow(json({ ...row, title_masked: '过期', summary }));
  await pending;
  expect(store.detail.value?.title_masked).toBe(row.title_masked);
  await store.savePatch(key, { muted: true });
  expect(store.detail.value).toMatchObject({ muted: true, summary });
  store.dispose();
});
it('distinguishes breaker states and never infers channel readiness from aggregate', () => {
  expect((['closed', 'open', 'half_open', 'unknown'] as const).map(circuitStateLabel)).toEqual(['正常', '已暂停', '恢复中', '未知']);
  expect(channelProbe('qq_private', { channels: true })).toBe('未知');
  expect(channelProbe('feishu', { 'channel.feishu': false })).toBe('未就绪');
  expect(channelProbe('qq_private', { onebot_v11: true })).toBe('就绪');
});
it('keeps UI free of domain labels and concurrent CLI guidance', () => {
  for (const source of [topology, conversations, settings]) {
    expect(source).not.toMatch(/私域|private:|solen chat/i);
  }
});
