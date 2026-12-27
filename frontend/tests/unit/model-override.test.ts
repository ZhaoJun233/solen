import { flushPromises, mount } from '@vue/test-utils';
import { afterEach, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
import ConversationSettings from '../../src/components/ConversationSettings.vue';
import { createConversationsStore } from '../../src/composables/useConversations';

const key = 'group:10001';
const row = { conversation_key: key, channel_kind: 'qq_private', title_masked: '示例群', last_active_unix: 50,
  muted: false, persona_id: null, model_override: 'original' };
const summary = { present: false, updated_unix: null, covered_until_msg_id: null, chars: 0 };
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'Content-Type': 'application/json' },
});

afterEach(() => { lockSession(); vi.restoreAllMocks(); });

it.each([
  ['unknown_model_alias', '找不到可用的模型别名'],
  ['invalid_request', '请检查模型别名'],
])('keeps the draft on HTTP 400 %s, retries and clears the saved override', async (code, reason) => {
  setSessionToken('synthetic');
  const fetch = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(json({ ...row, summary }))
    .mockResolvedValueOnce(json({ error: { code, kind: 'permanent', message: 'raw detail' } }, 400))
    .mockResolvedValueOnce(json({ ...row, model_override: 'valid' }))
    .mockResolvedValueOnce(json({ ...row, model_override: null }));
  const store = createConversationsStore();
  await store.selectConversation(key);
  function detail() {
    if (!store.detail.value) throw Error('missing conversation');
    return store.detail.value;
  }
  const view = mount(ConversationSettings, { props: {
    detail: detail(), busy: false, save: store.savePatch, clear: store.clearSummary,
  } });
  try {
    const model = view.get<HTMLInputElement>('input[aria-invalid]');
    async function save(value: string) {
      await model.setValue(value);
      await view.get('form').trigger('submit');
      await flushPromises();
      await view.setProps({ detail: detail() });
      expect(JSON.parse(String(fetch.mock.calls.at(-1)?.[1]?.body))).toEqual({ model_override: value || null });
    }
    await save('missing');
    expect(view.get('#model-error').text()).toContain(reason);
    expect(view.text()).not.toContain('raw detail');
    expect(model.attributes('aria-invalid')).toBe('true');
    expect(model.element.value).toBe('missing');
    expect(detail().model_override).toBe('original');
    expect(view.text()).toContain('1 项未保存');
    await save('valid');
    expect(detail().model_override).toBe('valid');
    expect(view.find('#model-error').exists()).toBe(false);
    expect(view.text()).not.toContain('项未保存');
    await save('');
    expect(detail().model_override).toBeNull();
    expect(model.element.value).toBe('');
  } finally {
    view.unmount();
    store.dispose();
  }
});
