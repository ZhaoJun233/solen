import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { lockSession, setSessionToken } from '../../src/api/auth-session';
import { putSecret, reminders, ruleChannel, saveRule, validateRule, type Rule } from '../../src/api/governance';
import AccessRulesView from '../../src/views/AccessRulesView.vue';
import ToolsView from '../../src/views/ToolsView.vue';
import VaultView from '../../src/views/VaultView.vue';
import ReminderList from '../../src/components/ReminderList.vue';

const request = vi.fn<typeof fetch>();
const json = (body: unknown, status = 200, headers?: HeadersInit) => Response.json(body, { status, headers });
const failure = (status: number, code: string) => json({ error: { kind: 'internal', code, message: 'synthetic-sensitive' } }, status, { 'Retry-After': '4' });
const rule: Rule = { scope_key: 'OffICiAl:group:10001', principal_id: '*', direct_allowlisted: false, role: 'member', allowed_tools: ['fetch_doc'] };
const record = { ...rule, updated_unix: 1 };
const item = { id: 'sample', conversation_key_masked: 'masked', schedule_kind: 'once', enabled: true,
  cron_expr: null, next_run_at: 100, last_run_at: null, created_at: 1, updated_at: 1 };
const metadata = { conversation_key_masked: 'masked', items: [item] };
const conversations = { items: [{ conversation_key: rule.scope_key, channel_kind: 'qq_official', title_masked: 'Example',
  muted: false, model_override: null, persona_id: null, last_active_unix: 1 }], next_cursor: null };

enableAutoUnmount(afterEach);
beforeEach(() => {
  setSessionToken('synthetic-token');
  vi.stubGlobal('fetch', request);
  request.mockReset();
});
afterEach(() => {
  lockSession();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('configured rules', () => {
  it.each([{ role: 'admin' }, { role: 'owner' }, { direct_allowlisted: true }, { allowed_tools: ['other'] },
    { allowed_tools: ['fetch_doc','fetch_doc'] }] as Partial<Rule>[])('rejects official escalation %j', change => {
    expect(() => validateRule({ ...rule, ...change }, rule)).toThrow();
  });
  it('protects subjects, global scopes and exact composite keys independently', () => {
    const ordinary = { ...rule, scope_key: 'dm:10001', direct_allowlisted: true };
    expect(() => validateRule(ordinary)).not.toThrow();
    expect(() => validateRule({ ...ordinary, principal_id: 'OFFicial:subject' })).toThrow();
    expect(() => validateRule({ ...ordinary, scope_key: '*' })).toThrow();
    expect(() => validateRule({ ...rule, scope_key: rule.scope_key.toLowerCase() }, rule)).toThrow();
    expect(() => validateRule({ ...rule, principal_id: 'another' }, rule)).toThrow();
    expect(() => validateRule(rule)).toThrow();
    expect([rule, ordinary, { ...rule, scope_key: 'feishu:dm:10001' }].map(ruleChannel)).toEqual(['QQ 官方','OneBot','飞书']);
  });
  it.each([{ scope_key: '界'.repeat(86) }, { scope_key: ' group:1' }, { principal_id: 'a b' },
    { principal_id: 'a'.repeat(129) }, { allowed_tools: ['bad-'] }, { allowed_tools: Array(65).fill('test') }])('rejects invalid input %j', change => {
    expect(() => validateRule({ ...rule, scope_key: 'group:1', ...change })).toThrow();
  });
  it('sends only the original key and remaining tools', async () => {
    request.mockResolvedValueOnce(json({ stored: true }));
    const next = { ...rule, allowed_tools: [] };
    await saveRule(next, rule);
    expect(request.mock.calls[0]?.[1]?.body).toBe(JSON.stringify(next));
  });
  it('locks both inputs and offers removal without a catalog', async () => {
    request.mockResolvedValueOnce(json({ items: [record] }));
    const view = mount(AccessRulesView);
    await flushPromises();
    await view.get('article button').trigger('click');
    expect(view.findAll('input[readonly]')).toHaveLength(2);
    expect(view.findAll('option').map(o => o.attributes('value'))).toEqual(['member','blocked']);
    expect(view.text()).toContain('移除 fetch_doc');
    expect(view.text()).not.toContain('允许的工具');
    expect(view.html()).not.toContain(rule.scope_key);
  });
});

describe('tool reload and reminder metadata', () => {
  async function tools() {
    request.mockImplementation(async () => json({ items: [] }));
    const view = mount(ToolsView, { global: { stubs: { ReminderList: true } } });
    await flushPromises();
    return view;
  }
  it.each([['reload_in_progress','已有重载'],['duplicate_tool_name','工具名称重复']])('explains 409 %s', async (code, text) => {
    const view = await tools();
    request.mockResolvedValueOnce(failure(409,code));
    await view.get('header button').trigger('click');
    await flushPromises();
    expect(view.text()).toContain(text);
    expect(view.text()).not.toContain('synthetic-sensitive');
  });
  it('locks reload for the full Retry-After window', async () => {
    vi.useFakeTimers({ toFake: ['Date','setInterval','clearInterval'] });
    const view = await tools();
    request.mockResolvedValueOnce(failure(429,'reload_rate_limited'));
    const button = view.get('header button');
    await button.trigger('click');
    await flushPromises();
    expect(button.text()).toContain('4 秒');
    await vi.advanceTimersByTimeAsync(3000);
    expect(button.attributes('disabled')).toBeDefined();
    await vi.advanceTimersByTimeAsync(1000);
    expect(button.attributes('disabled')).toBeUndefined();
  });
  it('accepts only the B1 projection', async () => {
    request.mockResolvedValueOnce(json(metadata));
    expect(await reminders('group:10001')).toEqual(metadata.items);
    for (const extra of [{ payload_text: 'synthetic' }, { created_by: 'synthetic' }, { enabled: undefined }, { conversation_key_masked: 'other' }]) {
      request.mockResolvedValueOnce(json({ ...metadata, items: [{ ...item, ...extra }] }));
      await expect(reminders('group:10001')).rejects.toMatchObject({ code: 'invalid_response_contract' });
    }
  });
  it.each([[403,'official_reminder_forbidden','QQ 官方通道禁止'],[501,'feature_disabled','未编译或未启用']] as const)('projects %i without rendering identifiers', async (status, code, text) => {
    request.mockResolvedValueOnce(json(conversations)).mockResolvedValueOnce(failure(status,code));
    const view = mount(ReminderList);
    await flushPromises();
    expect(view.text()).toContain(text);
    expect(view.html()).not.toContain(rule.scope_key);
    expect(new URL(String(request.mock.calls[1]?.[0])).searchParams.get('conversation_key')).toBe(rule.scope_key);
  });
});

describe('write-only vault', () => {
  async function vault() {
    request.mockImplementation(async () => json({ names: [] }));
    const view = mount(VaultView);
    await flushPromises();
    await view.get('input:not([type])').setValue('example');
    const field = view.get<HTMLInputElement>('input[type=password]');
    await field.setValue('synthetic-sensitive');
    return { view, field };
  }
  it.each(['cancel','unmount','lock'])('clears the original DOM input on %s', async mode => {
    const { view, field } = await vault();
    const el = field.element;
    expect(el.value).not.toBe('');
    if (mode === 'cancel') await view.get('form button[type=button]').trigger('click');
    if (mode === 'unmount') view.unmount();
    if (mode === 'lock') lockSession();
    expect(el.value).toBe('');
  });
  it.each([true,false])('clears synchronously before a pending write settles, success=%s', async success => {
    const { view, field } = await vault();
    let resolve: (response: Response) => void = () => { throw new Error('No pending request'); };
    request.mockReturnValueOnce(new Promise<Response>(finish => { resolve = finish; }));
    await view.get('form').trigger('submit');
    expect(field.element.value).toBe('');
    if (success) resolve(json({ stored: true, name: 'example', updated_unix: 1, restart_required: true }));
    else resolve(failure(403,'protected_control_secret'));
    await flushPromises();
    expect(view.text()).toContain(success ? '重启前旧令牌' : '当前控制令牌受保护');
    expect(field.element.value).toBe('');
    expect(view.html()).not.toContain('synthetic-sensitive');
    expect(String(request.mock.calls[1]?.[0])).not.toContain('synthetic-sensitive');
  });
  it('rejects multiline paste before native password sanitization', async () => {
    const { view, field } = await vault();
    await field.trigger('paste', { clipboardData: { getData: () => 'a\nb' } });
    expect(view.text()).toContain('换行');
    expect(field.element.value).toBe('');
  });
  it.each(['a\nb','a\rb','a\0b','界'.repeat(2731),''])('rejects invalid secrets before dispatch %#', async value => {
    await expect(putSecret('example', value)).rejects.toMatchObject({ status: 400 });
    expect(request).not.toHaveBeenCalled();
  });
});

it('keeps channel labels symmetric and exposes no memory route or catalog', () => {
  const files = import.meta.glob('../../src/{views,components,router}/**/*.{vue,ts}', { eager: true, query: '?raw', import: 'default' });
  expect(Object.keys(files).length).toBeGreaterThan(7);
  expect(Object.values(files).join('\n')).not.toMatch(/私域|\bprivate:|memory\/facts|#\/memory|\/api\/v1\/tools['"`]/i);
});
