import { encodePathSegment, fetchProtectedJson } from './client';
import type { operations } from './schema';
import { isOfficialConversationKey, SolenApiError } from './types';
import { countUnicodeScalars, failContract, hasUnicodeControlChar, isRecord } from './validators';

export type Rule = operations['PutRule']['requestBody']['content']['application/json'];
export type Reminder = operations['Reminders']['responses'][200]['content']['application/json']['items'][number];
export type Receipt = operations['Reload']['responses'][200]['content']['application/json'];
const bytes = (value: string) => new TextEncoder().encode(value).length;
const validKey = (key: string, max: number) => key.trim() === key && countUnicodeScalars(key) > 0 &&
  !hasUnicodeControlChar(key) && bytes(key) <= max;
const strings = (list: unknown): list is string[] => Array.isArray(list) && list.every(item => typeof item === 'string');

function invalid(message: string): never {
  throw new SolenApiError({ status: 400, code: 'invalid_input', kind: 'permanent', message });
}

export function messageOf(error: unknown) {
  return error instanceof SolenApiError ? error.message : '操作失败，请刷新后重试。';
}

export const roles = { member: '成员', blocked: '已阻止', admin: '管理员', owner: '所有者' };
export const official = (rule: Rule) => [rule.scope_key, rule.principal_id].some(isOfficialConversationKey);
export const sameRule = (a: Rule, b: Rule) => a.scope_key === b.scope_key && a.principal_id === b.principal_id;
export function ruleChannel(rule: Rule) {
  if (official(rule)) return 'QQ 官方';
  if (rule.scope_key === '*') return '全局';
  if (/^feishu:/i.test(rule.scope_key)) return '飞书';
  return /^(group|dm):/i.test(rule.scope_key) ? 'OneBot' : '其他';
}

export function validateRule(rule: Rule, original?: Rule) {
  if (original && !sameRule(rule, original)) invalid('编辑时不能更改作用域或主体。');
  if (!validKey(rule.scope_key, 256)) invalid('作用域需为 1–256 字节，不能包含控制字符或首尾空白。');
  if (!validKey(rule.principal_id, 512) || /\s/.test(rule.principal_id) || countUnicodeScalars(rule.principal_id) > 128)
    invalid('主体需为 1–128 个字符，不能包含空白或控制字符。');
  if (!Object.hasOwn(roles, rule.role) || typeof rule.direct_allowlisted !== 'boolean') invalid('请选择有效的角色和直连策略。');
  if (rule.allowed_tools.length > 64 || rule.allowed_tools.some(tool => !/^[a-z0-9](?:[a-z0-9_.-]{0,62}[a-z0-9])?$/i.test(tool)))
    invalid('最多 64 个工具，每个名称限 1–64 个英文字母、数字、点、下划线或短横线，首尾须为字母或数字。');
  if (rule.direct_allowlisted && (official(rule) || rule.scope_key === '*')) invalid('QQ 官方和全局作用域不能加入直连允许列表。');
  if (official(rule)) {
    if (!['member','blocked'].includes(rule.role)) invalid('QQ 官方仅允许成员或阻止。');
    const existing = [...(original?.allowed_tools ?? [])];
    for (const tool of rule.allowed_tools) {
      const index = existing.indexOf(tool);
      if (index < 0) invalid('QQ 官方仅可移除已有工具。');
      existing.splice(index, 1);
    }
  }
}

const rulesPath = '/api/v1/access-rules';
export async function rules(): Promise<Rule[]> {
  const { data } = await fetchProtectedJson(rulesPath, { method: 'GET' });
  if (!isRecord(data) || !Array.isArray(data.items)) failContract('缺少权限列表');
  return data.items.map((item: unknown) => {
    if (!isRecord(item) || typeof item.scope_key !== 'string' || typeof item.principal_id !== 'string' ||
      typeof item.role !== 'string' || !Object.hasOwn(roles, item.role) || !strings(item.allowed_tools) ||
      typeof item.direct_allowlisted !== 'boolean' || !Number.isSafeInteger(item.updated_unix)) failContract('权限规则字段异常');
    return { scope_key: item.scope_key, principal_id: item.principal_id, role: item.role as Rule['role'],
      direct_allowlisted: item.direct_allowlisted, allowed_tools: item.allowed_tools };
  });
}

export async function saveRule(rule: Rule, original?: Rule) {
  validateRule(rule, original);
  const body = JSON.stringify(rule);
  if (bytes(body) > 65536) invalid('规则超出 64 KiB。');
  const { data } = await fetchProtectedJson(rulesPath, { method: 'PUT', body });
  if (!isRecord(data) || data.stored !== true) failContract('未确认规则保存');
}

export async function deleteRule({ scope_key, principal_id }: Rule) {
  const { data } = await fetchProtectedJson(`${rulesPath}?${new URLSearchParams({ scope_key, principal_id })}`, { method: 'DELETE' });
  if (!isRecord(data) || data.deleted !== true) failContract('未确认规则删除');
}

export async function reloadMcp(): Promise<Receipt> {
  const { data } = await fetchProtectedJson('/api/v1/tools/reload-mcp', { method: 'POST', body: '{}' });
  if (!isRecord(data) || data.reloaded !== true) failContract('未确认工具重载');
  function count(value: unknown) {
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) failContract('工具计数异常');
    return value;
  }
  return { reloaded: true, provider_count: count(data.provider_count), tool_count: count(data.tool_count),
    mcp_servers_active: count(data.mcp_servers_active), retired_mcp_providers: count(data.retired_mcp_providers) };
}

const timestamp = (n: unknown): n is number => typeof n === 'number' && Number.isInteger(n) && Math.abs(n) <= 8640000000000;
export async function reminders(conversation_key: string): Promise<Reminder[]> {
  const { data } = await fetchProtectedJson(`/api/v1/reminders?${new URLSearchParams({ conversation_key })}`, { method: 'GET' });
  if (!isRecord(data) || typeof data.conversation_key_masked !== 'string' || !Array.isArray(data.items) ||
    Object.keys(data).length !== 2) failContract('需要脱敏提醒列表');
  return data.items.map((item: unknown) => {
    if (!isRecord(item) || Object.keys(item).length !== 9 || item.conversation_key_masked !== data.conversation_key_masked ||
      typeof item.id !== 'string' || countUnicodeScalars(item.id) < 1 || countUnicodeScalars(item.id) > 128 ||
      (item.schedule_kind !== 'once' && item.schedule_kind !== 'cron') || typeof item.enabled !== 'boolean' ||
      (item.cron_expr !== null && typeof item.cron_expr !== 'string') || !timestamp(item.next_run_at) ||
      (item.last_run_at !== null && !timestamp(item.last_run_at)) || !timestamp(item.created_at) || !timestamp(item.updated_at))
      failContract('仅支持脱敏提醒元数据');
    return item as Reminder;
  });
}

export async function cancelReminder(conversation_key: string, id: string) {
  const { data } = await fetchProtectedJson(`/api/v1/reminders?${new URLSearchParams({ conversation_key, id })}`, { method: 'DELETE' });
  if (!isRecord(data) || data.cancelled !== true || data.id !== id) failContract('未确认提醒删除');
}

export async function secretNames(): Promise<string[]> {
  const { data } = await fetchProtectedJson('/api/v1/secrets', { method: 'GET' });
  if (!isRecord(data) || !strings(data.names) || Object.keys(data).length !== 1) failContract('需要密钥名称列表');
  return data.names;
}

export async function putSecret(name: string, value: string) {
  if (!validKey(name, 128) || name.startsWith('${')) invalid('名称限 1–128 字节，不能以 ${ 开头或含首尾空白、控制字符。');
  if (/[\r\n]/.test(value)) invalid('密钥不能包含换行符，请重新输入。');
  if (countUnicodeScalars(value) < 1 || bytes(value) > 8192 || value.includes('\0')) invalid('密钥需为 1–8192 字节且不含空字符。');
  const body = JSON.stringify({ value });
  if (bytes(body) > 16384) invalid('请求超出 16 KiB。');
  const { data } = await fetchProtectedJson(`/api/v1/secrets/${encodePathSegment(name)}`, { method: 'PUT', body });
  if (!isRecord(data) || data.name !== name || data.stored !== true || !Number.isSafeInteger(data.updated_unix) ||
      typeof data.restart_required !== 'boolean') failContract('保存回执异常');
  return data.restart_required;
}

export async function deleteSecret(name: string) {
  const { data } = await fetchProtectedJson(`/api/v1/secrets/${encodePathSegment(name)}`, { method: 'DELETE' });
  if (!isRecord(data) || data.deleted !== true || data.name !== name) failContract('未确认密钥删除');
}
