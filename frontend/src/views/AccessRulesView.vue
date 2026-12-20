<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue';
import { deleteRule, official, roles, ruleChannel, sameRule, saveRule, type Rule } from '../api/governance';
import DangerConfirm from '../components/DangerConfirm.vue';
import { masked, useRules } from '../composables/useRules';

const { rows, busy, error, notice, refresh } = useRules();
const filter = ref('全部');
const visible = computed(() => rows.value.filter(row => filter.value === '全部' || ruleChannel(row) === filter.value));
const empty = (): Rule => ({ scope_key: '', principal_id: '', role: 'member', direct_allowlisted: false, allowed_tools: [] });
const original = ref<Rule>();
const draft = ref(empty());
const tools = ref('');
const first = ref<HTMLInputElement>();
const restricted = computed(() => official(draft.value));
const noDirect = computed(() => restricted.value || draft.value.scope_key === '*');
watch(noDirect, locked => { if (locked) draft.value.direct_allowlisted = false; });
watch(restricted, locked => {
  if (locked && !['member', 'blocked'].includes(draft.value.role)) draft.value.role = 'member';
  if (locked) tools.value = '';
});

function rejectMultiline(event: ClipboardEvent | DragEvent) {
  const transfer = 'clipboardData' in event ? event.clipboardData : event.dataTransfer;
  if (/[\r\n]/.test(transfer?.getData('text/plain') ?? '')) {
    event.preventDefault();
    error.value = '规则字段不能包含换行符。';
  }
}

function edit(row?: Rule, focus = true) {
  original.value = row;
  draft.value = row ? { ...row, allowed_tools: [...row.allowed_tools] } : empty();
  tools.value = draft.value.allowed_tools.join(', ');
  error.value = notice.value = '';
  if (focus) void nextTick(() => first.value?.focus());
}

async function save() {
  const row = { ...draft.value };
  if (!original.value && rows.value.some(item => sameRule(row, item))) {
    error.value = '此规则已配置，请在列表中选择编辑。';
    return;
  }
  if (!restricted.value) row.allowed_tools = tools.value ? tools.value.split(',').map(t => t.trim()) : [];
  await refresh(() => saveRule(row, original.value), '规则已保存');
  if (notice.value) {
    original.value = undefined;
    draft.value = empty();
    tools.value = '';
    filter.value = '全部';
  }
}
</script>

<template>
  <section class="break-anywhere space-y-4 text-xs leading-relaxed" data-testid="access-rules-view">
    <header class="flex flex-wrap items-center justify-between gap-3">
      <div><h1 class="text-[22px] font-bold leading-tight">权限管理</h1>
        <p class="solen-text-muted mt-1">已配置规则（不含未覆盖的默认回退策略）</p></div>
      <button class="solen-btn solen-btn-secondary p-3" :disabled="busy" @click="edit()">新建规则</button>
    </header>
    <div class="grid items-start gap-4 min-[960px]:grid-cols-[1.4fr_1fr]">
      <div class="solen-card min-w-0 space-y-3 rounded-[20px] p-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-base font-bold">已配置规则（{{ visible.length }}）</h2>
          <button class="solen-btn solen-btn-outline p-2.5" :disabled="busy" @click="edit(undefined, false); refresh()">刷新</button>
        </div>
        <div role="group" aria-label="通道筛选" class="flex flex-wrap gap-1">
          <button v-for="kind in ['全部', 'OneBot', '飞书', 'QQ 官方']" :key="kind" class="solen-filter-pill"
            :class="{ 'solen-filter-pill-active': filter === kind }" :aria-pressed="filter === kind" :disabled="busy"
            @click="filter = kind; edit(undefined, false)">{{ kind }}</button>
        </div>
        <p class="solen-text-muted">精确键优先。三通道相互隔离，QQ 官方不继承跨通道通配规则。</p>
        <p v-if="busy" role="status">正在同步规则…</p>
        <p v-else-if="!visible.length && !error" class="solen-subtle rounded-xl p-4">暂无匹配规则</p>
        <article v-for="(row,i) in visible" :key="JSON.stringify([row.scope_key,row.principal_id])" class="solen-subtle flex flex-wrap items-center justify-between gap-3 rounded-xl p-3">
          <div class="min-w-0 space-y-1">
            <h3 class="text-sm font-semibold">{{ ruleChannel(row) }} · {{ masked(row.scope_key) }} / {{ masked(row.principal_id) }}</h3>
            <p>{{ roles[row.role] }} · {{ row.direct_allowlisted ? '允许直连' : '未加入直连列表' }}</p>
            <p class="solen-text-muted">工具 · {{ row.allowed_tools.join('、') || '未指定' }}</p>
          </div>
          <div class="flex flex-wrap gap-2">
            <button class="solen-btn solen-btn-secondary p-2.5" :disabled="busy" @click="edit(row)">编辑</button>
            <DangerConfirm action="删除规则" :disabled="busy" :description="`删除第 ${i+1} 条规则（${ruleChannel(row)} · ${masked(row.scope_key)} / ${masked(row.principal_id)}）后，将重新按回退策略判断权限。`"
              @confirm="edit(undefined, false); refresh(() => deleteRule(row), '规则已删除')" />
          </div>
        </article>
      </div>
      <form class="solen-card min-w-0 space-y-3 rounded-[20px] p-4" autocomplete="off" @paste="rejectMultiline" @drop="rejectMultiline" @submit.prevent="save">
        <h2 class="text-base font-bold">{{ original ? '编辑规则' : '新建规则' }}</h2>
        <fieldset class="min-w-0 space-y-3" :disabled="busy">
          <label class="block">作用域<input ref="first" class="solen-input mt-1 w-full p-2.5" :readonly="!!original" :value="original ? masked(original.scope_key) : draft.scope_key" @input="!original && (draft.scope_key = ($event.target as HTMLInputElement).value)" /></label>
          <label class="block">主体<input class="solen-input mt-1 w-full p-2.5" :readonly="!!original" :value="original ? masked(original.principal_id) : draft.principal_id" @input="!original && (draft.principal_id = ($event.target as HTMLInputElement).value)" /></label>
          <p class="solen-text-muted">{{ original ? '作用域与主体已锁定，仅显示尾号。' : '保留原始大小写。作用域 * 表示全局，主体 * 表示所有主体。' }}</p>
          <label class="block">角色<select v-model="draft.role" class="solen-input mt-1 w-full p-2.5">
            <option v-for="role in restricted ? ['member','blocked'] as const : Object.keys(roles) as (keyof typeof roles)[]" :key="role" :value="role">{{ roles[role] }}</option>
          </select></label>
          <label class="flex items-center gap-2"><input v-model="draft.direct_allowlisted" type="checkbox" :disabled="noDirect" />加入直连允许列表</label>
          <div v-if="restricted" class="solen-banner-official space-y-2 rounded-xl p-3">
            <p>QQ 官方仅允许成员或阻止，禁止直连。已有工具只能移除。</p>
            <button v-for="(tool,index) in draft.allowed_tools" :key="index" type="button" class="solen-btn solen-btn-outline mr-1 p-2" @click="draft.allowed_tools.splice(index,1)">移除 {{ tool }}</button>
          </div>
          <label v-else class="block">允许的工具（英文逗号分隔）<input v-model="tools" class="solen-input mt-1 w-full p-2.5" /></label>
          <p class="solen-text-muted">角色仅影响机器人入站消息与工具策略。控制台使用独立令牌认证。</p>
          <div class="flex flex-wrap justify-end gap-2">
            <button type="button" class="solen-btn solen-btn-outline p-3" @click="edit()">取消</button>
            <button class="solen-btn solen-btn-primary p-3">保存规则</button>
          </div>
        </fieldset>
        <p v-if="notice" role="status" class="solen-text-ok">{{ notice }}</p>
        <p v-if="error" role="alert" class="solen-text-danger">{{ error }}</p>
      </form>
    </div>
  </section>
</template>
