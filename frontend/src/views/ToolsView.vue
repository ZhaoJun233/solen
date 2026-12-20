<script lang="ts">
// Keep the server's retry window across route changes without persisting it.
let retryAt = 0;
let retryEpoch = 0;
</script>
<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue';
import { messageOf, official, reloadMcp, saveRule, type Receipt } from '../api/governance';
import { getAuthEpoch } from '../api/auth-session';
import { SolenApiError } from '../api/types';
import DangerConfirm from '../components/DangerConfirm.vue';
import ReminderList from '../components/ReminderList.vue';
import { masked, useRules } from '../composables/useRules';

const { rows, busy, error, notice, refresh } = useRules();
const configured = computed(() => rows.value.filter(row => official(row) && row.allowed_tools.length));
const receipt = ref<Receipt>();
const loading = ref(false);
const failure = ref('');
const epoch = getAuthEpoch();
const seconds = ref(0);
let timer: ReturnType<typeof setInterval> | undefined;
function tick() {
  seconds.value = retryEpoch === epoch ? Math.max(0, Math.ceil((retryAt - Date.now()) / 1000)) : 0;
  if (!seconds.value) clearInterval(timer);
}
function countdown() {
  tick();
  if (seconds.value) timer = setInterval(tick, 1000);
}
countdown();
let disposed = false;
onUnmounted(() => { disposed = true; clearInterval(timer); });

async function reload() {
  if (loading.value || seconds.value) return;
  loading.value = true;
  failure.value = '';
  try {
    receipt.value = await reloadMcp();
  } catch (e) {
    failure.value = messageOf(e);
    if (e instanceof SolenApiError && (e.status === 429 || (e.status === 409 && e.code === 'reload_in_progress'))) {
      if (getAuthEpoch() !== epoch) return;
      retryEpoch = epoch;
      retryAt = Date.now() + (e.retryAfterSecs ?? 3) * 1000;
      if (!disposed) countdown();
    }
  } finally {
    loading.value = false;
  }
}
</script>

<template>
  <section class="break-anywhere space-y-4 text-xs leading-relaxed" data-testid="tools-view">
    <header class="flex flex-wrap items-center justify-between gap-3">
      <div><h1 class="text-[22px] font-bold leading-tight">工具与提醒</h1>
        <p class="solen-text-muted mt-1">重载 MCP 工具，查看 QQ 官方授权和定时提醒。</p></div>
      <button class="solen-btn solen-btn-primary p-3" :disabled="loading || seconds > 0" @click="reload">{{ loading ? '正在加载…' : seconds ? `${seconds} 秒后重试` : '重新加载工具' }}</button>
    </header>
    <div class="grid items-start gap-4 min-[960px]:grid-cols-[1.4fr_1fr]">
      <section class="solen-card min-w-0 space-y-3 rounded-[20px] p-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-base font-bold">QQ 官方已有工具</h2>
          <button class="solen-btn solen-btn-outline p-2.5" :disabled="busy" @click="refresh()">刷新授权</button>
        </div>
        <p class="solen-text-muted">只能移除已配置的工具。移除后无法在控制台重新添加。</p>
        <p v-if="error" role="alert" class="solen-text-danger">{{ error }}</p>
        <p v-if="notice" role="status" class="solen-text-ok">{{ notice }}</p>
        <p v-if="busy">正在同步授权…</p>
        <p v-else-if="!configured.length && !error" class="solen-subtle rounded-xl p-4">暂无已授权的工具</p>
        <div class="grid gap-3 min-[1200px]:grid-cols-2">
          <article v-for="(row,i) in configured" :key="JSON.stringify([row.scope_key,row.principal_id])" class="solen-subtle space-y-2 rounded-xl p-3">
            <h3 class="font-bold">规则 {{ i+1 }} · {{ masked(row.scope_key) }} / {{ masked(row.principal_id) }}</h3>
            <div v-for="(tool,j) in row.allowed_tools" :key="j" class="flex flex-wrap items-center justify-between gap-1">
              <span>{{ tool }}</span>
              <DangerConfirm action="移除" :disabled="busy" :description="`从规则 ${i+1} 移除 ${tool}？控制台无法恢复此授权。`"
                @confirm="refresh(() => saveRule({ ...row, allowed_tools: row.allowed_tools.filter((_, n) => n !== j) }, row), '授权已更新')" />
            </div>
          </article>
        </div>
      </section>
      <div class="min-w-0 space-y-4">
        <section class="solen-card space-y-3 rounded-[20px] p-4">
          <h2 class="text-base font-bold">MCP 重载</h2>
          <p v-if="failure" role="alert" class="solen-text-danger">{{ failure }}</p>
          <template v-if="receipt">
            <p role="status" class="solen-text-ok">上次成功加载</p>
            <dl class="grid grid-cols-2 gap-2">
              <div v-for="(value,key) in { 工具提供者: receipt.provider_count, 工具总数: receipt.tool_count, 活动服务: receipt.mcp_servers_active, 已移除提供者: receipt.retired_mcp_providers }" :key="key" class="solen-subtle rounded-xl p-3">
                <dt class="solen-text-muted">{{ key }}</dt><dd class="font-mono-num solen-text-primary-action text-base font-bold">{{ value }}</dd>
              </div>
            </dl>
          </template>
          <p class="solen-text-muted">断开连接后，已发出的重载仍可能继续执行。</p>
        </section>
        <ReminderList />
      </div>
    </div>
  </section>
</template>
