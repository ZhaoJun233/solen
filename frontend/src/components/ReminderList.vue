<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { fetchConversations } from '../api/client';
import { cancelReminder, messageOf, reminders, type Reminder } from '../api/governance';
import { channelDisplayLabel, type ConversationCursor, type ConversationRecord } from '../api/types';
import DangerConfirm from './DangerConfirm.vue';

const conversations = ref<ConversationRecord[]>([]);
const cursor = ref<ConversationCursor | null>(null);
const index = ref(0);
const busy = ref(false);
const error = ref('');
const rows = ref<Reminder[]>([]);
const utc = (seconds: number) => new Date(seconds * 1000).toISOString().replace('T',' ').replace('.000Z',' UTC');

async function load(mode: 'first' | 'more' | 'select' | 'delete', id?: string) {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  rows.value = [];
  try {
    if (mode === 'first' || mode === 'more') {
      const result = await fetchConversations({ cursor: mode === 'first' ? null : cursor.value });
      conversations.value = mode === 'first' ? result.items : [...conversations.value, ...result.items];
      cursor.value = result.next_cursor;
      if (mode === 'first') index.value = 0;
    }
    const key = conversations.value[index.value]?.conversation_key;
    if (!key) return;
    if (mode === 'delete' && id) await cancelReminder(key, id);
    rows.value = await reminders(key);
  } catch (e) {
    error.value = messageOf(e);
  } finally {
    busy.value = false;
  }
}
onMounted(() => load('first'));
</script>

<template>
  <section class="solen-card min-w-0 space-y-3 rounded-[20px] p-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-base font-bold">定时提醒</h2><span class="solen-pill solen-pill-sky px-2 py-1">仅脱敏元数据</span>
    </div>
    <select v-if="conversations.length" v-model="index" aria-label="提醒对话" class="solen-input w-full p-2.5" :disabled="busy" @change="load('select')">
      <option v-for="(item,i) in conversations" :key="i" :value="i">{{ channelDisplayLabel(item.channel_kind) }} · {{ item.title_masked }}</option>
    </select>
    <button v-if="cursor" class="solen-btn solen-btn-secondary p-2" :disabled="busy" @click="load('more')">加载更多对话</button>
    <p v-if="busy" role="status">正在同步提醒…</p>
    <p v-else-if="error" role="alert" class="solen-text-warn">{{ error }} <button class="solen-btn solen-btn-outline p-2" @click="load(conversations.length ? 'select' : 'first')">重试</button></p>
    <p v-else-if="!rows.length" class="solen-subtle rounded-xl p-4">{{ conversations.length ? '此对话暂无提醒' : '暂无可选对话' }}</p>
    <article v-for="row in rows" :key="row.id" class="solen-subtle space-y-1 rounded-xl p-3">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h3 class="font-bold">{{ row.schedule_kind === 'cron' ? '周期' : '单次' }}提醒 · {{ row.id }}</h3>
        <DangerConfirm action="删除提醒" :disabled="busy" :description="`删除 ${row.conversation_key_masked} 的提醒 ${row.id} 后，将不再触发。`" @confirm="load('delete', row.id)" />
      </div>
      <p>{{ row.enabled ? '已启用' : '已停用' }} · {{ row.conversation_key_masked }}</p>
      <p v-if="row.cron_expr">Cron · {{ row.cron_expr }}</p>
      <p>下次 · {{ utc(row.next_run_at) }}</p>
      <details class="solen-text-muted"><summary class="cursor-pointer">执行记录</summary>
        <p>上次 · {{ row.last_run_at === null ? '尚未执行' : utc(row.last_run_at) }}</p>
        <p>创建 · {{ utc(row.created_at) }}</p><p>更新 · {{ utc(row.updated_at) }}</p>
      </details>
    </article>
  </section>
</template>
