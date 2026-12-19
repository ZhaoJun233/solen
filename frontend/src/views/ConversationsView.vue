<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';
import { channelDisplayLabel, isolatedChannels } from '../api/types';
import { createConversationsStore, type MutedFilter } from '../composables/useConversations';
import ConversationSettings from '../components/ConversationSettings.vue';

const store = createConversationsStore();
const { channelFilter, mutedFilter, pageLimit, items, selectedKey, detail, detailLoading, detailError,
  saving, clearing, listLoading, listError, currentPageIndex, hasNextPage, hasPrevPage } = store;
const busy = computed(() => saving.value || clearing.value);
const mobileDetail = ref(false);
const back = ref<HTMLButtonElement>();
const master = ref<HTMLElement>();
const channels = ['all', ...isolatedChannels] as const;
const mute = computed({ get: () => mutedFilter.value, set: (v: MutedFilter) => void store.setMutedFilter(v) });
function changeLimit(event: Event) {
  const input = event.target as HTMLInputElement;
  if (input.reportValidity()) void store.setLimit(input.valueAsNumber);
  else input.value = String(pageLimit.value);
}
function choose(key: string) {
  mobileDetail.value = true;
  void nextTick(() => back.value?.focus());
  if (key !== selectedKey.value || detailError.value) void store.selectConversation(key);
}
function showList() {
  mobileDetail.value = false;
  void nextTick(() => master.value?.querySelector<HTMLElement>('[aria-current="true"], .solen-filter-pill-active')?.focus());
}
onMounted(() => store.loadPage(null));
onUnmounted(store.dispose);
</script>

<template>
  <section class="break-anywhere space-y-4 text-xs" data-testid="conversations-view">
    <header class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-[22px] font-bold leading-tight">对话管理</h1>
        <p class="solen-text-muted mt-1">为群聊或私聊单独设置模型和回复方式。</p>
      </div>
      <span class="solen-pill solen-pill-sky px-3 py-1">不显示聊天内容</span>
    </header>
    <div class="solen-split" :class="{ 'show-detail': mobileDetail }">
      <div ref="master" class="solen-master space-y-3">
        <div class="flex flex-wrap gap-1" aria-label="通道筛选" role="group">
          <button v-for="kind in channels" :key="kind" class="solen-filter-pill" :disabled="busy"
            :aria-pressed="channelFilter === kind" :class="{ 'solen-filter-pill-active': channelFilter === kind }"
            @click="store.setChannelFilter(kind)">{{ kind === 'all' ? '全部' : channelDisplayLabel(kind) }}</button>
        </div>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <select v-model="mute" aria-label="静音筛选" class="solen-input rounded-xl p-2" :disabled="busy">
            <option value="all">全部状态</option><option value="muted">已静音</option><option value="active">未静音</option>
          </select>
          <label>每页 <input class="solen-input w-16 rounded-xl p-2" type="number" required min="1" max="100" :disabled="busy" :value="pageLimit" @change="changeLimit" /></label>
        </div>
        <p v-if="listError" role="alert">{{ listError }} <button class="solen-btn solen-btn-outline p-2" @click="store.refreshCurrentPage">重试</button></p>
        <p v-else-if="listLoading && !items.length" role="status">正在加载对话…</p>
        <p v-else-if="!items.length" class="solen-subtle rounded-xl p-4 leading-relaxed">暂无匹配对话。请调整筛选，或在已接入的 OneBot、飞书或 QQ 官方通道发起对话。</p>
        <div v-else class="grid gap-2 overflow-y-auto p-1 min-[960px]:max-h-[58vh]">
          <button v-for="row in items" :key="row.conversation_key" :disabled="busy" class="solen-list-card min-w-0 space-y-2 p-3"
            :aria-current="row.conversation_key === selectedKey" :class="{ 'solen-list-card-selected': row.conversation_key === selectedKey }"
            @click="choose(row.conversation_key)">
            <span class="flex flex-wrap justify-between gap-2"><strong>{{ row.title_masked }}</strong>
              <span :class="row.channel_kind === 'qq_official' ? 'solen-text-official' : 'solen-text-muted'">{{ channelDisplayLabel(row.channel_kind) }}</span>
            </span>
            <span class="solen-text-muted block">{{ new Date(row.last_active_unix * 1000).toLocaleString('zh-CN') }} · {{ row.muted ? '已静音' : '活跃' }}</span>
          </button>
        </div>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span>第 {{ currentPageIndex + 1 }} 页 · {{ items.length }} 项</span>
          <button v-if="hasPrevPage" class="solen-btn solen-btn-outline p-2" :disabled="busy || listLoading" @click="store.goPrevPage">上一页</button>
          <button class="solen-btn solen-btn-outline p-2" :disabled="busy || listLoading || !hasNextPage" @click="store.goNextPage">下一页</button>
        </div>
      </div>
      <div class="conversation-detail min-w-0 space-y-3 p-4 min-[960px]:p-5">
        <button ref="back" class="solen-btn solen-btn-outline p-2 min-[960px]:hidden" @click="showList">返回对话列表</button>
        <p v-if="detailLoading" role="status">正在加载详情…</p>
        <p v-else-if="detailError" role="alert">{{ detailError }} <button v-if="selectedKey" class="solen-btn solen-btn-outline p-2" @click="store.selectConversation(selectedKey)">重试</button></p>
        <ConversationSettings v-else-if="detail" :detail="detail" :busy="busy" :save="store.savePatch" :clear="store.clearSummary" />
        <p v-else class="solen-text-muted">选择对话查看设置和摘要进度。</p>
      </div>
    </div>
  </section>
</template>
