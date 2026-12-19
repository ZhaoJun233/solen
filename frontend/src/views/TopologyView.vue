<script setup lang="ts">
import { computed, ref } from 'vue';
import { channelDisplayLabel, circuitStateLabel, providerKindLabel, channelProbe, isolatedChannels,
  type ReadyResponse, type StatusResponse } from '../api/types';

const props = defineProps<{
  status: StatusResponse | null;
  ready: ReadyResponse | null;
  loading: boolean;
  error: string | null;
}>();
defineEmits<{ refresh: [] }>();
const channels = computed(() => isolatedChannels.map(kind => ({
  kind, label: props.status?.channels.find(c => c.kind === kind)?.label,
  probe: channelProbe(kind, props.ready?.components),
})));
const tones = { closed: 'ok', open: 'danger', half_open: 'warn', unknown: 'neutral' };
const query = ref('');
const filter = ref(0);
const providers = computed(() => props.status?.providers ?? []);
const filters = computed(() => [
  `全部模型（${providers.value.length}）`,
  `支持识图（${providers.value.filter(p => p.supports_vision).length}）`, '仅看异常',
]);
const visible = computed(() => providers.value.filter(p =>
  (filter.value !== 1 || p.supports_vision) &&
  (filter.value !== 2 || ['open', 'half_open'].includes(p.circuit_state)) &&
  `${p.id} ${p.default_model}`.toLowerCase().includes(query.value.trim().toLowerCase()),
));
</script>

<template>
  <section data-testid="topology-view" class="break-anywhere space-y-4 text-xs">
    <header class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-[22px] font-bold leading-tight">机器人与模型</h1>
        <p class="solen-text-muted mt-1">静态拓扑只读，通道和模型由服务端配置管理。</p>
      </div>
      <button class="solen-btn solen-btn-secondary px-4 py-2" :disabled="loading" @click="$emit('refresh')">刷新</button>
    </header>
    <p v-if="error" class="solen-banner-warn rounded-xl p-3" role="alert">{{ error }}</p>
    <div class="solen-split">
      <div class="solen-master space-y-3">
        <h2 class="text-base font-bold">机器人通道</h2>
        <div v-for="c in channels" :key="c.kind" class="solen-subtle-bordered space-y-2 rounded-2xl p-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <strong>{{ c.label ?? '未配置' }}</strong>
            <span class="solen-pill px-2 py-1" :class="c.kind === 'qq_official' ? 'solen-pill-official' : 'solen-pill-sky'">{{ channelDisplayLabel(c.kind) }} · 隔离</span>
          </div>
          <p class="solen-text-muted">就绪探针 · {{ c.probe }}</p>
        </div>
        <p class="solen-text-muted leading-relaxed">探针反映上次检查结果，就绪不代表实时在线。</p>
      </div>
      <div class="min-w-0 space-y-3 p-4 min-[960px]:p-5">
        <div class="flex flex-wrap items-center gap-2">
          <button v-for="(label, i) in filters" :key="i" class="solen-filter-pill" :aria-pressed="filter === i"
            :class="{ 'solen-filter-pill-active': filter === i }" @click="filter = i">{{ label }}</button>
          <input v-model="query" class="solen-input min-w-0 max-w-full rounded-xl px-3 py-2 sm:ml-auto" type="search" aria-label="查找模型" placeholder="查找模型" />
        </div>
        <div class="grid gap-3 min-[960px]:grid-cols-2 min-[1200px]:grid-cols-3">
          <article v-for="p in visible" :key="p.id" class="solen-card flex min-w-0 flex-col items-start gap-3 rounded-[20px] p-4">
            <span class="solen-pill solen-pill-sky px-2 py-1">优先级 {{ p.priority }}</span>
            <h2 class="font-mono-num text-base font-bold">{{ p.id }}</h2>
            <p class="solen-text-muted grow">{{ p.default_model }}</p>
            <p>{{ providerKindLabel(p.kind) }} · {{ p.supports_vision ? '识图' : '纯文本' }}</p>
            <span class="solen-pill px-2 py-1" :class="`solen-pill-${tones[p.circuit_state]}`">
              <span class="size-1.5 rounded-full" :class="`solen-dot-${tones[p.circuit_state]}`" />熔断器 · {{ circuitStateLabel(p.circuit_state) }}
            </span>
          </article>
        </div>
        <p v-if="!visible.length" class="solen-subtle solen-text-muted rounded-xl p-4" role="status">{{ providers.length ? '没有匹配的模型' : '暂无模型提供者' }}</p>
      </div>
    </div>
  </section>
</template>
