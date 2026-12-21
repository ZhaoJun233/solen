<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import {
  Activity,
  Bot,
  CheckCircle2,
  Download,
  LayoutGrid,
  RefreshCw,
  SlidersHorizontal,
  Wrench,
  Zap,
} from 'lucide-vue-next';
import { exportOpenApiSpec } from '../api/client';
import {
  SolenApiError,
  channelDisplayLabel,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from '../api/types';
import RuntimeDetailDrawer from '../components/RuntimeDetailDrawer.vue';

const props = defineProps<{
  status: StatusResponse | null;
  ready: ReadyResponse | null;
  health: HealthResponse | null;
  loading: boolean;
  error: string | null;
  lastSuccessAt: number | null;
}>();

const emit = defineEmits<{
  (e: 'refresh'): void;
}>();

const drawerOpen = ref(false);
const exporting = ref(false);
const exportNotice = ref<string | null>(null);
const exportError = ref<string | null>(null);
const nowMs = ref(Date.now());
let clockTimer: ReturnType<typeof setInterval> | null = null;

function syncClock(): void {
  nowMs.value = Date.now();
}

function onClockVisibility(): void {
  if (typeof document !== 'undefined' && !document.hidden) {
    syncClock();
  }
}

onMounted(() => {
  syncClock();
  clockTimer = setInterval(syncClock, 1000);
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onClockVisibility);
  }
});

onBeforeUnmount(() => {
  if (clockTimer !== null) {
    clearInterval(clockTimer);
    clockTimer = null;
  }
  if (typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', onClockVisibility);
  }
});

const lastUpdatedLabel = computed(() => {
  if (!props.lastSuccessAt) {
    return '等待首次同步';
  }
  const deltaSec = Math.max(0, Math.floor((nowMs.value - props.lastSuccessAt) / 1000));
  if (deltaSec < 15) {
    return '刚刚更新';
  }
  const timeText = new Date(props.lastSuccessAt).toLocaleTimeString('zh-CN', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  return `上次更新 ${timeText}`;
});

// Isolated channel summary: OneBot / 飞书 / QQ 官方.
const channelSummary = computed(() => {
  const channels = props.status?.channels ?? [];
  if (channels.length === 0) {
    return 'OneBot · 飞书 · QQ 官方';
  }
  const counts = new Map<string, number>();
  for (const ch of channels) {
    const label = channelDisplayLabel(ch.kind);
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .map(([label, n]) => (n > 1 ? `${label} ×${n}` : label))
    .join(' · ');
});

const providerCounts = computed(() => {
  const providers = props.status?.providers ?? [];
  let closed = 0;
  let halfOpen = 0;
  let open = 0;
  let unknown = 0;
  for (const p of providers) {
    if (p.circuit_state === 'closed') closed += 1;
    else if (p.circuit_state === 'half_open') halfOpen += 1;
    else if (p.circuit_state === 'open') open += 1;
    else unknown += 1;
  }
  return { closed, halfOpen, open, unknown };
});

const providerSummary = computed(() => {
  const c = providerCounts.value;
  const parts = [`${c.closed} 正常`, `${c.halfOpen} 恢复中`, `${c.open} 暂停`];
  if (c.unknown > 0) {
    parts.push(`${c.unknown} 未知`);
  }
  return parts.join(' · ');
});

interface ServiceRow {
  id: string;
  title: string;
  subtitle: string;
  tag: string;
  ok: boolean;
  isOfficial: boolean;
}

const serviceRows = computed<ServiceRow[]>(() => {
  const rows: ServiceRow[] = [];
  const components = props.ready?.components ?? props.status?.components ?? {};

  for (const [name, ok] of Object.entries(components).sort(([a], [b]) => a.localeCompare(b))) {
    rows.push({
      id: `comp-${name}`,
      title: componentFriendlyTitle(name),
      subtitle: name,
      tag: componentCategoryTag(name),
      ok,
      isOfficial: name.toLowerCase().includes('official'),
    });
  }

  const channels = props.status?.channels ?? [];
  for (const [idx, ch] of channels.entries()) {
    rows.push({
      id: `chan-${ch.kind}-${idx}`,
      title: ch.label,
      subtitle: ch.kind === 'qq_official' ? '三通道独立隔离' : '独立通道隔离运行',
      tag: channelDisplayLabel(ch.kind),
      ok: props.status?.ready ?? true,
      isOfficial: ch.kind === 'qq_official',
    });
  }

  return rows;
});

const readyCount = computed(() => serviceRows.value.filter((r) => r.ok).length);

function componentFriendlyTitle(name: string): string {
  const lower = name.toLowerCase();
  if (lower.includes('storage') || lower.includes('db') || lower.includes('sqlite')) {
    return '本地数据库';
  }
  if (lower.includes('engine') || lower.includes('dispatch') || lower.includes('actor')) {
    return '消息调度';
  }
  if (lower.includes('tool') || lower.includes('mcp') || lower.includes('plugin')) {
    return '工具服务';
  }
  if (lower.includes('provider') || lower.includes('llm')) {
    return '模型路由';
  }
  if (lower.includes('reminder')) {
    return '定时提醒';
  }
  return name;
}

function componentCategoryTag(name: string): string {
  const lower = name.toLowerCase();
  if (lower.includes('storage') || lower.includes('db')) return '存储';
  if (lower.includes('engine') || lower.includes('actor')) return '队列';
  if (lower.includes('tool') || lower.includes('mcp')) return '工具';
  if (lower.includes('feishu')) return '飞书';
  if (lower.includes('official')) return 'QQ 官方';
  if (lower.includes('onebot')) return 'OneBot';
  return '探针';
}

const reminderCapabilityLabel = computed(() => {
  if (!props.status) return '—';
  if (props.status.runtime.reminders_enabled) return '仅元数据投影';
  if (props.status.runtime.reminders_compiled) return '未启用';
  return '未编译';
});

async function handleExportOpenApi(): Promise<void> {
  if (exporting.value) {
    return;
  }
  exporting.value = true;
  exportNotice.value = null;
  exportError.value = null;
  try {
    const result = await exportOpenApiSpec();
    exportNotice.value = `已导出 ${result.filename}（${(result.bytes / 1024).toFixed(1)} KiB）。`;
  } catch (err) {
    exportError.value = err instanceof SolenApiError ? err.message : '导出 OpenAPI 文档失败。';
  } finally {
    exporting.value = false;
  }
}
</script>

<template>
  <div class="space-y-6" data-testid="overview-view">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 class="text-[22px] font-bold leading-tight tracking-tight">运行总览</h1>
        <p class="solen-text-muted mt-1 text-xs">
          查看机器人、模型和消息队列的状态。
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <span
          class="font-mono-num solen-subtle solen-text-muted rounded-full px-3 py-1.5 text-xs"
          data-testid="last-updated-label"
        >
          {{ lastUpdatedLabel }}
        </span>
        <button
          type="button"
          class="solen-btn solen-btn-secondary h-8 px-3.5 text-xs"
          :disabled="loading"
          data-testid="refresh-status-btn"
          @click="emit('refresh')"
        >
          <RefreshCw :size="14" :class="loading ? 'animate-spin' : ''" />
          <span>{{ loading ? '刷新中' : '刷新' }}</span>
        </button>
      </div>
    </div>

    <div
      v-if="error"
      role="alert"
      aria-live="polite"
      class="solen-banner-warn rounded-2xl px-4 py-3 text-xs"
      data-testid="overview-error-banner"
    >
      {{ error }}
    </div>

    <!-- 4 KPI Cards -->
    <section aria-label="核心运行指标" class="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
      <article class="solen-kpi-sky flex items-center gap-3.5 rounded-[20px] p-4">
        <span
          class="solen-kpi-sky-icon flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
          aria-hidden="true"
        >
          <LayoutGrid :size="19" />
        </span>
        <div class="min-w-0">
          <div class="solen-text-muted text-xs font-medium">活跃对话</div>
          <div class="font-mono-num text-[28px] font-bold leading-tight" data-testid="kpi-active-actors">
            {{ status?.runtime.active_actors ?? 0 }}
          </div>
          <div class="solen-text-muted truncate text-xs">当前正在处理</div>
        </div>
      </article>

      <article class="solen-kpi-mint flex items-center gap-3.5 rounded-[20px] p-4">
        <span
          class="solen-kpi-mint-icon flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
          aria-hidden="true"
        >
          <Bot :size="19" />
        </span>
        <div class="min-w-0">
          <div class="solen-text-muted text-xs font-medium">已接入的机器人</div>
          <div class="font-mono-num text-[28px] font-bold leading-tight" data-testid="kpi-channel-count">
            {{ status?.runtime.channel_count ?? 0 }}
          </div>
          <div class="solen-text-muted truncate text-xs">{{ channelSummary }}</div>
        </div>
      </article>

      <article class="solen-kpi-cyan flex items-center gap-3.5 rounded-[20px] p-4">
        <span
          class="solen-kpi-cyan-icon flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
          aria-hidden="true"
        >
          <Zap :size="19" />
        </span>
        <div class="min-w-0">
          <div class="solen-text-muted text-xs font-medium">模型服务</div>
          <div class="font-mono-num text-[28px] font-bold leading-tight" data-testid="kpi-provider-count">
            {{ status?.runtime.provider_count ?? 0 }}
          </div>
          <div class="solen-text-muted truncate text-xs">{{ providerSummary }}</div>
        </div>
      </article>

      <article class="solen-kpi-amber flex items-center gap-3.5 rounded-[20px] p-4">
        <span
          class="solen-kpi-amber-icon flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
          aria-hidden="true"
        >
          <Wrench :size="19" />
        </span>
        <div class="min-w-0">
          <div class="solen-text-muted text-xs font-medium">已注册工具</div>
          <div class="font-mono-num text-[28px] font-bold leading-tight" data-testid="kpi-tool-count">
            {{ status?.runtime.tool_count ?? 0 }}
          </div>
          <div class="solen-text-muted truncate text-xs">包括内置和扩展工具</div>
        </div>
      </article>
    </section>

    <div class="grid grid-cols-1 gap-5 xl:grid-cols-12">
      <!-- Left Column: Service Runtime Health -->
      <section
        aria-labelledby="services-health-heading"
        class="solen-card rounded-[20px] p-5 xl:col-span-7"
      >
        <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-3">
            <span
              class="solen-pill-sky flex h-9 w-9 shrink-0 items-center justify-center rounded-full"
              aria-hidden="true"
            >
              <CheckCircle2 :size="18" />
            </span>
            <div>
              <h2 id="services-health-heading" class="text-base font-semibold leading-snug">
                服务运行状态
              </h2>
              <p class="solen-text-muted text-xs">按模块查看就绪状态</p>
            </div>
          </div>

          <span class="solen-pill solen-pill-ok px-3 py-1">
            <span class="solen-dot-ok h-1.5 w-1.5 rounded-full" />
            {{ readyCount }} 项就绪
          </span>
        </div>

        <div
          v-if="serviceRows.length === 0"
          class="solen-subtle solen-text-muted rounded-2xl px-4 py-6 text-center text-xs"
        >
          当前实例处于最小本地运行态，暂无已注册外部通道或探针条目。
        </div>

        <ul v-else class="space-y-2.5">
          <li
            v-for="row in serviceRows"
            :key="row.id"
            class="solen-subtle-bordered flex flex-wrap items-center justify-between gap-3 rounded-2xl px-4 py-3"
          >
            <div class="min-w-0">
              <div class="break-anywhere text-sm font-semibold">{{ row.title }}</div>
              <div class="solen-text-muted break-anywhere text-xs">{{ row.subtitle }}</div>
            </div>
            <div class="flex shrink-0 items-center gap-2.5">
              <span class="solen-text-muted text-xs font-medium">{{ row.tag }}</span>
              <span
                class="solen-pill px-2.5 py-0.5"
                :class="row.isOfficial
                  ? 'solen-pill-official'
                  : row.ok
                    ? 'solen-pill-ok'
                    : 'solen-pill-warn'"
              >
                <span
                  class="h-1.5 w-1.5 rounded-full"
                  :class="row.isOfficial
                    ? 'solen-dot-official'
                    : row.ok
                      ? 'solen-dot-ok'
                      : 'solen-dot-warn'"
                />
                {{ row.ok ? (row.isOfficial ? '就绪' : '正常') : '未就绪' }}
              </span>
            </div>
          </li>
        </ul>
      </section>

      <!-- Right Column: Runtime Metrics + Quick Actions -->
      <div class="space-y-5 xl:col-span-5">
        <section
          aria-labelledby="runtime-metrics-heading"
          class="solen-card rounded-[20px] p-5"
        >
          <div class="mb-3.5 flex items-center justify-between">
            <h2 id="runtime-metrics-heading" class="text-base font-semibold">运行指标</h2>
            <Activity :size="16" class="solen-text-muted" aria-hidden="true" />
          </div>

          <dl class="space-y-2.5">
            <div class="solen-subtle flex items-center justify-between gap-2 rounded-xl px-3.5 py-2.5">
              <dt class="text-xs font-medium">丢弃的对话轮次</dt>
              <dd
                class="font-mono-num text-sm font-semibold"
                :class="(status?.runtime.backpressure.dropped_turns ?? 0) > 0 ? 'solen-text-warn' : 'solen-text-ok'"
                data-testid="metric-dropped-turns"
              >
                {{ status?.runtime.backpressure.dropped_turns ?? 0 }}
              </dd>
            </div>

            <div class="solen-subtle flex items-center justify-between gap-2 rounded-xl px-3.5 py-2.5">
              <dt class="text-xs font-medium">队列满载次数</dt>
              <dd
                class="font-mono-num text-sm font-semibold"
                :class="(status?.runtime.backpressure.mailbox_full ?? 0) > 0 ? 'solen-text-warn' : 'solen-text-ok'"
                data-testid="metric-mailbox-full"
              >
                {{ status?.runtime.backpressure.mailbox_full ?? 0 }}
              </dd>
            </div>

            <div class="solen-subtle flex items-center justify-between gap-2 rounded-xl px-3.5 py-2.5">
              <dt class="text-xs font-medium">已暂停的模型服务</dt>
              <dd
                class="font-mono-num text-sm font-semibold"
                :class="providerCounts.open > 0 ? 'solen-text-warn' : 'solen-text-ok'"
              >
                {{ providerCounts.open }} 个
              </dd>
            </div>

            <div class="solen-subtle flex items-center justify-between gap-2 rounded-xl px-3.5 py-2.5">
              <dt class="text-xs font-medium">定时提醒</dt>
              <dd
                class="solen-text-primary-action text-xs font-semibold"
                data-testid="metric-reminders-mode"
              >
                {{ reminderCapabilityLabel }}
              </dd>
            </div>
          </dl>
        </section>

        <section
          aria-labelledby="quick-actions-heading"
          class="solen-card rounded-[20px] p-5"
        >
          <h2 id="quick-actions-heading" class="mb-3.5 text-base font-semibold">快捷操作</h2>

          <div class="solen-banner-official mb-4 rounded-2xl px-4 py-3">
            <div class="solen-text-official text-xs font-semibold">
              三通道互相隔离
            </div>
            <p class="solen-text-muted mt-1 text-xs leading-relaxed">
              OneBot、飞书与 QQ 官方互不串通；QQ 官方禁主动插话。
            </p>
          </div>

          <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
            <button
              type="button"
              class="solen-btn solen-btn-secondary h-10 px-3.5"
              data-testid="open-detail-drawer-btn"
              @click="drawerOpen = true"
            >
              <SlidersHorizontal :size="15" />
              <span>查看运行详情</span>
            </button>

            <button
              type="button"
              class="solen-btn solen-btn-outline h-10 px-3.5"
              :disabled="exporting"
              data-testid="export-openapi-btn"
              @click="handleExportOpenApi"
            >
              <Download :size="15" />
              <span>{{ exporting ? '正在导出…' : '导出接口文档' }}</span>
            </button>
          </div>

          <p
            v-if="exportNotice"
            role="status"
            aria-live="polite"
            class="solen-text-ok mt-2.5 text-xs"
          >
            {{ exportNotice }}
          </p>
          <p
            v-if="exportError"
            role="alert"
            aria-live="polite"
            class="solen-text-danger mt-2.5 text-xs"
          >
            {{ exportError }}
          </p>
        </section>
      </div>
    </div>

    <RuntimeDetailDrawer
      v-model:open="drawerOpen"
      :status="status"
      :ready="ready"
      :health="health"
      :exporting="exporting"
      @export-openapi="handleExportOpenApi"
    />
  </div>
</template>
