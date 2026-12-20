<script setup lang="ts">
import { computed } from 'vue';
import {
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
} from 'reka-ui';
import { Download, ShieldCheck, X } from 'lucide-vue-next';
import {
  channelDisplayLabel,
  circuitStateLabel,
  type HealthResponse,
  type ReadyResponse,
  type StatusResponse,
} from '../api/types';

const props = defineProps<{
  open: boolean;
  status: StatusResponse | null;
  ready: ReadyResponse | null;
  health: HealthResponse | null;
  exporting: boolean;
}>();

const emit = defineEmits<{
  (e: 'update:open', value: boolean): void;
  (e: 'export-openapi'): void;
}>();

const componentRows = computed(() => {
  const source = props.ready?.components ?? props.status?.components ?? {};
  return Object.entries(source).sort(([a], [b]) => a.localeCompare(b));
});

const channelRows = computed(() => props.status?.channels ?? []);
const providerRows = computed(() => props.status?.providers ?? []);

function formatUnix(ts: number | undefined): string {
  if (typeof ts !== 'number') {
    return '—';
  }
  return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
}
</script>

<template>
  <DialogRoot :open="open" @update:open="emit('update:open', $event)">
    <DialogPortal>
      <DialogOverlay class="solen-drawer-overlay" />
      <DialogContent
        class="solen-drawer-content"
        data-testid="runtime-detail-drawer"
      >
        <div class="solen-divider-bottom flex items-start justify-between gap-4 px-6 py-5">
          <div class="min-w-0">
            <DialogTitle class="text-base font-semibold leading-snug">
              运行与组件详情
            </DialogTitle>
            <DialogDescription class="solen-text-muted mt-1 text-xs">
              聚合 /healthz、/readyz 与 /api/v1/status 的实时探针与隔离状态。
            </DialogDescription>
          </div>
          <DialogClose as-child>
            <button
              type="button"
              class="solen-btn solen-btn-outline h-8 w-8 shrink-0 p-0"
              aria-label="关闭详情抽屉"
              data-testid="drawer-close-btn"
            >
              <X :size="16" />
            </button>
          </DialogClose>
        </div>

        <div tabindex="0" role="region" aria-label="运行详情" class="flex-1 space-y-5 overflow-y-auto px-6 py-5">
          <section aria-labelledby="drawer-probes-heading">
            <h3 id="drawer-probes-heading" class="mb-2.5 text-sm font-semibold">
              探针与版本
            </h3>
            <dl class="solen-subtle-bordered grid grid-cols-1 gap-2 rounded-2xl p-3.5 sm:grid-cols-2">
              <div>
                <dt class="solen-text-muted text-xs">服务标识</dt>
                <dd class="font-mono-num mt-0.5 text-xs font-medium">
                  {{ status?.service ?? health?.service ?? 'solend' }} · v{{ status?.version ?? health?.version ?? '—' }}
                </dd>
              </div>
              <div>
                <dt class="solen-text-muted text-xs">就绪状态 (/readyz)</dt>
                <dd
                  class="mt-0.5 text-xs font-medium"
                  :class="(ready?.status === 'ready' || status?.ready) ? 'solen-text-ok' : 'solen-text-warn'"
                >
                  {{ ready?.status === 'not_ready' ? '未就绪 (503 not_ready)' : '已就绪' }}
                </dd>
              </div>
              <div>
                <dt class="solen-text-muted text-xs">存活探针时间</dt>
                <dd class="font-mono-num mt-0.5 text-xs">
                  {{ formatUnix(health?.timestamp_unix) }}
                </dd>
              </div>
              <div>
                <dt class="solen-text-muted text-xs">定时提醒能力</dt>
                <dd class="mt-0.5 text-xs font-medium">
                  <template v-if="status?.runtime.reminders_enabled">
                    已启用 · 仅脱敏元数据投影
                  </template>
                  <template v-else-if="status?.runtime.reminders_compiled">
                    已编译但未启用
                  </template>
                  <template v-else>
                    未编译（501）
                  </template>
                </dd>
              </div>
            </dl>
          </section>

          <section aria-labelledby="drawer-components-heading">
            <h3 id="drawer-components-heading" class="mb-2.5 text-sm font-semibold">
              子系统就绪探针 ({{ componentRows.length }})
            </h3>
            <div v-if="componentRows.length === 0" class="solen-subtle solen-text-muted rounded-2xl px-4 py-3 text-xs">
              当前实例未注册额外子系统探针。
            </div>
            <ul v-else class="space-y-2">
              <li
                v-for="[name, isOk] in componentRows"
                :key="name"
                class="solen-subtle-bordered flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5"
              >
                <span class="font-mono-num break-anywhere text-xs font-medium">{{ name }}</span>
                <span
                  class="solen-pill shrink-0 px-2.5 py-0.5"
                  :class="isOk ? 'solen-pill-ok' : 'solen-pill-warn'"
                >
                  <span
                    class="h-1.5 w-1.5 rounded-full"
                    :class="isOk ? 'solen-dot-ok' : 'solen-dot-warn'"
                  />
                  {{ isOk ? '正常' : '未就绪' }}
                </span>
              </li>
            </ul>
          </section>

          <section aria-labelledby="drawer-bp-heading">
            <h3 id="drawer-bp-heading" class="mb-2.5 text-sm font-semibold">
              队列背压明细
            </h3>
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div class="solen-subtle-bordered rounded-xl px-3.5 py-3">
                <div class="solen-text-muted text-xs">丢弃的对话轮次 (dropped_turns)</div>
                <div class="font-mono-num mt-1 text-lg font-bold">
                  {{ status?.runtime.backpressure.dropped_turns ?? 0 }}
                </div>
              </div>
              <div class="solen-subtle-bordered rounded-xl px-3.5 py-3">
                <div class="solen-text-muted text-xs">队列满载次数 (mailbox_full)</div>
                <div class="font-mono-num mt-1 text-lg font-bold">
                  {{ status?.runtime.backpressure.mailbox_full ?? 0 }}
                </div>
              </div>
            </div>
            <p class="solen-text-muted mt-2 text-xs">
              说明：mailbox_full 已包含丢弃与低优先级淘汰事件，两项分列展示且绝不相加。
            </p>
          </section>

          <section aria-labelledby="drawer-channels-heading">
            <h3 id="drawer-channels-heading" class="mb-2.5 text-sm font-semibold">
              已接入通道（三通道互相隔离）
            </h3>
            <div class="solen-banner-official solen-text-official mb-2.5 flex items-start gap-2 rounded-xl px-3.5 py-2.5 text-xs">
              <ShieldCheck :size="15" class="mt-0.5 shrink-0" />
              <span>OneBot、飞书与 QQ 官方彼此独立隔离；QQ 官方通道禁主动插话、禁跨通道读取记忆与提醒。</span>
            </div>
            <div v-if="channelRows.length === 0" class="solen-subtle solen-text-muted rounded-xl px-3.5 py-2.5 text-xs">
              当前仅启用本地运行态，尚未接入外部消息通道。
            </div>
            <ul v-else class="space-y-2">
              <li
                v-for="(ch, idx) in channelRows"
                :key="`${ch.kind}-${idx}`"
                class="solen-subtle-bordered flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5"
              >
                <span class="break-anywhere text-xs font-medium">{{ ch.label }}</span>
                <span
                  class="solen-pill shrink-0 px-2.5 py-0.5"
                  :class="ch.kind === 'qq_official' ? 'solen-pill-official' : 'solen-pill-sky'"
                >
                  {{ channelDisplayLabel(ch.kind) }}
                </span>
              </li>
            </ul>
          </section>

          <section aria-labelledby="drawer-providers-heading">
            <h3 id="drawer-providers-heading" class="mb-2.5 text-sm font-semibold">
              模型提供者 ({{ providerRows.length }})
            </h3>
            <div v-if="providerRows.length === 0" class="solen-subtle solen-text-muted rounded-xl px-3.5 py-2.5 text-xs">
              当前未配置外部模型提供者。
            </div>
            <ul v-else class="space-y-2">
              <li
                v-for="p in providerRows"
                :key="p.id"
                class="solen-subtle-bordered flex items-center justify-between gap-3 rounded-xl px-3.5 py-2.5"
              >
                <div class="min-w-0">
                  <div class="break-anywhere text-xs font-semibold">{{ p.id }}</div>
                  <div class="font-mono-num solen-text-muted break-anywhere text-xs">
                    {{ p.default_model }}
                  </div>
                </div>
                <span
                  class="solen-pill shrink-0 px-2.5 py-0.5"
                  :class="p.circuit_state === 'closed'
                    ? 'solen-pill-ok'
                    : p.circuit_state === 'open'
                      ? 'solen-pill-danger'
                      : 'solen-pill-warn'"
                >
                  {{ circuitStateLabel(p.circuit_state) }}
                </span>
              </li>
            </ul>
          </section>
        </div>

        <div class="solen-divider-top flex flex-wrap items-center justify-between gap-2 px-6 py-4">
          <button
            type="button"
            class="solen-btn solen-btn-outline h-9 px-3.5"
            :disabled="exporting"
            @click="emit('export-openapi')"
          >
            <Download :size="15" />
            <span>{{ exporting ? '正在导出…' : '导出接口文档' }}</span>
          </button>
          <DialogClose as-child>
            <button type="button" class="solen-btn solen-btn-primary h-9 px-4">
              完成
            </button>
          </DialogClose>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
