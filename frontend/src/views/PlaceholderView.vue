<script setup lang="ts">
import { ArrowLeft } from 'lucide-vue-next';
import { getNavItem } from '../router/hash-router';
import type { RouteId } from '../api/types';

const props = defineProps<{
  route: RouteId;
}>();

const emit = defineEmits<{
  (e: 'back-overview'): void;
}>();

const item = getNavItem(props.route);

const batchHint: Record<Exclude<RouteId, 'overview'>, string> = {
  topology: '将在 Batch F2 交付：三通道静态只读拓扑（OneBot / 飞书 / QQ 官方）与模型服务四态熔断视图。',
  conversations: '将在 Batch F2 交付：按通道筛选的脱敏会话列表、独立节奏治理与清除滚动摘要确认流。',
  'access-rules': '将在 Batch F3 交付：已配置权限规则治理、复合键锁定编辑与官方通道只读/可移除护栏。',
  tools: '将在 Batch F3 交付：MCP 热重载（409/429 护栏）、官方通道已有工具只读移除与脱敏提醒元数据投影。',
  vault: '将在 Batch F3 交付：只写密钥库（发出即清空）与外部脱敏日志排查指引。',
};
</script>

<template>
  <section class="space-y-5" :data-testid="`placeholder-${route}`">
    <div>
      <h1 class="text-[22px] font-bold leading-tight tracking-tight">{{ item.label }}</h1>
      <p class="solen-text-muted mt-1 text-xs">
        {{ item.description }}
      </p>
    </div>

    <div class="solen-subtle-bordered rounded-[20px] p-6">
      <p class="text-sm font-medium">
        {{ route !== 'overview' ? batchHint[route] : '' }}
      </p>
      <p class="solen-text-muted mt-2 text-xs leading-relaxed">
        当前为 Batch F1 最小纵切片基线，所有通道均保持 OneBot、飞书与 QQ 官方独立隔离，不提供长期记忆正文浏览。
      </p>
      <div class="mt-4">
        <button
          type="button"
          class="solen-btn solen-btn-secondary h-9 px-3.5 text-xs"
          @click="emit('back-overview')"
        >
          <ArrowLeft :size="14" />
          <span>返回运行总览</span>
        </button>
      </div>
    </div>
  </section>
</template>
