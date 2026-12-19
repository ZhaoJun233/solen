import { readonly, ref } from 'vue';
import type { RouteId } from '../api/types';

export interface NavItem {
  id: RouteId;
  hash: string;
  label: string;
  shortLabel: string;
  description: string;
}

export interface NavGroup {
  id: 'core' | 'manage' | 'extend';
  label: string;
  items: readonly NavItem[];
}

// Exactly 3 groups, 6 items. Long-term memory navigation is intentionally absent (O2).
export const NAV_GROUPS: readonly NavGroup[] = [
  {
    id: 'core',
    label: '基础功能',
    items: [
      {
        id: 'overview',
        hash: '#/overview',
        label: '运行总览',
        shortLabel: '总览',
        description: '查看机器人、模型和消息队列的状态。',
      },
      {
        id: 'topology',
        hash: '#/topology',
        label: '机器人与模型',
        shortLabel: '机器人与模型',
        description: '按 OneBot、飞书、QQ 官方三通道查看静态只读拓扑与模型服务熔断状态。',
      },
    ],
  },
  {
    id: 'manage',
    label: '管理',
    items: [
      {
        id: 'conversations',
        hash: '#/conversations',
        label: '对话管理',
        shortLabel: '对话管理',
        description: '按通道筛选脱敏会话、调整独立节奏与静音状态，或清除滚动摘要。',
      },
      {
        id: 'access-rules',
        hash: '#/access-rules',
        label: '权限管理',
        shortLabel: '权限管理',
        description: '查看与维护已配置的访问规则，遵循三通道互相隔离与官方通道护栏。',
      },
    ],
  },
  {
    id: 'extend',
    label: '扩展功能',
    items: [
      {
        id: 'tools',
        hash: '#/tools',
        label: '工具与提醒',
        shortLabel: '工具与提醒',
        description: '触发 MCP 热重载、查看官方通道已有只读工具以及脱敏提醒元数据。',
      },
      {
        id: 'vault',
        hash: '#/vault',
        label: '密钥与诊断',
        shortLabel: '密钥与诊断',
        description: '只写密钥轮换与外部脱敏日志排查指引。',
      },
    ],
  },
] as const;

const VALID_ROUTE_IDS = new Set<RouteId>([
  'overview',
  'topology',
  'conversations',
  'access-rules',
  'tools',
  'vault',
]);

export function parseHashRoute(rawHash: string): RouteId {
  const cleaned = rawHash.replace(/^#\/?/, '').split(/[?#]/, 1)[0] ?? '';
  if (VALID_ROUTE_IDS.has(cleaned as RouteId)) {
    return cleaned as RouteId;
  }
  return 'overview';
}

const currentRoute = ref<RouteId>(
  typeof window !== 'undefined' ? parseHashRoute(window.location.hash) : 'overview',
);

export function navigateTo(route: RouteId): void {
  if (!VALID_ROUTE_IDS.has(route)) {
    return;
  }
  currentRoute.value = route;
  if (typeof window !== 'undefined') {
    const targetHash = `#/${route}`;
    if (window.location.hash !== targetHash) {
      window.location.hash = targetHash;
    }
  }
}

export function getNavItem(route: RouteId): NavItem {
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (item.id === route) {
        return item;
      }
    }
  }
  return NAV_GROUPS[0]!.items[0]!;
}

if (typeof window !== 'undefined') {
  window.addEventListener('hashchange', () => {
    const parsed = parseHashRoute(window.location.hash);
    currentRoute.value = parsed;
  });
}

export function useHashRouter() {
  return {
    currentRoute: readonly(currentRoute),
    navigateTo,
    getNavItem,
    groups: NAV_GROUPS,
  };
}
