<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue';
import {
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
} from 'reka-ui';
import {
  Bot,
  ChevronDown,
  KeyRound,
  LayoutGrid,
  Lock,
  Menu,
  MessageSquare,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  Sun,
  Wrench,
  X,
} from 'lucide-vue-next';
import { NAV_GROUPS, getNavItem } from '../router/hash-router';
import { useTheme } from '../state/theme';
import type { RouteId, StatusResponse } from '../api/types';
import SolenMark from './SolenMark.vue';

const props = defineProps<{
  currentRoute: RouteId;
  status: StatusResponse | null;
}>();

const emit = defineEmits<{
  (e: 'navigate', route: RouteId): void;
  (e: 'lock'): void;
}>();

const { resolvedTheme, toggleLightDark } = useTheme();

const viewportWidth = ref(typeof window !== 'undefined' ? window.innerWidth : 1440);
const userCollapsedOverride = ref<boolean | null>(null);
const mobileMenuOpen = ref(false);
const collapsedGroups = ref<Record<string, boolean>>({});

function onResize(): void {
  viewportWidth.value = window.innerWidth;
}

onMounted(() => {
  window.addEventListener('resize', onResize);
});

onBeforeUnmount(() => {
  window.removeEventListener('resize', onResize);
});

const isMobile = computed(() => viewportWidth.value < 960);
const isSidebarCollapsed = computed(() => {
  if (userCollapsedOverride.value !== null) {
    return userCollapsedOverride.value;
  }
  return viewportWidth.value >= 960 && viewportWidth.value < 1200;
});

function toggleSidebarCollapse(): void {
  userCollapsedOverride.value = !isSidebarCollapsed.value;
}

function toggleGroup(id: string): void {
  collapsedGroups.value = {
    ...collapsedGroups.value,
    [id]: !collapsedGroups.value[id],
  };
}

function selectRoute(route: RouteId): void {
  emit('navigate', route);
  mobileMenuOpen.value = false;
}

const currentNavItem = computed(() => getNavItem(props.currentRoute));
const isReady = computed(() => props.status?.ready ?? true);
const versionLabel = computed(() => (props.status?.version ? `v${props.status.version}` : 'v0.1.0'));

function iconForRoute(id: RouteId) {
  switch (id) {
    case 'overview':
      return LayoutGrid;
    case 'topology':
      return Bot;
    case 'conversations':
      return MessageSquare;
    case 'access-rules':
      return ShieldCheck;
    case 'tools':
      return Wrench;
    case 'vault':
      return KeyRound;
  }
}
</script>

<template>
  <div class="solen-chrome flex min-h-screen w-full">
    <!-- Desktop / Tablet Sidebar -->
    <aside
      v-if="!isMobile"
      aria-label="主导航"
      class="flex shrink-0 flex-col justify-between px-3 py-3 select-none"
      :class="isSidebarCollapsed ? 'solen-sidebar-collapsed' : 'solen-sidebar-expanded'"
    >
      <div class="min-w-0">
        <div
          class="mb-4 flex items-center"
          :class="isSidebarCollapsed ? 'justify-center' : 'justify-between px-1'"
        >
          <div v-if="!isSidebarCollapsed" class="flex min-w-0 items-center gap-2.5">
            <SolenMark size="md" />
            <span class="truncate text-sm font-bold tracking-tight">Solen 枢联</span>
          </div>
          <button
            type="button"
            class="solen-btn solen-btn-ghost h-8 w-8 p-0"
            :aria-label="isSidebarCollapsed ? '展开侧边栏' : '收起侧边栏'"
            :title="isSidebarCollapsed ? '展开侧边栏' : '收起侧边栏'"
            @click="toggleSidebarCollapse"
          >
            <PanelLeftOpen v-if="isSidebarCollapsed" :size="17" />
            <PanelLeftClose v-else :size="17" />
          </button>
        </div>

        <nav aria-label="控制台功能导航" class="space-y-4">
          <div v-for="group in NAV_GROUPS" :key="group.id">
            <button
              v-if="!isSidebarCollapsed"
              type="button"
              class="solen-text-muted mb-1 flex w-full items-center justify-between px-2 py-1 text-xs font-medium"
              :aria-expanded="!collapsedGroups[group.id]"
              @click="toggleGroup(group.id)"
            >
              <span>{{ group.label }}</span>
              <ChevronDown
                :size="14"
                :class="collapsedGroups[group.id] ? '-rotate-90' : ''"
              />
            </button>

            <ul v-if="isSidebarCollapsed || !collapsedGroups[group.id]" class="space-y-1">
              <li v-for="item in group.items" :key="item.id">
                <a
                  :href="item.hash"
                  class="flex items-center rounded-xl text-sm font-medium no-underline"
                  :class="[
                    isSidebarCollapsed ? 'mx-auto h-9 w-9 justify-center' : 'gap-2.5 px-3 py-2',
                    currentRoute === item.id ? 'solen-nav-item-active' : 'solen-nav-item',
                  ]"
                  :aria-current="currentRoute === item.id ? 'page' : undefined"
                  :title="isSidebarCollapsed ? item.label : undefined"
                  @click.prevent="selectRoute(item.id)"
                >
                  <component :is="iconForRoute(item.id)" :size="17" class="shrink-0" />
                  <span v-if="!isSidebarCollapsed" class="truncate">{{ item.shortLabel }}</span>
                </a>
              </li>
            </ul>
          </div>
        </nav>
      </div>

      <div v-if="!isSidebarCollapsed" class="mt-4 space-y-2">
        <div class="solen-card flex items-center justify-between rounded-xl px-3 py-2.5 text-xs">
          <span
            class="inline-flex items-center gap-1.5 font-medium"
            :class="isReady ? 'solen-text-ok' : 'solen-text-warn'"
          >
            <span
              class="h-2 w-2 rounded-full"
              :class="isReady ? 'solen-dot-ok' : 'solen-dot-warn'"
            />
            {{ isReady ? '运行正常' : '未就绪' }}
          </span>
          <span class="font-mono-num solen-text-muted">
            {{ versionLabel }}
          </span>
        </div>
        <div class="solen-text-muted flex items-center justify-between px-1 text-xs">
          <span>单机实例</span>
          <span>本地</span>
        </div>
      </div>
    </aside>

    <!-- Main Column -->
    <div class="flex min-w-0 flex-1 flex-col">
      <header
        class="flex h-[42px] shrink-0 items-center justify-between gap-2 px-3 sm:px-4"
        aria-label="顶部状态栏"
      >
        <div class="flex min-w-0 items-center gap-2">
          <button
            v-if="isMobile"
            type="button"
            class="solen-btn solen-btn-ghost h-8 w-8 p-0"
            aria-label="打开导航菜单"
            data-testid="mobile-menu-btn"
            @click="mobileMenuOpen = true"
          >
            <Menu :size="18" />
          </button>
          <SolenMark v-if="isMobile" size="sm" />
          <div class="flex min-w-0 items-center gap-1.5 text-xs">
            <span class="solen-text-muted font-medium">Solen</span>
            <span class="solen-text-muted" aria-hidden="true">/</span>
            <span class="truncate font-semibold">{{ currentNavItem.shortLabel }}</span>
          </div>
        </div>

        <div class="flex shrink-0 items-center gap-2">
          <span
            class="solen-pill hidden px-2.5 py-1 sm:inline-flex"
            :class="isReady ? 'solen-pill-ok' : 'solen-pill-warn'"
          >
            <span
              class="h-1.5 w-1.5 rounded-full"
              :class="isReady ? 'solen-dot-ok' : 'solen-dot-warn'"
            />
            {{ isReady ? '运行正常' : '未就绪' }}
          </span>

          <button
            type="button"
            class="solen-btn solen-btn-outline h-7 px-2.5 text-xs"
            :aria-label="resolvedTheme === 'dark' ? '切换为浅色模式' : '切换为深色模式'"
            data-testid="theme-toggle-btn"
            @click="toggleLightDark"
          >
            <Sun v-if="resolvedTheme === 'dark'" :size="14" />
            <Moon v-else :size="14" />
            <span class="hidden sm:inline">{{ resolvedTheme === 'dark' ? '浅色模式' : '深色模式' }}</span>
          </button>

          <button
            type="button"
            class="solen-btn solen-btn-outline h-7 px-2.5 text-xs"
            data-testid="lock-session-btn"
            @click="emit('lock')"
          >
            <Lock :size="13" />
            <span>锁定</span>
          </button>
        </div>
      </header>

      <main class="solen-surface mx-2 mb-2 flex-1 overflow-x-hidden rounded-[16px] p-4 sm:mx-3 sm:mb-3 sm:p-6">
        <slot />
      </main>
    </div>

    <!-- Mobile Navigation Drawer (Reka UI) -->
    <DialogRoot v-model:open="mobileMenuOpen">
      <DialogPortal>
        <DialogOverlay class="solen-drawer-overlay" />
        <DialogContent class="solen-drawer-content solen-drawer-left">
          <div class="solen-divider-bottom flex items-center justify-between px-4 py-3.5">
            <div class="flex items-center gap-2">
              <SolenMark size="sm" />
              <DialogTitle class="text-sm font-bold">Solen 枢联</DialogTitle>
            </div>
            <DialogDescription class="sr-only">移动端控制台主导航菜单</DialogDescription>
            <DialogClose as-child>
              <button
                type="button"
                class="solen-btn solen-btn-outline h-8 w-8 p-0"
                aria-label="关闭导航菜单"
              >
                <X :size="16" />
              </button>
            </DialogClose>
          </div>
          <nav aria-label="移动端控制台导航" class="flex-1 space-y-4 overflow-y-auto p-4">
            <div v-for="group in NAV_GROUPS" :key="group.id">
              <div class="solen-text-muted mb-1.5 px-2 text-xs font-medium">
                {{ group.label }}
              </div>
              <ul class="space-y-1">
                <li v-for="item in group.items" :key="item.id">
                  <a
                    :href="item.hash"
                    class="flex items-center gap-2.5 rounded-xl px-3 py-2 text-sm font-medium no-underline"
                    :class="currentRoute === item.id ? 'solen-nav-item-active' : 'solen-nav-item'"
                    :aria-current="currentRoute === item.id ? 'page' : undefined"
                    @click.prevent="selectRoute(item.id)"
                  >
                    <component :is="iconForRoute(item.id)" :size="17" class="shrink-0" />
                    <span>{{ item.label }}</span>
                  </a>
                </li>
              </ul>
            </div>
          </nav>
        </DialogContent>
      </DialogPortal>
    </DialogRoot>
  </div>
</template>
