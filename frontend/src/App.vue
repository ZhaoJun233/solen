<script setup lang="ts">
import { defineAsyncComponent, onBeforeUnmount } from 'vue';
import { useAuthSession } from './api/auth-session';
import type { StatusResponse } from './api/types';
import { createStatusPoller } from './composables/useStatusPoller';
import { useHashRouter } from './router/hash-router';
import AppShell from './components/AppShell.vue';
import ConversationsView from './views/ConversationsView.vue';
import TopologyView from './views/TopologyView.vue';
import OverviewView from './views/OverviewView.vue';
import UnlockView from './views/UnlockView.vue';

const AccessRulesView = defineAsyncComponent(() => import('./views/AccessRulesView.vue'));
const ToolsView = defineAsyncComponent(() => import('./views/ToolsView.vue'));
const VaultView = defineAsyncComponent(() => import('./views/VaultView.vue'));

const { unlocked, lockNotice, lockSession } = useAuthSession();
const { currentRoute, navigateTo } = useHashRouter();
const poller = createStatusPoller();

function handleUnlocked(initialStatus: StatusResponse): void {
  poller.seedStatus(initialStatus);
  poller.start();
}

function handleLock(): void {
  lockSession('已手动锁定控制台并清空内存访问令牌。');
}

onBeforeUnmount(() => {
  poller.dispose();
});
</script>

<template>
  <UnlockView
    v-if="!unlocked"
    :lock-notice="lockNotice"
    @unlocked="handleUnlocked"
  />
  <AppShell
    v-else
    :current-route="currentRoute"
    :status="poller.status.value"
    @navigate="navigateTo"
    @lock="handleLock"
  >
    <OverviewView
      v-if="currentRoute === 'overview'"
      :status="poller.status.value"
      :ready="poller.ready.value"
      :health="poller.health.value"
      :loading="poller.loading.value"
      :error="poller.error.value"
      :last-success-at="poller.lastSuccessAt.value"
      @refresh="poller.refresh"
    />
    <TopologyView
      v-else-if="currentRoute === 'topology'"
      :status="poller.status.value"
      :ready="poller.ready.value"
      :loading="poller.loading.value"
      :error="poller.error.value"
      @refresh="poller.refresh"
    />
    <ConversationsView v-else-if="currentRoute === 'conversations'" />
    <AccessRulesView v-else-if="currentRoute === 'access-rules'" />
    <ToolsView v-else-if="currentRoute === 'tools'" />
    <VaultView v-else-if="currentRoute === 'vault'" />
  </AppShell>
</template>
