<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import { Moon, Sun } from 'lucide-vue-next';
import { onSessionLock } from '../api/auth-session';
import { fetchHealthz, unlockWithToken } from '../api/client';
import {
  SolenApiError,
  type HealthResponse,
  type StatusResponse,
} from '../api/types';
import { useTheme } from '../state/theme';
import SolenMark from '../components/SolenMark.vue';

defineProps<{
  lockNotice: string | null;
}>();

const emit = defineEmits<{
  (e: 'unlocked', status: StatusResponse): void;
}>();

const { resolvedTheme, toggleLightDark } = useTheme();

const tokenInput = ref<HTMLInputElement>();
const submitting = ref(false);
const errorMessage = ref<string | null>(null);
const health = ref<HealthResponse | null>(null);
const healthFailed = ref(false);

function clearDraft(): void {
  if (tokenInput.value) tokenInput.value.value = '';
}

const unsubscribe = onSessionLock(clearDraft);
onMounted(async () => {
  window.addEventListener('pageshow', clearDraft);
  try {
    health.value = await fetchHealthz();
    healthFailed.value = false;
  } catch {
    healthFailed.value = true;
  }
});

onBeforeUnmount(() => {
  window.removeEventListener('pageshow', clearDraft);
  unsubscribe();
  clearDraft();
});

async function handleSubmit(): Promise<void> {
  if (submitting.value) {
    return;
  }
  const candidate = tokenInput.value?.value ?? '';
  clearDraft();
  errorMessage.value = null;

  if (!candidate.trim()) {
    errorMessage.value = '请输入控制面访问令牌。';
    return;
  }

  submitting.value = true;
  try {
    await unlockWithToken(candidate, status => emit('unlocked', status));
  } catch (err) {
    if (err instanceof SolenApiError) {
      errorMessage.value = err.message;
    } else {
      errorMessage.value = '验证失败，请确认同源控制面服务可用。';
    }
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <div class="solen-chrome flex min-h-screen w-full flex-col items-center justify-center px-4 py-8">
    <div class="mb-4 flex w-full max-w-[420px] justify-end">
      <button
        type="button"
        class="solen-btn solen-btn-outline h-8 px-3 text-xs"
        :aria-label="resolvedTheme === 'dark' ? '切换为浅色模式' : '切换为深色模式'"
        data-testid="unlock-theme-toggle"
        @click="toggleLightDark"
      >
        <Sun v-if="resolvedTheme === 'dark'" :size="14" />
        <Moon v-else :size="14" />
        <span>{{ resolvedTheme === 'dark' ? '浅色模式' : '深色模式' }}</span>
      </button>
    </div>

    <main class="solen-surface w-full max-w-[420px] rounded-[20px] p-6 sm:p-7">
      <div class="flex items-start justify-between gap-3">
        <div class="flex items-center gap-3">
          <SolenMark size="lg" />
          <div>
            <h1 class="text-lg font-bold leading-snug tracking-tight">解锁控制台</h1>
            <p class="font-mono-num solen-text-muted text-xs">
              Solen 枢联 · {{ health ? `v${health.version}` : '本地实例' }}
            </p>
          </div>
        </div>

        <span
          class="solen-pill shrink-0 px-2.5 py-1"
          :class="healthFailed ? 'solen-pill-warn' : 'solen-pill-ok'"
        >
          <span
            class="h-1.5 w-1.5 rounded-full"
            :class="healthFailed ? 'solen-dot-warn' : 'solen-dot-ok'"
          />
          {{ healthFailed ? '未连通' : '本地' }}
        </span>
      </div>

      <p class="solen-text-muted mt-4 text-xs leading-relaxed">
        访问令牌仅驻留内存，经 /ui/ 同源提交。
      </p>

      <div
        v-if="lockNotice && !errorMessage"
        role="status"
        aria-live="polite"
        class="solen-banner-warn mt-3 rounded-xl px-3.5 py-2.5 text-xs"
        data-testid="unlock-notice"
      >
        {{ lockNotice }}
      </div>

      <div
        v-if="errorMessage"
        role="alert"
        aria-live="polite"
        class="solen-banner-danger mt-3 rounded-xl px-3.5 py-2.5 text-xs"
        data-testid="unlock-error"
      >
        {{ errorMessage }}
      </div>

      <form class="mt-4 space-y-3.5" @submit.prevent="handleSubmit">
        <div>
          <label for="solen-control-token" class="mb-1.5 block text-xs font-medium">
            控制面访问令牌
          </label>
          <input
            id="solen-control-token"
            ref="tokenInput"
            type="password"
            name="control-token"
            autocomplete="new-password"
            spellcheck="false"
            autocapitalize="off"
            placeholder="输入 Bearer 访问令牌"
            class="solen-input h-10 w-full px-3.5 text-sm"
            :disabled="submitting"
            data-testid="token-input"
          />
        </div>

        <button
          type="submit"
          class="solen-btn solen-btn-primary h-10 w-full"
          :disabled="submitting"
          data-testid="unlock-submit-btn"
        >
          {{ submitting ? '正在验证…' : '解锁' }}
        </button>
      </form>

      <p class="solen-text-muted mt-4 text-xs leading-relaxed">
        刷新、锁屏或 401 失效后自动清空并重验。
      </p>
    </main>
  </div>
</template>
