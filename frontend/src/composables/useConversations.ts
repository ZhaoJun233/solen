import { computed, readonly, ref, shallowRef } from 'vue';
import { onSessionLock } from '../api/auth-session';
import {
  clearConversationContext,
  fetchConversationDetail,
  fetchConversations,
  patchConversation,
  type ConversationChannelFilter,
} from '../api/client';
import {
  SolenApiError,
  type ConversationCursor,
  type ConversationDetailResponse,
  type ConversationPatchRequest,
  type ConversationRecord,
} from '../api/types';

export type MutedFilter = 'all' | 'muted' | 'active';

export function createConversationsStore(options?: { limit?: number }) {
  const pageLimit = ref(options?.limit ?? 50);

  const channelFilter = ref<ConversationChannelFilter>('all');
  const mutedFilter = ref<MutedFilter>('all');
  const items = shallowRef<ConversationRecord[]>([]);
  const nextCursor = shallowRef<ConversationCursor | null>(null);
  const cursorStack = shallowRef<(ConversationCursor | null)[]>([null]);

  const listLoading = ref(false);
  const listError = ref<string | null>(null);

  const selectedKey = ref<string | null>(null);
  const detail = shallowRef<ConversationDetailResponse | null>(null);
  const detailLoading = ref(false);
  const detailError = ref<string | null>(null);

  const saving = ref(false);
  const clearing = ref(false);

  let listGeneration = 0;
  let listController: AbortController | null = null;
  let detailGeneration = 0;
  let detailController: AbortController | null = null;

  const currentPageIndex = computed(() => Math.max(0, cursorStack.value.length - 1));
  const hasPrevPage = computed(() => cursorStack.value.length > 1);
  const hasNextPage = computed(() => nextCursor.value !== null);

  function abortList(): void {
    if (listController) {
      listController.abort();
      listController = null;
    }
  }

  function abortDetail(): void {
    if (detailController) {
      detailController.abort();
      detailController = null;
    }
  }

  function mutedParam(): boolean | undefined {
    if (mutedFilter.value === 'muted') return true;
    if (mutedFilter.value === 'active') return false;
    return undefined;
  }

  async function loadPage(cursor: ConversationCursor | null): Promise<void> {
    abortList();
    abortDetail();
    detailGeneration++;
    selectedKey.value = null;
    detail.value = null;
    detailLoading.value = false;
    detailError.value = null;
    items.value = [];
    nextCursor.value = null;
    const gen = ++listGeneration;
    const controller = new AbortController();
    listController = controller;
    listLoading.value = true;
    listError.value = null;

    try {
      const response = await fetchConversations({
        channel: channelFilter.value,
        muted: mutedParam(),
        limit: pageLimit.value,
        cursor,
        signal: controller.signal,
      });

      if (gen !== listGeneration) {
        return;
      }

      items.value = response.items;
      nextCursor.value = response.next_cursor;

      const first = response.items[0];
      if (first) await selectConversation(first.conversation_key);
    } catch (err) {
      if (gen !== listGeneration) {
        return;
      }
      listError.value = err instanceof SolenApiError ? err.message : '加载对话列表失败，请稍后重试。';
    } finally {
      if (gen === listGeneration) {
        listLoading.value = false;
        listController = null;
      }
    }
  }

  /**
   * Switches active conversation with a monotonic generation guard + AbortController
   * so out-of-order responses from slower requests never overwrite the active selection (M2).
   */
  async function selectConversation(key: string): Promise<void> {
    abortDetail();
    const gen = ++detailGeneration;
    const controller = new AbortController();
    detailController = controller;

    detail.value = null;
    selectedKey.value = key;
    detailLoading.value = true;
    detailError.value = null;

    try {
      const result = await fetchConversationDetail(key, controller.signal);
      if (gen !== detailGeneration || selectedKey.value !== key) {
        return;
      }
      detail.value = result;
    } catch (err) {
      if (gen !== detailGeneration || selectedKey.value !== key) {
        return;
      }
      detailError.value = err instanceof SolenApiError ? err.message : '加载对话详情失败。';
    } finally {
      if (gen === detailGeneration) {
        detailLoading.value = false;
        detailController = null;
      }
    }
  }

  async function setChannelFilter(next: ConversationChannelFilter): Promise<void> {
    if (channelFilter.value === next && cursorStack.value.length === 1) {
      return;
    }
    channelFilter.value = next;
    cursorStack.value = [null];
    nextCursor.value = null;
    await loadPage(null);
  }

  async function setMutedFilter(next: MutedFilter): Promise<void> {
    if (mutedFilter.value === next && cursorStack.value.length === 1) {
      return;
    }
    mutedFilter.value = next;
    cursorStack.value = [null];
    nextCursor.value = null;
    await loadPage(null);
  }

  async function setLimit(limit: number): Promise<void> {
    pageLimit.value = limit;
    cursorStack.value = [null];
    await loadPage(null);
  }

  async function refreshCurrentPage(): Promise<void> {
    await loadPage(cursorStack.value.at(-1) ?? null);
  }

  async function goNextPage(): Promise<void> {
    if (!nextCursor.value || listLoading.value) {
      return;
    }
    const targetCursor = nextCursor.value;
    cursorStack.value = [...cursorStack.value, targetCursor];
    await loadPage(targetCursor);
  }

  async function goPrevPage(): Promise<void> {
    if (cursorStack.value.length <= 1 || listLoading.value) {
      return;
    }
    const nextStack = cursorStack.value.slice(0, -1);
    cursorStack.value = nextStack;
    const targetCursor = nextStack[nextStack.length - 1] ?? null;
    await loadPage(targetCursor);
  }

  /**
   * Submits `PATCH /api/v1/conversations/{key}` while confirming the selected target still matches,
   * then syncs both the list row and active detail while preserving existing `summary` metadata (M2).
   */
  async function savePatch(
    targetKey: string,
    patch: ConversationPatchRequest,
  ): Promise<ConversationRecord> {
    if (selectedKey.value !== targetKey || detail.value?.conversation_key !== targetKey || saving.value || clearing.value) {
      throw new SolenApiError({
        status: 409,
        code: 'selection_changed',
        kind: 'cancelled',
        message: '当前对话已切换或正在提交，请稍后重试。',
      });
    }
    saving.value = true;
    try {
      const generation = detailGeneration;
      const updated = await patchConversation(targetKey, patch);
      if (generation !== detailGeneration) return updated;
      items.value = items.value.map((row) =>
        row.conversation_key === targetKey ? updated : row,
      );
      if (mutedParam() !== undefined && updated.muted !== mutedParam()) {
        await refreshCurrentPage();
      } else if (selectedKey.value === targetKey && detail.value?.conversation_key === targetKey) {
        detail.value = {
          ...updated,
          summary: detail.value.summary,
        };
      }
      return updated;
    } finally {
      saving.value = false;
    }
  }

  async function clearSummary(targetKey: string): Promise<void> {
    if (selectedKey.value !== targetKey) {
      throw new SolenApiError({
        status: 409,
        code: 'selection_changed',
        kind: 'cancelled',
        message: '当前选中对话已切换，已中止清除摘要。',
      });
    }
    clearing.value = true;
    try {
      await clearConversationContext(targetKey);
      if (selectedKey.value === targetKey) {
        await selectConversation(targetKey);
      }
    } finally {
      clearing.value = false;
    }
  }

  function resetAll(): void {
    abortList();
    abortDetail();
    listGeneration += 1;
    detailGeneration += 1;
    items.value = [];
    nextCursor.value = null;
    cursorStack.value = [null];
    selectedKey.value = null;
    detail.value = null;
    listError.value = null;
    detailError.value = null;
    listLoading.value = false;
    detailLoading.value = false;
  }

  const unsubscribeLock = onSessionLock(() => {
    resetAll();
  });

  function dispose(): void {
    resetAll();
    unsubscribeLock();
  }

  return {
    pageLimit: readonly(pageLimit),
    setLimit,
    channelFilter: readonly(channelFilter),
    mutedFilter: readonly(mutedFilter),
    items,
    nextCursor,
    currentPageIndex,
    hasPrevPage,
    hasNextPage,
    listLoading: readonly(listLoading),
    listError: readonly(listError),
    selectedKey: readonly(selectedKey),
    detail,
    detailLoading: readonly(detailLoading),
    detailError: readonly(detailError),
    saving: readonly(saving),
    clearing: readonly(clearing),
    loadPage,
    selectConversation,
    setChannelFilter,
    setMutedFilter,
    refreshCurrentPage,
    goNextPage,
    goPrevPage,
    savePatch,
    clearSummary,
    dispose,
  };
}
