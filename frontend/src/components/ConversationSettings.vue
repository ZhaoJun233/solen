<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { DialogRoot, DialogTrigger, DialogPortal, DialogOverlay, DialogContent, DialogTitle, DialogDescription, DialogClose } from 'reka-ui';
import { channelDisplayLabel, isOfficialConversationKey, SolenApiError, type ConversationDetailResponse,
  type ConversationPatchRequest, type ConversationPacingOverride } from '../api/types';
import { parsePacingJson, mergePacingWholeObject } from '../api/validators';

const props = defineProps<{
  detail: ConversationDetailResponse;
  busy: boolean;
  save: (key: string, patch: ConversationPatchRequest) => Promise<unknown>;
  clear: (key: string) => Promise<void>;
}>();
const fields = [
  ['debounce_ms', '消息合并等待时间（毫秒）', 0, 5000],
  ['debounce_max_messages', '单批合并上限（条）', 1, 32],
  ['interjection_probability', '主动插话概率（%）', 0, 20],
  ['interjection_cooldown_secs', '插话冷却时间（秒）', 30, 4294967295],
] as const;
const official = computed(() => isOfficialConversationKey(props.detail.conversation_key) || props.detail.channel_kind === 'qq_official');
const pacing = computed(() => parsePacingJson(props.detail.pacing_json));
const muted = ref(false);
const model = ref('');
const persona = ref('');
const draft = ref<ConversationPacingOverride>({});
const notice = ref('');
const error = ref('');
const modelError = ref('');
const confirm = ref(false);
function restore() {
  muted.value = props.detail.muted;
  model.value = props.detail.model_override ?? '';
  persona.value = props.detail.persona_id ?? '';
  draft.value = pacing.value.state === 'corrupt' ? {} : { ...pacing.value.value };
  notice.value = error.value = modelError.value = '';
}
watch(() => props.detail, restore, { immediate: true });
const changes = computed(() => {
  const patch: ConversationPatchRequest = {};
  const d = props.detail;
  if (muted.value !== d.muted) patch.muted = muted.value;
  if (model.value !== (d.model_override ?? '')) patch.model_override = model.value || null;
  if (persona.value !== (d.persona_id ?? '')) patch.persona_id = persona.value || null;
  if (pacing.value.state !== 'corrupt') {
    const base = pacing.value.value;
    const edits: Record<string, number | boolean | null> = {};
    for (const [key] of fields) {
      const value = draft.value[key];
      const next = typeof value === 'number' ? value : undefined;
      if (next !== base[key]) edits[key] = next ?? null;
    }
    if (draft.value.interjection_enabled !== base.interjection_enabled) {
      edits.interjection_enabled = draft.value.interjection_enabled ?? null;
    }
    if (Object.keys(edits).length) patch.pacing = mergePacingWholeObject(base, edits);
  }
  return patch;
});
const count = computed(() => Object.keys(changes.value).length);
async function submit(action: 'save' | 'reset' | 'clear') {
  const key = props.detail.conversation_key;
  confirm.value = false;
  notice.value = error.value = modelError.value = '';
  const patch = changes.value;
  try {
    if (action === 'clear') await props.clear(key);
    else await props.save(key, action === 'reset' ? { pacing: null } : patch);
    notice.value = action === 'reset' ? '节奏已重置' : '设置已保存';
  } catch (err) {
    if (action === 'save' && patch.model_override && err instanceof SolenApiError && err.status === 400) {
      if (err.code === 'unknown_model_alias') {
        modelError.value = '找不到可用的模型别名。请输入已配置的别名，或清空以使用全局设置。';
        return;
      }
      if (err.code === 'invalid_request') {
        modelError.value = '设置未保存。请检查模型别名和其他已修改的字段后重试。';
        return;
      }
    }
    error.value = err instanceof SolenApiError ? err.message : '操作失败，请刷新后重试。';
  }
}
</script>

<template>
  <div class="space-y-4" data-testid="conversation-settings">
    <header class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-base font-bold">{{ detail.title_masked }} <span class="solen-pill solen-pill-sky px-2 py-1">{{ channelDisplayLabel(detail.channel_kind) }} · 隔离</span></h2>
      <DialogRoot v-model:open="confirm">
        <DialogTrigger as-child>
          <button class="solen-btn solen-btn-danger-soft p-2" :disabled="busy || !!count">清除滚动摘要</button>
        </DialogTrigger>
        <DialogPortal>
          <DialogOverlay class="solen-drawer-overlay" />
          <DialogContent class="solen-modal-content break-anywhere space-y-4 p-6">
            <DialogTitle class="text-lg font-bold">清除滚动摘要</DialogTitle>
            <DialogDescription class="solen-subtle rounded-xl p-3 text-sm leading-relaxed">
              {{ detail.title_masked }} · 会取消在途摘要生成并清除冷却，不会删除聊天消息或长期记忆，近期历史仍可用于对话。
            </DialogDescription>
            <div class="flex flex-wrap justify-end gap-2 text-sm">
              <DialogClose as-child><button class="solen-btn solen-btn-outline p-3">取消</button></DialogClose>
              <button class="solen-btn solen-btn-danger p-3" @click="submit('clear')">清除滚动摘要</button>
            </div>
          </DialogContent>
        </DialogPortal>
      </DialogRoot>
    </header>
    <div class="grid grid-cols-2 gap-2 sm:grid-cols-3">
      <div class="solen-subtle-bordered col-span-2 rounded-xl p-3 sm:col-span-1">滚动摘要
        <strong class="my-1 block text-sm">{{ detail.summary.present ? '已生成' : '未生成' }}</strong>
        <span v-if="detail.summary.updated_unix !== null" class="solen-text-muted">更新于 {{ new Date(detail.summary.updated_unix * 1000).toLocaleString('zh-CN') }}</span>
      </div>
      <div class="solen-subtle-bordered rounded-xl p-3">摘要覆盖至<strong class="font-mono-num mt-1 block text-sm">{{ detail.summary.covered_until_msg_id === null ? '—' : `#${detail.summary.covered_until_msg_id}` }}</strong></div>
      <div class="solen-subtle-bordered rounded-xl p-3">摘要长度<strong class="mt-1 block text-sm">{{ detail.summary.chars }} 字</strong></div>
    </div>
    <form class="space-y-3" autocomplete="off" @submit.prevent="submit('save')">
      <fieldset :disabled="busy" class="solen-card min-w-0 space-y-2 rounded-2xl p-3">
        <h3 class="text-sm font-bold">对话设置</h3>
        <div class="solen-setting">静音此对话
          <button type="button" role="switch" aria-label="静音此对话" class="solen-switch" :aria-checked="muted" @click="muted = !muted"><span class="solen-switch-thumb" /></button>
        </div>
        <label class="solen-setting">指定对话模型
          <input v-model="model" class="solen-input" placeholder="使用全局设置" @input="modelError = ''"
            :aria-invalid="!!modelError" :aria-describedby="modelError ? 'model-error' : undefined" />
        </label>
        <p v-if="modelError" id="model-error" role="alert" class="solen-text-danger">{{ modelError }}</p>
        <label class="solen-setting">角色设定<input v-model="persona" class="solen-input" placeholder="使用全局设置" /></label>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="text-sm font-bold">回复节奏</h3>
          <button v-if="pacing.state !== 'unset'" type="button" class="solen-btn solen-btn-outline p-2" :disabled="!!count" @click="submit('reset')">重置节奏</button>
        </div>
        <p v-if="pacing.state === 'corrupt'" class="solen-banner-warn rounded-xl p-3" role="alert">{{ pacing.reason }} 请重置节奏后再编辑。</p>
        <template v-else>
          <label v-for="[key, label, min, max] in fields" :key="key" class="solen-setting">{{ label }}
            <input v-model.number="draft[key]" class="solen-input" type="number" :min="min" :max="max" placeholder="使用全局设置" />
          </label>
          <label class="solen-setting">主动插话
            <select v-model="draft.interjection_enabled" class="solen-input" :disabled="official">
              <option :value="undefined">{{ official ? '禁止开启' : '使用全局设置' }}</option>
              <option :value="false">关闭</option><option v-if="!official" :value="true">开启</option>
            </select>
          </label>
        </template>
      </fieldset>
      <p class="solen-banner-official rounded-xl p-3 leading-relaxed">三通道互相隔离。QQ 官方禁止主动插话、跨通道读取记忆与提醒。</p>
      <p role="status" class="solen-text-ok">{{ notice }}</p>
      <p v-if="error" role="alert" class="solen-text-danger">{{ error }}</p>
      <div v-if="count" class="solen-unsaved-bar sticky bottom-1 flex flex-wrap items-center justify-end gap-2 p-2">
        <p class="mr-auto">{{ count }} 项未保存。并发修改可能互相覆盖。</p>
        <button type="button" class="solen-btn solen-btn-outline p-2" :disabled="busy" @click="restore">还原</button>
        <button class="solen-btn solen-btn-primary p-2" :disabled="busy">保存更改</button>
      </div>
    </form>
  </div>
</template>
