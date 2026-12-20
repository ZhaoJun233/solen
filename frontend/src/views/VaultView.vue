<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue';
import { onSessionLock } from '../api/auth-session';
import { deleteSecret, messageOf, putSecret, secretNames } from '../api/governance';
import DangerConfirm from '../components/DangerConfirm.vue';

const names = ref<string[]>([]);
const name = ref('');
const editing = ref(false);
const nameInput = ref<HTMLInputElement>();
const secret = ref<HTMLInputElement>();
const busy = ref(false);
const notice = ref('');
const error = ref('');
const listError = ref('');
const restart = ref(false);

// Keep plaintext out of reactive state, including Vue devtools snapshots.
function clear() {
  if (secret.value) secret.value.value = '';
}
const unsubscribe = onSessionLock(clear);
onBeforeUnmount(() => { clear(); unsubscribe(); });
function select(key?: string) {
  clear();
  editing.value = key !== undefined;
  name.value = key ?? '';
  error.value = notice.value = '';
  void nextTick(() => (editing.value ? secret : nameInput).value?.focus());
}
// Password controls silently strip newlines before firing input.
function rejectMultiline(event: Event, text?: string) {
  if (text && /[\r\n]/.test(text)) {
    event.preventDefault();
    clear();
    error.value = '密钥不能包含换行符，请重新输入。';
  }
}
async function list() {
  busy.value = true;
  listError.value = '';
  try { names.value = await secretNames(); }
  catch (e) { names.value = []; listError.value = messageOf(e); }
  finally { busy.value = false; }
}
onMounted(list);

async function write(remove?: string) {
  if (busy.value) return;
  busy.value = true;
  error.value = notice.value = '';
  try {
    if (remove !== undefined) {
      clear();
      await deleteSecret(remove);
      notice.value = '密钥已删除';
    } else {
      const request = putSecret(name.value, secret.value?.value ?? '');
      clear();
      if (await request) restart.value = true;
      notice.value = '密钥已保存，生效时间取决于使用该密钥的服务。';
    }
    editing.value = false;
    name.value = '';
    await list();
  } catch (e) {
    error.value = messageOf(e);
  } finally {
    clear();
    busy.value = false;
  }
}
</script>

<template>
  <section class="break-anywhere space-y-4 text-xs leading-relaxed" data-testid="vault-view">
    <header class="flex flex-wrap items-center justify-between gap-3">
      <div><h1 class="text-[22px] font-bold leading-tight">密钥与诊断</h1>
        <p class="solen-text-muted mt-1">添加或更新密钥，查看服务排查方法。</p></div>
      <button class="solen-btn solen-btn-secondary p-3" :disabled="busy" @click="select()">新增密钥</button>
    </header>
    <div class="grid items-start gap-4 min-[960px]:grid-cols-[1.4fr_1fr]">
      <section class="solen-card min-w-0 space-y-3 rounded-[20px] p-4">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 class="text-base font-bold">库内密钥（{{ names.length }}）</h2><span class="solen-pill solen-pill-warn px-2 py-1">只显示名称</span>
        </div>
        <p class="solen-text-muted">列表不含环境变量。删除保护由服务端判断。</p>
        <p v-if="listError" role="alert">{{ listError }} <button class="solen-btn solen-btn-outline p-2" @click="list">重试</button></p>
        <p v-else-if="busy" role="status">正在同步密钥库…</p>
        <p v-else-if="!names.length" class="solen-subtle rounded-xl p-4">密钥库为空</p>
        <div v-for="key in names" :key="key" class="solen-subtle flex flex-wrap items-center justify-between gap-2 rounded-xl p-3">
          <strong class="text-sm">{{ key }}</strong>
          <div class="flex flex-wrap gap-2">
            <button class="solen-btn solen-btn-secondary p-2.5" :disabled="busy" @click="select(key)">更新</button>
            <DangerConfirm action="删除密钥" :disabled="busy" :description="`删除 ${key} 后无法恢复，依赖它的服务可能无法启动。`" @confirm="write(key)" />
          </div>
        </div>
      </section>
      <div class="min-w-0 space-y-4">
        <form class="solen-card space-y-3 rounded-[20px] p-4" autocomplete="off" @submit.prevent="write()">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-base font-bold">{{ editing ? '更新密钥' : '新增密钥' }}</h2><span class="solen-pill solen-pill-sky px-2 py-1">只写</span>
          </div>
          <label class="block">密钥名称<input ref="nameInput" v-model="name" class="solen-input mt-1 w-full p-2.5" :readonly="editing" :disabled="busy" /></label>
          <label class="block">新密钥<input ref="secret" class="solen-input mt-1 w-full p-2.5" type="password" autocomplete="new-password" spellcheck="false" :disabled="busy"
            @paste="rejectMultiline($event, $event.clipboardData?.getData('text/plain'))" @drop="rejectMultiline($event, $event.dataTransfer?.getData('text/plain'))"
            @beforeinput="rejectMultiline($event, ($event as InputEvent).data ?? undefined)" /></label>
          <p class="solen-text-muted">仅接受单行密钥。提交后立即清空，失败时需重新输入。</p>
          <p v-if="!editing && names.includes(name)" class="solen-text-warn">同名密钥已存在，保存将覆盖原值。</p>
          <p v-if="error" role="alert" class="solen-text-danger">{{ error }}</p>
          <p v-if="notice" role="status" class="solen-text-ok">{{ notice }}</p>
          <p v-if="restart" class="solen-banner-warn rounded-xl p-3" role="status">请在服务端重启。重启前旧令牌继续有效，当前登录态不会自动替换。</p>
          <div class="flex flex-wrap justify-end gap-2">
            <button type="button" class="solen-btn solen-btn-outline p-3" :disabled="busy" @click="select()">取消</button>
            <button class="solen-btn solen-btn-primary p-3" :disabled="busy">保存密钥</button>
          </div>
        </form>
        <section class="space-y-3 rounded-[20px] bg-[#1b2027] p-4 text-[#e8eaed]">
          <h2 class="text-base font-bold">外部日志排查</h2>
          <p>控制台不读取日志正文。请按故障发生时间，在部署环境中查找错误码。</p>
          <p><strong class="text-sky-300">宿主机</strong>　查看服务管理器或已配置的日志输出。</p>
          <p><strong class="text-sky-300">容器</strong>　检查容器标准错误输出和日志采集器。</p>
          <p><strong class="text-amber-300">脱敏检查</strong>　分享前移除令牌、请求头、原始路径、查询参数、标识和消息内容。</p>
        </section>
      </div>
    </div>
  </section>
</template>
