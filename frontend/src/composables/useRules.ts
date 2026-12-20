import { onMounted, ref } from 'vue';
import { messageOf, rules, type Rule } from '../api/governance';

export function useRules() {
  const rows = ref<Rule[]>([]);
  const busy = ref(false);
  const error = ref('');
  const notice = ref('');
  async function refresh(write?: () => Promise<void>, success = '') {
    if (busy.value) return;
    busy.value = true;
    error.value = notice.value = '';
    try {
      if (write) {
        await write();
        notice.value = success;
      }
      rows.value = await rules();
    } catch (e) {
      error.value = messageOf(e);
      if (!write || notice.value) rows.value = [];
    } finally {
      busy.value = false;
    }
  }
  onMounted(() => refresh());
  return { rows, busy, error, notice, refresh };
}

export function masked(key: string) {
  const chars = Array.from(key);
  return key === '*' ? '*' : '•••' + (chars.length > 3 ? chars.slice(-3).join('') : '');
}
