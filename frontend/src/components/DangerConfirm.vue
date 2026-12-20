<script setup lang="ts">
import { DialogRoot, DialogTrigger, DialogPortal, DialogOverlay, DialogContent, DialogTitle, DialogDescription, DialogClose } from 'reka-ui';

defineProps<{ action: string; description: string; disabled: boolean }>();
defineEmits<{ confirm: [] }>();
</script>

<template>
  <DialogRoot>
    <DialogTrigger as-child>
      <button type="button" class="solen-btn solen-btn-danger-soft p-2.5" :disabled="disabled">{{ action }}</button>
    </DialogTrigger>
    <DialogPortal>
      <DialogOverlay class="solen-drawer-overlay" />
      <DialogContent class="solen-modal-content break-anywhere space-y-4 p-6">
        <DialogTitle class="text-lg font-bold">{{ action }}？</DialogTitle>
        <DialogDescription class="solen-subtle rounded-xl p-3 text-sm leading-relaxed">{{ description }}</DialogDescription>
        <div class="flex flex-wrap justify-end gap-2">
          <DialogClose as-child><button class="solen-btn solen-btn-outline p-3">取消</button></DialogClose>
          <DialogClose as-child><button class="solen-btn solen-btn-danger p-3" :disabled="disabled" @click="$emit('confirm')">确认{{ action }}</button></DialogClose>
        </div>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>
