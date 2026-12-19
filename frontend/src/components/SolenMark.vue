<script setup lang="ts">
import { computed } from 'vue';

const props = withDefaults(
  defineProps<{
    size?: 'sm' | 'md' | 'lg';
  }>(),
  {
    size: 'md',
  },
);

const boxClass = computed(() => {
  switch (props.size) {
    case 'sm':
      return 'h-6 w-6';
    case 'lg':
      return 'h-9 w-9';
    default:
      return 'h-7 w-7';
  }
});

const iconSize = computed(() => {
  switch (props.size) {
    case 'sm':
      return 15;
    case 'lg':
      return 24;
    default:
      return 19;
  }
});
</script>

<template>
  <span
    class="solen-mark inline-flex shrink-0 items-center justify-center rounded-lg"
    :class="boxClass"
    aria-hidden="true"
  >
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      :width="iconSize"
      :height="iconSize"
      fill="none"
    >
      <path d="M16 12 H48 V20 H24 V32 H16 Z" fill="currentColor" />
      <path d="M48 52 H16 V44 H40 V32 H48 Z" fill="currentColor" />
      <rect x="28" y="28" width="8" height="8" fill="currentColor" />
    </svg>
  </span>
</template>
