import { computed, ref } from "vue";

// Number of API requests in flight; the logo animates faster while it is above zero.
const pending = ref(0);

export const busy = computed(() => pending.value > 0);
export const requestStarted = () => {
  pending.value += 1;
};
export const requestSettled = () => {
  pending.value = Math.max(0, pending.value - 1);
};
