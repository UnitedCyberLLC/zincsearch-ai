import { onMounted, ref, type Ref } from "vue";
import { classify, type LoadError } from "../services/core";

// Load something from the API and say how it went. `error` is what the screen should explain:
// "unavailable" (the core service is down), "denied" (the role lacks the permission), or "other".
export function useAsync<T>(fn: () => Promise<T>, initial: T, immediate = true) {
  const data = ref(initial) as Ref<T>;
  const loading = ref(false);
  const error = ref<LoadError | null>(null);
  const loaded = ref(false);

  const reload = async () => {
    loading.value = true;
    try {
      data.value = await fn();
      error.value = null;
      loaded.value = true;
    } catch (e) {
      error.value = classify(e);
    } finally {
      loading.value = false;
    }
  };

  if (immediate) onMounted(reload);
  return { data, loading, error, loaded, reload };
}
