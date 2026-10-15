<template>
  <div v-if="loading && !loaded" class="ks-state" role="status">{{ t("ks.core.loading") }}</div>
  <div v-else-if="error" class="ks-panel ks-state ks-state--error" role="alert">
    <div>
      <strong>{{ title }}</strong>
      <p>{{ text }}</p>
    </div>
    <q-btn outline no-caps color="primary" :label="t('ks.core.retry')" @click="$emit('retry')" />
  </div>
</template>

<script lang="ts">
import { computed, defineComponent, ref, watch, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import { core, type LoadError } from "../../services/core";

// The one place the screens say "this data could not be loaded", so the wording and the retry are consistent.
export default defineComponent({
  name: "KsState",
  props: {
    loading: { type: Boolean, default: false },
    loaded: { type: Boolean, default: false },
    error: { type: String as PropType<LoadError | null>, default: null },
  },
  emits: ["retry"],
  setup(props) {
    const { t } = useI18n();
    // When the core service is the problem, ask the server why: "not set up" and "set up but not answering" need different fixes.
    const reason = ref<"not_configured" | "down" | "">("");
    watch(
      () => props.error,
      async (e) => {
        reason.value = "";
        if (e !== "unavailable") return;
        try {
          const st = await core.serverStatus();
          reason.value = !st.core.configured ? "not_configured" : st.core.state !== "ok" ? "down" : "";
        } catch {
          /* the generic message stands */
        }
      },
      { immediate: true }
    );
    const title = computed(() =>
      props.error === "denied" ? t("ks.core.deniedTitle") : reason.value === "not_configured" ? t("ks.core.notConfiguredTitle") : reason.value === "down" ? t("ks.core.downTitle") : t("ks.core.unavailableTitle")
    );
    const text = computed(() =>
      props.error === "denied"
        ? t("ks.core.denied")
        : props.error === "unavailable"
          ? reason.value === "not_configured" ? t("ks.core.notConfigured") : reason.value === "down" ? t("ks.core.down") : t("ks.core.unavailable")
          : t("ks.core.failed")
    );
    return { t, title, text };
  },
});
</script>

<style lang="scss">
.ks-state {
  padding: 16px;
  margin-bottom: 16px;
  color: var(--ks-text-2);
}

.ks-state--error {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  border-left: 3px solid var(--ks-sev-high);

  p {
    margin: 4px 0 0;
    color: var(--ks-text-2);
  }
}
</style>
