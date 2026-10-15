<template>
  <div v-if="loading && !loaded" class="ks-state" role="status">{{ t("ks.core.loading") }}</div>
  <div v-else-if="error" class="ks-panel ks-state ks-state--error" role="alert">
    <div>
      <strong>{{ error === "denied" ? t("ks.core.deniedTitle") : t("ks.core.unavailableTitle") }}</strong>
      <p>{{ error === "denied" ? t("ks.core.denied") : error === "unavailable" ? t("ks.core.unavailable") : t("ks.core.failed") }}</p>
    </div>
    <q-btn outline no-caps color="primary" :label="t('ks.core.retry')" @click="$emit('retry')" />
  </div>
</template>

<script lang="ts">
import { defineComponent, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import type { LoadError } from "../../services/core";

// The one place the screens say "this data could not be loaded", so the wording and the retry are consistent.
export default defineComponent({
  name: "KsState",
  props: {
    loading: { type: Boolean, default: false },
    loaded: { type: Boolean, default: false },
    error: { type: String as PropType<LoadError | null>, default: null },
  },
  emits: ["retry"],
  setup() {
    const { t } = useI18n();
    return { t };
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
