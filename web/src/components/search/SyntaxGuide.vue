<template>
  <q-btn data-cy="syntax-guide-button" size="md" flat class="q-pa-sm syntax-menu-button ks-neutral-btn" icon="help_outline" :aria-label="t('search.syntaxGuide')">
    <q-menu class="ks-hints" max-width="520px">
      <q-card flat>
        <q-card-section>
          <div class="text-h6">{{ t("search.syntaxGuide") }}</div>
          <p class="ks-muted ks-hints__intro">{{ t("ks.hints.intro") }}</p>
        </q-card-section>
        <q-separator />
        <q-card-section class="ks-hints__list">
          <button v-for="e in examples" :key="e.q" v-close-popup type="button" class="ks-hint" :data-cy="`hint-${e.key}`" @click="$emit('pick', e.q)">
            <code class="ks-mono ks-hint__q">{{ e.q }}</code>
            <span class="ks-hint__d">{{ t(`ks.hints.${e.key}`) }}</span>
          </button>
        </q-card-section>
        <q-separator />
        <q-card-section class="ks-hints__notes">
          <p><strong>{{ t("ks.hints.fieldsTitle") }}</strong> <code class="ks-mono">log</code>, <code class="ks-mono">kubernetes.namespace_name</code>, <code class="ks-mono">kubernetes.pod_name</code>, <code class="ks-mono">kubernetes.container_name</code>, <code class="ks-mono">stream</code>, <code class="ks-mono">level</code></p>
          <p class="ks-muted">{{ t("ks.hints.notes") }}</p>
        </q-card-section>
      </q-card>
    </q-menu>
  </q-btn>
</template>

<script>
import { defineComponent } from "vue";
import { useI18n } from "vue-i18n";

// Every example here was run against a live server; see evaluations/README.md. AND, OR and NOT are not operators in a plain
// query (a word is simply matched), so the guide teaches + and - instead; OR works inside a field's parentheses.
export const EXAMPLES = [
  { key: "word", q: "error" },
  { key: "either", q: "error timeout" },
  { key: "both", q: "+error +timeout" },
  { key: "without", q: "+error -healthz" },
  { key: "phrase", q: '"exit code 137"' },
  { key: "field", q: "level:error" },
  { key: "anyOf", q: "level:(error OR warn)" },
  { key: "namespace", q: "kubernetes.namespace_name:shop" },
  { key: "wildcard", q: "kubernetes.pod_name:checkout*" },
  { key: "combined", q: "+kubernetes.namespace_name:shop +level:error -log:healthz" },
];

export default defineComponent({
  name: "ComponentSearchSyntaxGuide",
  emits: ["pick"],
  setup() {
    const { t } = useI18n();
    return { t, examples: EXAMPLES };
  },
});
</script>

<style lang="scss">
.syntax-menu-button {
  border-radius: 0 4px 4px 0;
}

.ks-hints__intro { margin: 4px 0 0; max-width: 60ch; }
.ks-hints__list { display: flex; flex-direction: column; gap: 2px; max-height: 50vh; overflow: auto; }
.ks-hint {
  display: flex; flex-direction: column; align-items: flex-start; gap: 2px; text-align: left; width: 100%;
  padding: 6px 8px; background: none; border: 1px solid transparent; border-radius: var(--ks-radius); color: var(--ks-text); font: inherit; cursor: pointer;
  &:hover { background: var(--ks-action-soft); border-color: var(--ks-border); }
  &:focus-visible { outline: 2px solid var(--ks-focus); outline-offset: 1px; }
}
.ks-hint__q { color: var(--ks-action); overflow-wrap: anywhere; }
.ks-hint__d { font-size: 12px; color: var(--ks-text-2); }
.ks-hints__notes p { margin: 0 0 6px; font-size: 12px; overflow-wrap: anywhere; }
</style>
