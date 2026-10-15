<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.ask.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.ask.subtitle") }}</p>
      </div>
    </header>

    <form class="ks-panel ks-ask" @submit.prevent="submit">
      <q-input
        v-model="question"
        outlined
        autogrow
        autofocus
        :placeholder="t('ks.ask.placeholder')"
        :aria-label="t('ks.ask.title')"
        :disable="busy"
        maxlength="2000"
        @keydown.enter.exact.prevent="submit"
      />
      <q-btn unelevated no-caps color="primary" type="submit" :label="t('ks.ask.submit')" :loading="busy" :disable="question.trim().length < 3" />
    </form>
    <p v-if="busy" class="ks-muted" role="status">{{ t("ks.ask.thinking") }} {{ t("ks.ask.slow") }}</p>
    <div v-if="failed" class="ks-panel ks-state ks-state--error" role="alert">{{ t("ks.ask.error") }}</div>

    <article v-for="(r, i) in history" :key="i" class="ks-panel ks-answer">
      <h2 class="ks-answer__q">{{ r.question }}</h2>
      <p class="ks-answer__text">{{ r.text }}</p>

      <section v-if="r.evidence.length" class="ks-answer__sec">
        <h3>{{ t("ks.ask.evidence") }}</h3>
        <ul>
          <li v-for="e in r.evidence" :key="e">
            <router-link class="ks-evidence" :to="{ path: '/search', query: { q: queryFor(e), index: e.slice(0, e.indexOf('/')) } }">{{ e }}</router-link>
          </li>
        </ul>
      </section>
      <section v-if="r.runbooks.length" class="ks-answer__sec">
        <h3>{{ t("ks.ask.runbooks") }}</h3>
        <span v-for="b in r.runbooks" :key="b" class="ks-tag q-mr-xs">{{ b }}</span>
      </section>
      <section v-if="r.proposals.length" class="ks-answer__sec ks-proposal">
        <h3>{{ t("ks.ask.proposals") }}</h3>
        <q-btn v-for="id in r.proposals" :key="id" outline no-caps color="primary" :label="t('ks.ask.review')" :to="{ path: '/approvals', query: { id: approvalLabel(id) } }" />
      </section>
      <p class="ks-answer__note">{{ t("ks.ask.aiNote", { model: r.model }) }}</p>
    </article>
  </q-page>
</template>

<script lang="ts">
import { defineComponent, ref } from "vue";
import { useI18n } from "vue-i18n";
import { approvalId } from "../services/adapt";
import { core } from "../services/core";

interface Turn {
  question: string;
  text: string;
  evidence: string[];
  runbooks: string[];
  proposals: number[];
  model: string;
}

export default defineComponent({
  name: "PageAsk",
  setup() {
    const { t } = useI18n();
    const question = ref("");
    const busy = ref(false);
    const failed = ref(false);
    const history = ref<Turn[]>([]);

    const submit = async () => {
      const q = question.value.trim();
      if (q.length < 3 || busy.value) return;
      busy.value = true;
      failed.value = false;
      try {
        const r = await core.ask(q);
        history.value.unshift({ question: q, text: r.answer.text, evidence: r.answer.evidence, runbooks: r.answer.runbooks, proposals: r.proposals, model: r.model });
        question.value = "";
      } catch {
        failed.value = true;
      } finally {
        busy.value = false;
      }
    };

    // "k8s-logs/abc123" opens Discover on exactly that document.
    const queryFor = (key: string) => `_id:${key.slice(key.indexOf("/") + 1)}`;

    return { t, question, busy, failed, history, submit, queryFor, approvalLabel: approvalId };
  },
});
</script>

<style lang="scss">
.ks-ask {
  display: flex;
  gap: 12px;
  align-items: flex-start;
  padding: 16px;
  margin-bottom: 16px;

  .q-field {
    flex: 1 1 auto;
    min-width: 0;
  }
}

.ks-answer {
  padding: 16px 20px;
  margin-bottom: 16px;
}

.ks-answer__q {
  margin: 0 0 8px;
  font-size: 14px;
  font-weight: 600;
  color: var(--ks-text-2);
}

.ks-answer__text {
  margin: 0 0 12px;
  font-size: 15px;
  line-height: 24px;
  white-space: pre-wrap;
}

.ks-answer__sec {
  margin-top: 12px;

  h3 {
    margin: 0 0 6px;
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ks-text-3);
  }

  ul {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
}

.ks-answer__note {
  margin: 14px 0 0;
  font-size: 12px;
  color: var(--ks-text-3);
}
</style>
