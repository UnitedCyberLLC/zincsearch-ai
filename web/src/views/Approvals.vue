<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.approvals.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.approvals.subtitle") }} ·
          <span class="ks-synthetic">{{ t("ks.synthetic") }}</span>
        </p>
      </div>
    </header>

    <h2 class="ks-section-title">{{ t("ks.approvals.pending", { n: pending.length }) }}</h2>
    <div v-if="!pending.length" class="ks-panel ks-panel__body ks-muted">
      {{ t("ks.approvals.nonePending") }}
    </div>
    <article
      v-for="a in pending"
      :key="a.id"
      class="ks-panel ks-approval"
      :class="{ 'ks-approval--focus': a.id === focusId }"
    >
      <div class="ks-approval__main">
        <div class="ks-approval__id ks-mono">{{ a.id }} · {{ t("ks.approvals.from", { alert: a.alert, level: a.level }) }}</div>
        <h3>{{ a.action }}</h3>
        <div class="ks-approval__meta">
          {{ a.scope }} · {{ a.reversible ? t("ks.approvals.reversible") : t("ks.approvals.notReversible") }} ·
          {{ t("ks.approvals.requested", { time: fmt(a.requested) }) }}
        </div>
        <pre class="ks-diff ks-mono">{{ a.diff }}</pre>
      </div>
      <div class="ks-approval__acts">
        <q-btn unelevated no-caps color="primary" :label="t('ks.approvals.approve')" @click="decide(a, 'approved')" />
        <q-btn outline no-caps color="primary" :label="t('ks.approvals.reject')" @click="decide(a, 'rejected')" />
        <router-link :to="{ path: '/alerts', query: { id: a.alert } }" class="ks-link">{{ t("ks.approvals.viewAlert") }}</router-link>
      </div>
    </article>

    <h2 class="ks-section-title">{{ t("ks.approvals.history") }}</h2>
    <section class="ks-panel">
      <q-table flat class="ks-table" :rows="history" :columns="cols" row-key="id" :pagination="{ rowsPerPage: 25 }">
        <template #body-cell-state="props">
          <q-td :props="props">
            <span class="ks-decision" :class="`ks-decision--${props.value}`">{{ label(props.value) }}</span>
          </q-td>
        </template>
        <template #body-cell-action="props">
          <q-td :props="props">
            <span>{{ props.value }}</span>
          </q-td>
        </template>
      </q-table>
    </section>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, ref } from "vue";
import { useRoute } from "vue-router";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import { useStore } from "vuex";
import { approvals as seed, Approval } from "../mock/demo";

export default defineComponent({
  name: "PageApprovals",
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const store = useStore();
    const route = useRoute();
    const items = ref<Approval[]>(seed.map((a) => ({ ...a })));
    const pending = computed(() => items.value.filter((a) => a.state === "pending"));
    const history = computed(() => items.value.filter((a) => a.state !== "pending"));
    const focusId = computed(() => route.query.id);
    const fmt = (iso: string) => iso.slice(11, 16);
    const label = (s: string) => t(`ks.decision.${s}`);

    const decide = (a: Approval, state: "approved" | "rejected") => {
      $q.dialog({
        title: state === "approved" ? t("ks.approvals.confirmApproveTitle") : t("ks.approvals.confirmRejectTitle"),
        message: t("ks.approvals.confirmMessage", { action: a.action, scope: a.scope }),
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "primary", label: state === "approved" ? t("ks.approvals.approve") : t("ks.approvals.reject") },
        persistent: true,
      }).onOk(() => {
        a.state = state;
        a.decidedBy = store.state.user.name || "you";
        a.decidedAt = new Date().toISOString();
        $q.notify({
          message: state === "approved" ? t("ks.approvals.doneApproved") : t("ks.approvals.doneRejected"),
          color: "dark",
          position: "bottom-right",
        });
      });
    };

    const cols: QTableColumn[] = [
      { name: "state", label: t("ks.approvals.col.decision"), field: "state", align: "left", sortable: true },
      { name: "action", label: t("ks.approvals.col.action"), field: "action", align: "left" },
      { name: "alert", label: t("ks.approvals.col.alert"), field: "alert", align: "left" },
      { name: "decidedBy", label: t("ks.approvals.col.by"), field: (r: Approval) => r.decidedBy || "—", align: "left" },
      { name: "decidedAt", label: t("ks.approvals.col.when"), field: (r: Approval) => (r.decidedAt ? r.decidedAt.slice(11, 16) : "—"), align: "left" },
    ];

    return { t, pending, history, focusId, fmt, label, decide, cols };
  },
});
</script>

<style lang="scss">
.ks-section-title {
  margin: 8px 0 10px;
  font-size: 14px;
  font-weight: 600;
  color: var(--ks-text-2);
}

.ks-approval {
  display: flex;
  justify-content: space-between;
  gap: 24px;
  padding: 16px;
  margin-bottom: 12px;

  h3 {
    margin: 4px 0 2px;
    font-size: 16px;
    font-weight: 600;
    line-height: 24px;
  }
}

.ks-approval--focus {
  border-color: var(--ks-action);
  box-shadow: 0 0 0 3px var(--ks-action-soft);
}

.ks-approval__id {
  color: var(--ks-text-3);
}

.ks-approval__meta {
  font-size: 13px;
  color: var(--ks-text-2);
}

.ks-diff {
  margin: 12px 0 0;
  padding: 10px 12px;
  border-radius: var(--ks-radius);
  background: var(--ks-ground);
  border: 1px solid var(--ks-border);
  white-space: pre-wrap;
  color: var(--ks-text);
}

.ks-approval__acts {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
  min-width: 160px;

  .ks-link {
    text-align: center;
    margin-top: 4px;
  }
}

.ks-decision {
  font-weight: 700;
  font-size: 12px;
  padding: 2px 8px;
  border: 1.5px solid currentColor;
  border-radius: 4px;
}

.ks-decision--approved {
  color: var(--ks-sev-low);
}

.ks-decision--rejected {
  color: var(--ks-text);
}

.ks-decision--expired {
  color: var(--ks-text-3);
}


@media (max-width: 900px) {
  .ks-approval {
    flex-direction: column;
  }
  .ks-approval__acts {
    flex-direction: row;
    align-items: center;
  }
}
</style>
