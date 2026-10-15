<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.approvals.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.approvals.subtitle") }}
          <template v-if="coreStatus.demo"> · <span class="ks-synthetic">{{ t("ks.synthetic") }}</span></template>
        </p>
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <h2 v-if="loaded" class="ks-section-title">{{ t("ks.approvals.pending", { n: pending.length }) }}</h2>
    <div v-if="loaded && !pending.length" class="ks-panel ks-panel__body ks-muted">
      {{ t("ks.approvals.nonePending") }}
    </div>
    <article
      v-for="a in pending"
      :key="a.id"
      class="ks-panel ks-approval"
      :class="{ 'ks-approval--focus': a.id === focusId }"
    >
      <div class="ks-approval__main">
        <div class="ks-approval__id ks-mono">{{ a.id }}<template v-if="a.alert"> · {{ t("ks.approvals.from", { alert: a.alert, level: a.level }) }}</template></div>
        <h3>{{ a.action }}</h3>
        <div class="ks-approval__meta">
          {{ a.reversible ? t("ks.approvals.reversible") : t("ks.approvals.notReversible") }} ·
          {{ t("ks.approvals.requested", { time: fmt(a.requested) }) }}
        </div>
        <p class="ks-approval__why"><strong>{{ t("ks.approvals.rationale") }}:</strong> {{ a.rationale }}</p>
        <pre class="ks-diff ks-mono">{{ a.diff }}</pre>
        <p class="ks-approval__why"><strong>{{ t("ks.approvals.blast") }}:</strong> {{ a.scope }}</p>
        <p class="ks-approval__why ks-muted">{{ a.level === "L3" ? t("ks.approvals.executionL3") : t("ks.approvals.executionL2") }}</p>
      </div>
      <div class="ks-approval__acts">
        <q-btn unelevated no-caps color="primary" :label="t('ks.approvals.approve')" :disable="isMine(a)" @click="decide(a, 'approved')" />
        <q-btn outline no-caps color="primary" :label="t('ks.approvals.reject')" :disable="isMine(a)" @click="decide(a, 'rejected')" />
        <p v-if="isMine(a)" class="ks-approval__why ks-muted">{{ t("ks.approvals.own") }}</p>
        <router-link v-if="a.alert" :to="{ path: '/alerts', query: { id: a.alert } }" class="ks-link">{{ t("ks.approvals.viewAlert") }}</router-link>
      </div>
    </article>

    <h2 v-if="loaded" class="ks-section-title">{{ t("ks.approvals.history") }}</h2>
    <section v-if="loaded" class="ks-panel">
      <q-table flat class="ks-table" :rows="history" :columns="cols" row-key="id" :pagination="{ rowsPerPage: 25 }" :no-data-label="t('ks.approvals.emptyHistory')">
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
import { computed, defineComponent } from "vue";
import { useRoute } from "vue-router";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import { useStore } from "vuex";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { toApproval } from "../services/adapt";
import { core } from "../services/core";
import type { Approval } from "../types/ks";

export default defineComponent({
  name: "PageApprovals",
  components: { KsState },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const store = useStore();
    const route = useRoute();
    loadCoreStatus();
    const { data: items, loading, loaded, error, reload } = useAsync(async () => (await core.approvals()).map(toApproval), [] as Approval[]);
    const pending = computed(() => items.value.filter((a) => a.state === "pending"));
    const history = computed(() => items.value.filter((a) => a.state !== "pending"));
    const focusId = computed(() => route.query.id);
    const fmt = (iso: string) => iso.slice(11, 16);
    const label = (s: string) => t(`ks.decision.${s}`);
    // The server enforces this too; the screen just does not offer what would be refused.
    const isMine = (a: Approval) => !!a.createdByUser && a.createdByUser === store.state.user._id;

    const send = async (a: Approval, state: "approved" | "rejected", reason: string) => {
      try {
        await (state === "approved" ? core.approve(a.apiId, reason) : core.reject(a.apiId, reason));
        $q.notify({ message: state === "approved" ? t("ks.approvals.doneApproved") : t("ks.approvals.doneRejected"), color: "dark", position: "bottom-right" });
      } catch (e: any) {
        $q.notify({ message: String(e?.response?.data?.detail || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
      }
      await reload();
    };

    const decide = (a: Approval, state: "approved" | "rejected") => {
      $q.dialog({
        title: state === "approved" ? t("ks.approvals.confirmApproveTitle") : t("ks.approvals.confirmRejectTitle"),
        message: t("ks.approvals.confirmMessage", { action: a.action, scope: a.scope }) + " " + t("ks.approvals.reasonHint"),
        prompt: { model: "", type: "text", isValid: (v: string) => state === "rejected" || v.trim().length >= 3, label: t("ks.approvals.reason") },
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "primary", label: state === "approved" ? t("ks.approvals.approve") : t("ks.approvals.reject") },
        persistent: true,
      }).onOk((reason: string) => send(a, state, reason || ""));
    };

    const cols: QTableColumn[] = [
      { name: "state", label: t("ks.approvals.col.decision"), field: "state", align: "left", sortable: true },
      { name: "action", label: t("ks.approvals.col.action"), field: "action", align: "left" },
      { name: "alert", label: t("ks.approvals.col.alert"), field: (r: Approval) => r.alert || "—", align: "left" },
      { name: "decidedBy", label: t("ks.approvals.col.by"), field: (r: Approval) => r.decidedBy || "—", align: "left" },
      { name: "decidedAt", label: t("ks.approvals.col.when"), field: (r: Approval) => (r.decidedAt ? r.decidedAt.slice(11, 16) : "—"), align: "left" },
    ];

    return { t, coreStatus, pending, history, focusId, fmt, label, decide, isMine, cols, loading, loaded, error, reload };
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

.ks-approval__why {
  margin: 8px 0 0;
  font-size: 13px;
  color: var(--ks-text-2);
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
