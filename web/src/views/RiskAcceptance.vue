<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.risk.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.risk.subtitle", { days: maxDays }) }}
          <template v-if="coreStatus.demo"> · <span class="ks-synthetic">{{ t("ks.synthetic") }}</span></template>
        </p>
      </div>
      <div class="ks-pagehead__acts">
        <q-btn v-if="loaded" outline no-caps color="primary" icon="rule" :label="t('ks.risk.bulkButton')" data-test="bulk-open" @click="bulk.open = true" />
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reloadAll" />

    <template v-if="loaded">
      <h2 class="ks-section-title">{{ t("ks.risk.pending", { n: pending.length }) }}</h2>
      <div v-if="!pending.length" class="ks-panel ks-panel__body ks-muted">{{ t("ks.risk.nonePending") }}</div>
      <article v-for="r in pending" :key="r.id" class="ks-panel ks-approval" :data-test="`pending-${r.id}`">
        <div class="ks-approval__main">
          <div class="ks-approval__id ks-mono">{{ r.id }} · {{ t("ks.risk.requestedBy", { who: r.requested_by }) }}</div>
          <h3>
            <span :class="`ks-sev ks-sev--${r.payload.finding.severity}`">{{ t(`ks.severity.${r.payload.finding.severity}`) }}</span>
            <span class="ks-mono"> {{ r.payload.finding.vuln_id }}</span>
          </h3>
          <div class="ks-approval__meta ks-mono">
            {{ r.payload.finding.target }} · {{ r.payload.finding.component }} {{ r.payload.finding.version }}
            <template v-if="r.payload.finding.cluster"> · {{ r.payload.finding.cluster }}</template>
          </div>
          <p v-if="r.payload.group" class="ks-approval__why" :data-test="`group-${r.id}`">
            {{ t("ks.risk.groupLine", { count: r.payload.group.count, component: r.payload.group.component, cluster: r.payload.group.cluster ?? "—", images: r.payload.group.images.length }) }}
          </p>
          <p class="ks-approval__why"><strong>{{ t("ks.risk.reason") }}:</strong> {{ r.reason }}</p>
          <p v-if="r.payload.has_fix" class="ks-approval__why">
            <strong>{{ t("ks.risk.fixExists", { version: r.payload.finding.fixed_version }) }}:</strong> {{ r.payload.fix_unusable_reason }}
          </p>
          <p class="ks-approval__why ks-muted">{{ t("ks.risk.ifApproved", { days: r.payload.days }) }}</p>
        </div>
        <div class="ks-approval__acts">
          <q-btn unelevated no-caps color="primary" :label="t('ks.approvals.approve')" :disable="!canDecide(r)" @click="decide(r, true)" />
          <q-btn outline no-caps color="primary" :label="t('ks.approvals.reject')" :disable="!canDecide(r)" @click="decide(r, false)" />
          <p v-if="isMine(r)" class="ks-approval__why ks-muted">{{ allowSelf ? t("ks.risk.ownAllowed") : t("ks.risk.own") }}</p>
        </div>
      </article>

      <h2 class="ks-section-title">{{ t("ks.risk.active", { n: active.length }) }}</h2>
      <section class="ks-panel">
        <q-table flat class="ks-table" :rows="active" :columns="activeCols" row-key="id" :pagination="{ rowsPerPage: 10 }" :no-data-label="t('ks.risk.noneActive')">
          <template #body-cell-severity="props"><q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td></template>
          <template #body-cell-vuln="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          <template #body-cell-until="props"><q-td :props="props" :class="{ 'ks-sev--high': props.row.soon }">{{ props.value }}</q-td></template>
          <template #body-cell-act="props">
            <q-td :props="props" class="text-right"><q-btn flat no-caps dense color="primary" :label="t('ks.risk.revoke')" @click="revoke(props.row.raw)" /></q-td>
          </template>
        </q-table>
      </section>

      <h2 class="ks-section-title">{{ t("ks.risk.candidates", { n: candidates.length }) }}</h2>
      <p class="ks-muted ks-risk__note">{{ t("ks.risk.candidatesNote") }}</p>
      <section class="ks-panel">
        <q-table flat class="ks-table" :rows="candidates" :columns="candidateCols" row-key="id" :pagination="{ rowsPerPage: 10 }" :no-data-label="t('ks.risk.noneCandidates')">
          <template #body-cell-severity="props"><q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td></template>
          <template #body-cell-vuln="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          <template #body-cell-image="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          <template #body-cell-act="props">
            <q-td :props="props" class="text-right"><q-btn outline no-caps dense color="primary" :label="t('ks.risk.request')" @click="openRequest(props.row)" /></q-td>
          </template>
        </q-table>
      </section>

      <h2 class="ks-section-title">{{ t("ks.risk.repoWaivers", { n: repoWaivers.length }) }}</h2>
      <p class="ks-muted ks-risk__note">{{ t("ks.risk.repoWaiversNote") }}</p>
      <section class="ks-panel">
        <q-table flat class="ks-table" :rows="repoWaivers" :columns="repoCols" row-key="id" :pagination="{ rowsPerPage: 10 }" :no-data-label="t('ks.risk.noneRepo')">
          <template #body-cell-vuln="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
        </q-table>
      </section>

      <h2 class="ks-section-title">{{ t("ks.approvals.history") }}</h2>
      <section class="ks-panel">
        <q-table flat class="ks-table" :rows="history" :columns="historyCols" row-key="id" :pagination="{ rowsPerPage: 10 }" :no-data-label="t('ks.approvals.emptyHistory')">
          <template #body-cell-state="props"><q-td :props="props"><span class="ks-decision" :class="`ks-decision--${props.value}`">{{ t(`ks.risk.state.${props.value}`) }}</span></q-td></template>
        </q-table>
      </section>
    </template>

    <q-dialog v-model="bulk.open" persistent>
      <q-card class="ks-risk__bulk">
        <q-card-section>
          <div class="text-h6">{{ t("ks.risk.bulkTitle") }}</div>
          <p class="ks-muted">{{ t("ks.risk.bulkText") }}</p>
        </q-card-section>
        <q-card-section class="q-gutter-md">
          <q-input v-model="bulk.reason" type="textarea" autogrow outlined :label="t('ks.risk.reasonLabel')" :hint="t('ks.risk.reasonHint')" data-test="bulk-reason" />
          <q-input v-model.number="bulk.days" type="number" outlined :min="1" :max="maxDays" :label="t('ks.risk.daysLabel', { max: maxDays })" data-test="bulk-days" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" @click="bulk.open = false" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.risk.request')" :disable="!bulkValid" :loading="bulk.busy" data-test="bulk-submit" @click="submitBulk" />
        </q-card-actions>
      </q-card>
    </q-dialog>

    <q-dialog v-model="dialog.open" persistent>
      <q-card class="ks-risk__dialog">
        <q-card-section>
          <div class="text-h6">{{ t("ks.risk.requestTitle") }}</div>
          <p class="ks-muted ks-mono">{{ dialog.row?.vuln }} · {{ dialog.row?.image }}</p>
        </q-card-section>
        <q-card-section class="q-gutter-md">
          <q-input v-model="dialog.reason" type="textarea" autogrow outlined :label="t('ks.risk.reasonLabel')" :hint="t('ks.risk.reasonHint')" data-test="reason" />
          <q-input v-model.number="dialog.days" type="number" outlined :min="1" :max="maxDays" :label="t('ks.risk.daysLabel', { max: maxDays })" data-test="days" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" @click="dialog.open = false" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.risk.request')" :disable="!dialogValid" data-test="submit" @click="submit" />
        </q-card-actions>
      </q-card>
    </q-dialog>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { useQuasar } from "quasar";
import { computed, defineComponent, reactive } from "vue";
import { useI18n } from "vue-i18n";
import { useStore } from "vuex";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { core, type ApiFinding, type ApiGovernanceRequest } from "../services/core";
import { Severity } from "../types/ks";

const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const day = (iso: string | null) => (iso ? iso.slice(0, 10) : "—");

export default defineComponent({
  name: "PageRiskAcceptance",
  components: { KsState },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const store = useStore();
    loadCoreStatus();

    const state = useAsync(async () => {
      const [gov, nonPatchable, waived] = await Promise.all([
        core.governance({ kind: "risk_acceptance" }),
        core.findings({ scanner: "trivy", fixable: false, limit: 500 }),
        core.findings({ scanner: "owasp-cve-lite", status: "accepted" }),
      ]);
      return { gov, nonPatchable: nonPatchable.items, waived: waived.items };
    }, { gov: { items: [] as ApiGovernanceRequest[], max_days: 90 }, nonPatchable: [] as ApiFinding[], waived: [] as ApiFinding[] });
    const { loading, loaded, error } = state;
    const reloadAll = () => state.reload();

    const maxDays = computed(() => state.data.value.gov.max_days);
    const items = computed(() => state.data.value.gov.items);
    const pending = computed(() => items.value.filter((r) => r.status === "pending"));
    const approved = computed(() => items.value.filter((r) => r.status === "approved"));
    const history = computed(() =>
      items.value.filter((r) => r.status !== "pending" && r.status !== "approved").map((r) => ({
        id: r.id, state: r.status, vuln: r.payload.finding?.vuln_id ?? "—", image: r.payload.finding?.target ?? "—",
        by: r.decided_by ?? "—", when: day(r.decided_at ?? r.created_at), reason: r.decision_reason ?? r.reason,
      }))
    );
    const active = computed(() =>
      approved.value.map((r) => ({
        id: r.id, raw: r, severity: r.payload.finding.severity as Severity, vuln: r.payload.finding.vuln_id, image: r.payload.finding.target,
        until: day(r.valid_until), soon: !!r.valid_until && new Date(r.valid_until).getTime() - Date.now() < 7 * 864e5, by: r.decided_by ?? "—", reason: r.reason,
      }))
    );
    const covered = computed(() => new Set(items.value.filter((r) => r.status === "pending" || r.status === "approved").flatMap((r) => (r.payload.fingerprints as string[] | undefined) ?? [r.subject])));
    const candidates = computed(() =>
      state.data.value.nonPatchable
        .filter((f) => !covered.value.has(f.fingerprint))
        .map((f) => ({ id: f.id, fingerprint: f.fingerprint, severity: f.severity as Severity, vuln: f.vuln_id ?? "—", image: f.target, pkg: `${f.component ?? "—"} ${f.version ?? ""}`.trim(), cluster: f.cluster ?? coreStatus.clusterName }))
        .sort((a, b) => rank[a.severity] - rank[b.severity])
    );
    const repoWaivers = computed(() =>
      state.data.value.waived.map((f) => ({ id: f.id, severity: f.severity as Severity, vuln: f.vuln_id ?? "—", pkg: `${f.component ?? "—"} ${f.version ?? ""}`.trim(), reason: (f.data.waiver_reason as string) || "—", source: (f.data.source as string) || f.target }))
    );

    // The server enforces separation of duties too; the screen just does not offer what would be refused.
    const isMine = (r: ApiGovernanceRequest) => !!r.requested_by_user && r.requested_by_user === store.state.user._id;
    const allowSelf = computed(() => !!state.data.value.gov.allow_self_approval);
    // With self-approval on, the server accepts your own decision only with a reason of 20 or more characters (audited).
    const canDecide = (r: ApiGovernanceRequest) => !isMine(r) || allowSelf.value;
    const minReason = (r: ApiGovernanceRequest, approve: boolean) => (isMine(r) ? 20 : approve ? 3 : 0);
    const fail = (e: any) => $q.notify({ message: String(e?.response?.data?.detail || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
    const ok = (message: string) => $q.notify({ message, color: "dark", position: "bottom-right" });

    const decide = (r: ApiGovernanceRequest, approve: boolean) => {
      $q.dialog({
        title: approve ? t("ks.risk.approveTitle") : t("ks.risk.rejectTitle"),
        message: t("ks.risk.confirm", { vuln: r.payload.finding.vuln_id, days: r.payload.days }) + " " + t("ks.approvals.reasonHint"),
        prompt: { model: "", type: "text", isValid: (v: string) => v.trim().length >= minReason(r, approve), label: t("ks.approvals.reason") },
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "primary", label: approve ? t("ks.approvals.approve") : t("ks.approvals.reject") },
        persistent: true,
      }).onOk(async (reason: string) => {
        try {
          await (approve ? core.approveGovernance(r.id, reason || "") : core.rejectGovernance(r.id, reason || ""));
          ok(approve ? t("ks.approvals.doneApproved") : t("ks.approvals.doneRejected"));
        } catch (e) { fail(e); }
        await reloadAll();
      });
    };
    const revoke = (r: ApiGovernanceRequest) => {
      $q.dialog({
        title: t("ks.risk.revokeTitle"), message: t("ks.risk.revokeMessage", { vuln: r.payload.finding.vuln_id }),
        prompt: { model: "", type: "text", isValid: (v: string) => v.trim().length >= 3, label: t("ks.approvals.reason") },
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "primary", label: t("ks.risk.revoke") }, persistent: true,
      }).onOk(async (reason: string) => {
        try { await core.revokeGovernance(r.id, reason); ok(t("ks.risk.revoked")); } catch (e) { fail(e); }
        await reloadAll();
      });
    };

    const dialog = reactive({ open: false, row: null as null | { fingerprint: string; vuln: string; image: string }, reason: "", days: 30 });
    const dialogValid = computed(() => dialog.reason.trim().length >= 10 && Number.isInteger(dialog.days) && dialog.days >= 1 && dialog.days <= maxDays.value);
    const openRequest = (row: { fingerprint: string; vuln: string; image: string }) => Object.assign(dialog, { open: true, row, reason: "", days: Math.min(30, maxDays.value) });
    const submit = async () => {
      if (!dialog.row || !dialogValid.value) return;
      try {
        await core.requestRiskAcceptance({ fingerprint: dialog.row.fingerprint, reason: dialog.reason.trim(), days: dialog.days });
        dialog.open = false;
        ok(t("ks.risk.requested"));
      } catch (e) { fail(e); }
      await reloadAll();
    };

    const bulk = reactive({ open: false, reason: "", days: 30, busy: false });
    const bulkValid = computed(() => bulk.reason.trim().length >= 10 && Number.isInteger(bulk.days) && bulk.days >= 1 && bulk.days <= maxDays.value);
    const submitBulk = async () => {
      if (!bulkValid.value) return;
      bulk.busy = true;
      try {
        const r = await core.requestBulkRiskAcceptance({ reason: bulk.reason.trim(), days: bulk.days });
        bulk.open = false;
        bulk.reason = "";
        ok(r.created ? t("ks.risk.bulkDone", { groups: r.created, findings: r.findings }) : t("ks.risk.bulkNone"));
      } catch (e) { fail(e); } finally { bulk.busy = false; }
      await reloadAll();
    };

    const sev: QTableColumn = { name: "severity", label: t("ks.findings.col.severity"), field: "severity", align: "left", sortable: true, sort: (a: Severity, b: Severity) => rank[a] - rank[b] };
    const c = (name: string, label: string, field: string, sortable = false): QTableColumn => ({ name, label, field, align: "left", sortable });
    const act: QTableColumn = { name: "act", label: "", field: "id", align: "right" };
    const activeCols = [sev, c("vuln", t("ks.findings.col.vuln"), "vuln", true), c("image", t("ks.findings.col.image"), "image", true), c("until", t("ks.risk.col.until"), "until", true), c("by", t("ks.approvals.col.by"), "by"), c("reason", t("ks.risk.reason"), "reason"), act];
    const candidateCols = [sev, c("vuln", t("ks.findings.col.vuln"), "vuln", true), c("image", t("ks.findings.col.image"), "image", true), c("pkg", t("ks.findings.col.pkg"), "pkg", true), c("cluster", t("ks.findings.col.cluster"), "cluster", true), act];
    const repoCols = [sev, c("vuln", t("ks.findings.col.vuln"), "vuln", true), c("pkg", t("ks.findings.col.pkg"), "pkg"), c("reason", t("ks.findings.col.waiver"), "reason"), c("source", t("ks.findings.col.source"), "source")];
    const historyCols = [c("state", t("ks.approvals.col.decision"), "state", true), c("vuln", t("ks.findings.col.vuln"), "vuln", true), c("image", t("ks.findings.col.image"), "image"), c("by", t("ks.approvals.col.by"), "by"), c("when", t("ks.approvals.col.when"), "when", true), c("reason", t("ks.risk.reason"), "reason")];

    return { t, coreStatus, loading, loaded, error, reloadAll, maxDays, pending, active, candidates, repoWaivers, history, isMine, allowSelf, canDecide, decide, revoke, dialog, dialogValid, bulk, bulkValid, submitBulk, openRequest, submit, activeCols, candidateCols, repoCols, historyCols };
  },
});
</script>

<style lang="scss">
.ks-risk__note {
  margin: -4px 0 10px;
  font-size: 13px;
}

.ks-risk__dialog,
.ks-risk__bulk {
  min-width: min(520px, 92vw);
}
</style>
