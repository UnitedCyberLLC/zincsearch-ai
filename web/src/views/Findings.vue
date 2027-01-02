<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.findings.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.findings.subtitle") }}
          <template v-if="coreStatus.demo"> · <span class="ks-synthetic">{{ t("ks.synthetic") }}</span></template>
        </p>
      </div>
      <q-select
        v-model="cluster"
        dense
        outlined
        emit-value
        map-options
        class="ks-clusterpick"
        :options="clusterOptions"
        :label="t('ks.trivy.cluster')"
        @update:model-value="reloadAll"
      />
    </header>

    <ks-state :loading="summaryState.loading.value" :loaded="summaryState.loaded.value" :error="summaryState.error.value" @retry="reloadAll" />
    <ks-risk-tiers v-if="securityState.data.value" :overview="securityState.data.value" :limit="10" class="ks-findings-summary" />
    <ks-exposure-panel v-if="securityState.data.value" :images="securityState.data.value.images" :cluster="exposureCluster" class="ks-findings-summary" @changed="reloadAll" />

    <section v-if="summaryState.loaded.value" class="ks-panel">
      <q-tabs v-model="tab" dense no-caps align="left" active-color="primary" indicator-color="primary" class="ks-tabs">
        <q-tab name="trivy" :label="t('ks.findings.tabTrivy', { n: trivy.total })" />
        <q-tab v-if="misconfig.total" name="misconfig" :label="t('ks.findings.tabMisconfig', { n: misconfig.total })" />
        <q-tab name="drift" :label="t('ks.findings.tabDrift', { n: drift.total })" />
        <q-tab name="owasp" :label="t('ks.findings.tabOwasp', { n: owasp.length })" />
        <q-tab name="sigs" :label="t('ks.findings.tabSigs', { n: unsigned })" />
        <q-tab name="sbom" :label="t('ks.findings.tabSbom', { n: sbom.length })" />
      </q-tabs>

      <q-tab-panels v-model="tab" animated class="ks-tabpanels">
        <q-tab-panel name="trivy" class="q-pa-none">
          <div class="ks-filters">
            <q-btn-toggle v-model="severity" no-caps unelevated dense toggle-color="primary" :options="severityOptions" @update:model-value="reloadTrivy" />
            <q-btn-toggle v-model="fixable" no-caps unelevated dense toggle-color="primary" :options="fixableOptions" @update:model-value="reloadTrivy" />
            <q-input v-model="query" dense outlined debounce="300" clearable class="ks-filters__q" :label="t('ks.findings.search')" @update:model-value="reloadTrivy" />
          </div>
          <ks-state :loading="trivyState.loading.value" :loaded="trivyState.loaded.value" :error="trivyState.error.value" @retry="reloadTrivy" />
          <p v-if="trivy.total > trivy.items.length" class="ks-trivy__note" data-test="truncated">{{ t("ks.findings.truncated", { shown: trivy.items.length, total: trivy.total }) }}</p>
          <q-table flat class="ks-table" :rows="trivyRows" :columns="vulnCols" row-key="id" :pagination="{ rowsPerPage: 25 }" :no-data-label="t('ks.findings.emptyTrivy')">
            <template #body-cell-severity="props">
              <q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td>
            </template>
            <template #body-cell-band="props"><q-td :props="props">{{ t(`ks.security.band.${props.value}`) }}</q-td></template>
            <template #body-cell-due="props"><q-td :props="props" :class="{ 'ks-risk-late': props.row.overdue }">{{ props.value }}<span v-if="props.row.overdue"> · {{ t("ks.security.late") }}</span></q-td></template>
            <template #body-cell-id="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-image="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-fixed="props">
              <q-td :props="props">
                <span v-if="props.value === '—'" class="ks-muted">{{ t("ks.findings.noFix") }}</span>
                <span v-else class="ks-mono">{{ props.value }}</span>
              </q-td>
            </template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="misconfig" class="q-pa-none">
          <p class="ks-trivy__note">{{ t("ks.findings.misconfigNote") }}</p>
          <ks-state :loading="misconfigState.loading.value" :loaded="misconfigState.loaded.value" :error="misconfigState.error.value" @retry="reloadMisconfig" />
          <q-table flat class="ks-table" :rows="misconfigRows" :columns="misconfigCols" row-key="id" :pagination="{ rowsPerPage: 25 }">
            <template #body-cell-severity="props">
              <q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td>
            </template>
            <template #body-cell-id="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-image="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="drift" class="q-pa-none">
          <p class="ks-trivy__note">{{ t("ks.findings.driftNote") }}</p>
          <ks-state :loading="driftState.loading.value" :loaded="driftState.loaded.value" :error="driftState.error.value" @retry="reloadDrift" />
          <p v-if="drift.total > drift.items.length" class="ks-trivy__note" data-test="drift-truncated">{{ t("ks.findings.truncated", { shown: drift.items.length, total: drift.total }) }}</p>
          <q-table flat class="ks-table" :rows="driftRows" :columns="driftCols" row-key="id" :pagination="{ rowsPerPage: 25 }" :no-data-label="t('ks.findings.emptyDrift')">
            <template #body-cell-severity="props">
              <q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td>
            </template>
            <template #body-cell-object="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-field="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-declared="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-live="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="owasp" class="q-pa-none">
          <p class="ks-trivy__note ks-owasp-note">{{ t("ks.findings.owaspNote") }}</p>
          <ks-state :loading="owaspState.loading.value" :loaded="owaspState.loaded.value" :error="owaspState.error.value" @retry="reloadOwasp" />
          <q-table flat class="ks-table" :rows="owasp" :columns="owaspCols" row-key="id" :pagination="{ rowsPerPage: 25 }" :no-data-label="t('ks.findings.emptyOwasp')">
            <template #body-cell-severity="props">
              <q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td>
            </template>
            <template #body-cell-id="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-state="props">
              <q-td :props="props">
                <span v-if="props.value === 'waived'" class="ks-decision ks-decision--approved">{{ t("ks.findings.waived") }}</span>
                <span v-else class="ks-decision">{{ t("ks.findings.openState") }}</span>
              </q-td>
            </template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="sigs" class="q-pa-none">
          <q-table flat class="ks-table" :rows="signatures" :columns="sigCols" row-key="image" :pagination="{ rowsPerPage: 25 }">
            <template #body-cell-verified="props">
              <q-td :props="props">
                <span v-if="props.value" class="ks-sev ks-sev--low">{{ t("ks.findings.verified") }}</span>
                <span v-else class="ks-sev ks-sev--critical">{{ t("ks.findings.failed") }}</span>
              </q-td>
            </template>
            <template #body-cell-image="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
            <template #body-cell-digest="props"><q-td :props="props" class="ks-mono ks-muted">{{ props.value }}</q-td></template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="sbom" class="q-pa-none">
          <q-table flat class="ks-table" :rows="sbom" :columns="sbomCols" row-key="image" :pagination="{ rowsPerPage: 25 }">
            <template #body-cell-image="props"><q-td :props="props" class="ks-mono">{{ props.value }}</q-td></template>
          </q-table>
        </q-tab-panel>
      </q-tab-panels>
    </section>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, ref } from "vue";
import { useRoute } from "vue-router";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import KsRiskTiers from "../components/ks/RiskTiers.vue";
import KsExposurePanel from "../components/ks/ExposurePanel.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { toSboms, toSignatures } from "../services/adapt";
import { core, type ApiFinding, type ApiSecurityOverview, type RiskBand } from "../services/core";
import { Severity } from "../types/ks";

const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const ALL = "all";
const none = { total: 0, items: [] as ApiFinding[] };

export default defineComponent({
  name: "PageFindings",
  components: { KsState, KsRiskTiers, KsExposurePanel },
  setup() {
    const { t } = useI18n();
    const route = useRoute();
    const tab = ref("trivy");
    const cluster = ref<string>(typeof route.query.cluster === "string" ? route.query.cluster : ALL);
    const severity = ref<string>(ALL);
    const fixable = ref<string>(ALL);
    const query = ref<string | null>(typeof route.query.q === "string" ? route.query.q : "");
    loadCoreStatus();

    const clusterParam = () => (cluster.value === ALL ? {} : { cluster: cluster.value });
    const exposureCluster = computed(() => (cluster.value === ALL ? undefined : cluster.value));
    const summaryState = useAsync(() => core.findingsSummary(), null as Awaited<ReturnType<typeof core.findingsSummary>> | null);
    const securityState = useAsync(() => core.securityOverview(clusterParam()), null as ApiSecurityOverview | null);
    const trivyState = useAsync(
      () =>
        core.findings({
          scanner: "trivy",
          kind: "vulnerability", // misconfigurations have their own tab, so this count matches the Overview
          ...clusterParam(),
          ...(severity.value === ALL ? {} : { severity: severity.value }),
          ...(fixable.value === ALL ? {} : { fixable: fixable.value === "yes" }),
          ...(query.value ? { q: query.value } : {}),
        }),
      none
    );
    const misconfigState = useAsync(() => core.findings({ scanner: "trivy", kind: "misconfiguration", limit: 500, ...clusterParam() }), none);
    const driftState = useAsync(() => core.findings({ scanner: "drift", limit: 500, ...clusterParam() }), none);
    // OWASP CVE Lite marks a waived finding as accepted, so both states are needed to show it.
    const owaspState = useAsync(async () => {
      const [open, waived] = await Promise.all([
        core.findings({ scanner: "owasp-cve-lite", status: "open", ...clusterParam() }),
        core.findings({ scanner: "owasp-cve-lite", status: "accepted", ...clusterParam() }),
      ]);
      return [...open.items, ...waived.items];
    }, [] as ApiFinding[]);
    const supplyState = useAsync(async () => {
      const [sig, bom] = await Promise.all([core.findings({ scanner: "cosign" }), core.findings({ scanner: "cyclonedx" })]);
      return [...sig.items, ...bom.items];
    }, [] as ApiFinding[]);

    const empty = { clusters: [], totals: { critical: 0, high: 0, medium: 0, low: 0, info: 0, fixable: 0, accepted: 0, total: 0 }, last_scan: null };
    const summary = computed(() => {
      const t = summaryState.data.value?.trivy ?? empty;
      return cluster.value === ALL ? t : { ...t, clusters: t.clusters.filter((c) => c.cluster === cluster.value) };
    });
    const clusterOptions = computed(() => [
      { label: t("ks.findings.allClusters"), value: ALL },
      ...(summaryState.data.value?.trivy.clusters ?? []).map((c) => ({ label: c.cluster, value: c.cluster })),
    ]);

    const trivy = computed(() => trivyState.data.value);
    // Most urgent remediation timeline first (CISA BOD 26-04), then the earliest due date. Severity is only a tie-break.
    const bandRank: Record<RiskBand, number> = { "3d_forensic": 0, "3d": 1, "14d": 2, "60d": 3, upgrade: 4, unassessed: 5 };
    const trivyRows = computed(() =>
      trivy.value.items
        .map((f) => ({
          id: f.id, severity: f.severity as Severity, vuln: f.vuln_id ?? "—", image: f.target, pkg: f.component ?? "—",
          installed: f.version ?? "—", fixed: f.fixed_version || "—", cluster: f.cluster ?? coreStatus.clusterName,
          band: (f.risk?.band ?? "unassessed") as RiskBand, due: f.risk?.due ?? "—", overdue: !!f.risk?.overdue,
        }))
        .sort((a, b) => bandRank[a.band] - bandRank[b.band] || a.due.localeCompare(b.due) || rank[a.severity] - rank[b.severity])
    );
    const misconfig = computed(() => misconfigState.data.value);
    const misconfigRows = computed(() =>
      misconfig.value.items.map((f) => ({ id: f.id, severity: f.severity as Severity, check: f.vuln_id ?? "—", image: f.target, title: f.title ?? "—", cluster: f.cluster ?? coreStatus.clusterName }))
    );
    const drift = computed(() => driftState.data.value);
    const driftRows = computed(() =>
      drift.value.items.map((f) => ({
        id: f.id, severity: f.severity as Severity, object: f.component ?? "—", field: (f.data.path as string) || t("ks.findings.driftWholeObject"),
        declared: (f.data.declared as string) ?? "—", live: f.data.change === "object-missing" ? t("ks.findings.driftNoObject") : ((f.data.live as string) ?? "—"),
      }))
    );
    const owasp = computed(() =>
      owaspState.data.value.map((f) => ({
        id: f.id, severity: f.severity as Severity, vuln: f.vuln_id ?? "—", pkg: f.component ?? "—", installed: f.version ?? "—", fixed: f.fixed_version || "—",
        state: f.status === "accepted" ? "waived" : "open", reason: (f.data.waiver_reason as string) || "—", source: (f.data.source as string) || f.target,
      }))
    );
    const signatures = computed(() => toSignatures(supplyState.data.value));
    const sbom = computed(() => toSboms(supplyState.data.value));
    const unsigned = computed(() => signatures.value.filter((s) => !s.verified).length);

    const severityOptions = [ALL, "critical", "high", "medium", "low"].map((v) => ({ value: v, label: v === ALL ? t("ks.findings.all") : t(`ks.severity.${v}`) }));
    const fixableOptions = [
      { value: ALL, label: t("ks.findings.all") },
      { value: "yes", label: t("ks.findings.hasFix") },
      { value: "no", label: t("ks.findings.noFix") },
    ];

    const sev = (name: string): QTableColumn => ({ name, label: t("ks.findings.col.severity"), field: "severity", align: "left", sortable: true, sort: (a: Severity, b: Severity) => rank[a] - rank[b] });
    const col = (name: string, label: string, field: string, sortable = false): QTableColumn => ({ name, label: t(`ks.findings.col.${label}`), field, align: "left", sortable });
    const vulnCols: QTableColumn[] = [
      { name: "band", label: t("ks.security.colTimeline"), field: "band", align: "left", sortable: true, sort: (a: RiskBand, b: RiskBand) => bandRank[a] - bandRank[b] },
      { name: "due", label: t("ks.security.colDue"), field: "due", align: "left", sortable: true },
      sev("severity"), col("id", "vuln", "vuln", true), col("image", "image", "image", true), col("pkg", "pkg", "pkg", true),
      col("installed", "installed", "installed"), col("fixed", "fixed", "fixed"), col("cluster", "cluster", "cluster", true),
    ];
    const misconfigCols: QTableColumn[] = [
      sev("severity"), col("id", "check", "check", true), col("image", "image", "image", true), col("title", "title", "title"), col("cluster", "cluster", "cluster", true),
    ];
    const driftCols: QTableColumn[] = [
      sev("severity"), col("object", "object", "object", true), col("field", "field", "field", true), col("declared", "declared", "declared"), col("live", "live", "live"),
    ];
    const owaspCols: QTableColumn[] = [
      sev("severity"), col("id", "vuln", "vuln", true), col("pkg", "pkg", "pkg", true), col("installed", "installed", "installed"),
      col("fixed", "fixed", "fixed"), col("state", "status", "state", true), col("reason", "waiver", "reason"), col("source", "source", "source"),
    ];
    const sigCols: QTableColumn[] = [
      { name: "verified", label: t("ks.findings.col.cosign"), field: "verified", align: "left", sortable: true },
      col("image", "image", "image", true), col("digest", "digest", "digest"), col("identity", "signer", "identity"), col("namespace", "namespace", "namespace", true),
    ];
    const sbomCols: QTableColumn[] = [
      col("image", "image", "image", true), col("format", "format", "format"),
      { name: "components", label: t("ks.findings.col.components"), field: "components", align: "right", sortable: true, format: (v: number) => v.toLocaleString() },
      { name: "licenses", label: t("ks.findings.col.licenses"), field: "licenses", align: "right", sortable: true },
      { name: "generated", label: t("ks.findings.col.generated"), field: "generated", align: "left", sortable: true, format: (v: string) => v.replace("T", " ").slice(0, 16) },
    ];

    const reloadTrivy = () => trivyState.reload();
    const reloadOwasp = () => owaspState.reload();
    const reloadMisconfig = () => misconfigState.reload();
    const reloadDrift = () => driftState.reload();
    const reloadAll = () => Promise.all([summaryState.reload(), securityState.reload(), trivyState.reload(), misconfigState.reload(), driftState.reload(), owaspState.reload(), supplyState.reload()]);
    return {
      t, coreStatus, securityState, exposureCluster, tab, cluster, clusterOptions, severity, fixable, query, severityOptions, fixableOptions, summary, summaryState, trivyState, owaspState, misconfigState, driftState, drift, driftRows, driftCols, reloadDrift,
      trivy, trivyRows, misconfig, misconfigRows, misconfigCols, reloadMisconfig, owasp, signatures, sbom, unsigned, vulnCols, owaspCols, sigCols, sbomCols, reloadTrivy, reloadOwasp, reloadAll,
    };
  },
});
</script>

<style lang="scss">
.ks-tabs {
  border-bottom: 1px solid var(--ks-border);
  color: var(--ks-text-2);

  .q-tab {
    padding: 0 16px;
    min-height: 44px;
  }

  .q-tab__label {
    font-size: 14px;
    font-weight: 600;
  }
}

.ks-tabpanels.q-tab-panels {
  background: transparent;
}

.ks-findings-summary {
  margin-bottom: 16px;
}

.ks-risk-late {
  color: #d92d20;
  font-weight: 600;
}

.ks-clusterpick {
  min-width: 200px;
}

.ks-filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--ks-border);
}

.ks-filters__q {
  min-width: 220px;
  flex: 1;
}

.ks-owasp-note {
  border-bottom: 1px solid var(--ks-border);
}
</style>
