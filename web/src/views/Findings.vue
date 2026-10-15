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
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />
    <div v-if="loaded && !findings.length && !signatures.length && !sbom.length" class="ks-panel ks-state">{{ t("ks.findings.empty") }}</div>

    <section v-if="loaded && (findings.length || signatures.length || sbom.length)" class="ks-panel">
      <q-tabs
        v-model="tab"
        dense
        no-caps
        align="left"
        active-color="primary"
        indicator-color="primary"
        class="ks-tabs"
      >
        <q-tab name="vulns" :label="t('ks.findings.tabVulns', { n: findings.length })" />
        <q-tab name="sigs" :label="t('ks.findings.tabSigs', { n: unsigned })" />
        <q-tab name="sbom" :label="t('ks.findings.tabSbom', { n: sbom.length })" />
      </q-tabs>

      <q-tab-panels v-model="tab" animated class="ks-tabpanels">
        <q-tab-panel name="vulns" class="q-pa-none">
          <q-table flat class="ks-table" :rows="findings" :columns="vulnCols" row-key="id" :pagination="{ rowsPerPage: 25, sortBy: 'severity' }">
            <template #body-cell-severity="props">
              <q-td :props="props"><span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span></q-td>
            </template>
            <template #body-cell-id="props">
              <q-td :props="props" class="ks-mono">{{ props.value }}</q-td>
            </template>
            <template #body-cell-image="props">
              <q-td :props="props" class="ks-mono">{{ props.value }}</q-td>
            </template>
            <template #body-cell-scanners="props">
              <q-td :props="props">
                <span v-for="s in props.value" :key="s" class="ks-tag q-mr-xs">{{ s }}</span>
              </q-td>
            </template>
            <template #body-cell-fixed="props">
              <q-td :props="props">
                <span v-if="props.value === '—'" class="ks-muted">{{ t("ks.findings.noFix") }}</span>
                <span v-else class="ks-mono">{{ props.value }}</span>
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
            <template #body-cell-image="props">
              <q-td :props="props" class="ks-mono">{{ props.value }}</q-td>
            </template>
            <template #body-cell-digest="props">
              <q-td :props="props" class="ks-mono ks-muted">{{ props.value }}</q-td>
            </template>
          </q-table>
        </q-tab-panel>

        <q-tab-panel name="sbom" class="q-pa-none">
          <q-table flat class="ks-table" :rows="sbom" :columns="sbomCols" row-key="image" :pagination="{ rowsPerPage: 25 }">
            <template #body-cell-image="props">
              <q-td :props="props" class="ks-mono">{{ props.value }}</q-td>
            </template>
          </q-table>
        </q-tab-panel>
      </q-tab-panels>
    </section>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, ref } from "vue";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { toFindings, toSboms, toSignatures } from "../services/adapt";
import { core } from "../services/core";
import { Severity } from "../types/ks";

const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default defineComponent({
  name: "PageFindings",
  components: { KsState },
  setup() {
    const { t } = useI18n();
    const tab = ref("vulns");
    loadCoreStatus();
    const { data, loading, loaded, error, reload } = useAsync(async () => (await core.findings()).items, [] as Awaited<ReturnType<typeof core.findings>>["items"]);
    const findings = computed(() => toFindings(data.value));
    const signatures = computed(() => toSignatures(data.value));
    const sbom = computed(() => toSboms(data.value));
    const unsigned = computed(() => signatures.value.filter((s) => !s.verified).length);
    const vulnCols: QTableColumn[] = [
      { name: "severity", label: t("ks.findings.col.severity"), field: "severity", align: "left", sortable: true, sort: (a: Severity, b: Severity) => rank[a] - rank[b] },
      { name: "id", label: t("ks.findings.col.vuln"), field: "id", align: "left", sortable: true },
      { name: "image", label: t("ks.findings.col.image"), field: "image", align: "left", sortable: true },
      { name: "pkg", label: t("ks.findings.col.pkg"), field: "pkg", align: "left", sortable: true },
      { name: "installed", label: t("ks.findings.col.installed"), field: "installed", align: "left" },
      { name: "fixed", label: t("ks.findings.col.fixed"), field: "fixed", align: "left" },
      { name: "namespace", label: t("ks.findings.col.namespace"), field: "namespace", align: "left", sortable: true },
      { name: "scanners", label: t("ks.findings.col.reportedBy"), field: "scanners", align: "left" },
    ];
    const sigCols: QTableColumn[] = [
      { name: "verified", label: t("ks.findings.col.cosign"), field: "verified", align: "left", sortable: true },
      { name: "image", label: t("ks.findings.col.image"), field: "image", align: "left", sortable: true },
      { name: "digest", label: t("ks.findings.col.digest"), field: "digest", align: "left" },
      { name: "identity", label: t("ks.findings.col.signer"), field: "identity", align: "left" },
      { name: "namespace", label: t("ks.findings.col.namespace"), field: "namespace", align: "left", sortable: true },
    ];
    const sbomCols: QTableColumn[] = [
      { name: "image", label: t("ks.findings.col.image"), field: "image", align: "left", sortable: true },
      { name: "format", label: t("ks.findings.col.format"), field: "format", align: "left" },
      { name: "components", label: t("ks.findings.col.components"), field: "components", align: "right", sortable: true, format: (v: number) => v.toLocaleString() },
      { name: "licenses", label: t("ks.findings.col.licenses"), field: "licenses", align: "right", sortable: true },
      { name: "generated", label: t("ks.findings.col.generated"), field: "generated", align: "left", sortable: true, format: (v: string) => v.replace("T", " ").slice(0, 16) },
    ];
    return { t, coreStatus, tab, findings, signatures, sbom, vulnCols, sigCols, sbomCols, unsigned, loading, loaded, error, reload };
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
</style>
