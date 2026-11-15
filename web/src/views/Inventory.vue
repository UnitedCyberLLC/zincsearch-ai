<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.inventory.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.inventory.subtitle") }}</p>
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <template v-if="loaded">
      <dl class="ks-panel ks-inv__totals">
        <div><dt>{{ t("ks.inventory.images") }}</dt><dd class="ks-num" data-test="total-images">{{ data.totals.images.toLocaleString() }}</dd></div>
        <div><dt>{{ t("ks.inventory.clusters") }}</dt><dd class="ks-num">{{ data.totals.clusters.toLocaleString() }}</dd></div>
        <div><dt>{{ t("ks.inventory.signed") }}</dt><dd class="ks-num">{{ data.totals.signed.toLocaleString() }}</dd></div>
        <div><dt>{{ t("ks.inventory.withSbom") }}</dt><dd class="ks-num">{{ data.totals.with_sbom.toLocaleString() }}</dd></div>
      </dl>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.inventory.images") }}</h2>
          <q-input v-model="filter" dense outlined clearable :placeholder="t('ks.inventory.filter')" :aria-label="t('ks.inventory.filter')" data-test="filter" />
        </div>
        <q-table flat class="ks-table" :rows="data.items" :columns="columns" row-key="target" :filter="filter" :pagination="{ rowsPerPage: 25, sortBy: 'critical', descending: true }" :no-data-label="t('ks.inventory.empty')">
          <template #body-cell-target="props">
            <q-td :props="props">
              <router-link :to="{ path: '/findings', query: { q: props.value } }" class="ks-link ks-mono">{{ props.value }}</router-link>
            </q-td>
          </template>
          <template v-for="s in sevs" :key="s" #[`body-cell-${s}`]="props">
            <q-td :props="props" :class="props.value ? `ks-sev--${s}` : 'ks-muted'">{{ props.value.toLocaleString() }}</q-td>
          </template>
          <template #body-cell-signed="props"><q-td :props="props">{{ props.value === true ? t("ks.inventory.yes") : props.value === false ? t("ks.inventory.no") : t("ks.inventory.unknown") }}</q-td></template>
          <template #body-cell-sbom="props"><q-td :props="props">{{ props.value ? t("ks.inventory.yes") : t("ks.inventory.no") }}</q-td></template>
          <template #body-cell-act="props">
            <q-td :props="props" class="text-right"><q-btn flat dense no-caps color="primary" :label="t('ks.inventory.retire')" :data-test="`retire-${props.row.target}`" @click="openRetire(props.row)" /></q-td>
          </template>
        </q-table>
      </section>
    </template>

    <q-dialog v-model="retire.open" persistent>
      <q-card class="ks-inv__dialog">
        <q-card-section>
          <div class="text-h6">{{ t("ks.inventory.retireTitle", { image: retire.target }) }}</div>
          <p class="ks-muted">{{ t("ks.inventory.retireText") }}</p>
          <q-input v-model="retire.reason" type="textarea" autogrow outlined :label="t('ks.risk.reasonLabel')" :hint="t('ks.risk.reasonHint')" data-test="retire-reason" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" @click="retire.open = false" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.inventory.retire')" :disable="retire.reason.trim().length < 10" :loading="retire.busy" data-test="retire-submit" @click="submitRetire" />
        </q-card-actions>
      </q-card>
    </q-dialog>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { useQuasar } from "quasar";
import { defineComponent, reactive, ref } from "vue";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ApiInventory } from "../services/core";

const EMPTY: ApiInventory = { items: [], totals: { images: 0, clusters: 0, signed: 0, with_sbom: 0 } };

export default defineComponent({
  name: "PageInventory",
  components: { KsState },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const { data, loading, error, loaded, reload } = useAsync(() => core.inventory(), EMPTY);
    const filter = ref("");
    const sevs = ["critical", "high", "medium", "low"] as const;
    const col = (name: string, label: string, align: "left" | "right" = "left", sortable = true): QTableColumn => ({ name, label, field: name, align, sortable });
    const columns: QTableColumn[] = [
      col("target", t("ks.inventory.col.image")),
      col("cluster", t("ks.inventory.col.cluster")),
      ...sevs.map((s) => col(s, t(`ks.severity.${s}`), "right")),
      col("fixable", t("ks.inventory.col.fixable"), "right"),
      col("accepted", t("ks.inventory.col.accepted"), "right"),
      col("packages", t("ks.inventory.col.packages"), "right"),
      { ...col("last_scan", t("ks.inventory.col.scanned")), format: (v: string | null) => (v ? v.slice(0, 16).replace("T", " ") : "—") },
      col("signed", t("ks.inventory.col.signature")),
      col("sbom", t("ks.inventory.col.sbom")),
      { name: "act", label: "", field: "target", align: "right" },
    ];
    const retire = reactive({ open: false, target: "", cluster: "", reason: "", busy: false });
    const openRetire = (row: { target: string; cluster: string }) => Object.assign(retire, { open: true, target: row.target, cluster: row.cluster, reason: "" });
    const submitRetire = async () => {
      retire.busy = true;
      try {
        const r = await core.retireImage({ target: retire.target, reason: retire.reason.trim(), cluster: retire.cluster });
        retire.open = false;
        $q.notify({ message: t("ks.inventory.retired", { n: r.retired }), color: "dark", position: "bottom-right" });
      } catch (e: any) {
        $q.notify({ message: String(e?.response?.data?.detail || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
      } finally {
        retire.busy = false;
      }
      await reload();
    };
    return { t, data, loading, error, loaded, reload, filter, sevs, columns, retire, openRetire, submitRetire };
  },
});
</script>

<style lang="scss">
.ks-inv__dialog {
  min-width: min(520px, 92vw);
}

.ks-inv__totals {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 16px;
  margin: 0 0 16px;
  padding: 16px;

  dt { font-size: 12px; font-weight: 600; color: var(--ks-text-2); }
  dd { margin: 2px 0 0; }
  dd.ks-num { font-size: 28px; line-height: 34px; font-weight: 700; }
}
</style>
