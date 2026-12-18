<template>
  <q-page class="ks-page" data-cy="observability-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.observability.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.observability.subtitle", { hours }) }}
        </p>
      </div>
      <div class="ks-pagehead__acts">
        <q-btn-toggle
          v-model="hours"
          no-caps
          unelevated
          toggle-color="primary"
          :options="windows"
          :aria-label="t('ks.observability.window')"
          data-cy="window"
        />
        <q-btn
          outline
          no-caps
          color="primary"
          icon="open_in_new"
          :label="t('ks.observability.mlflow')"
          :href="mlflowUrl"
          target="_blank"
          rel="noopener noreferrer"
          data-cy="open-mlflow"
        />
      </div>
    </header>

    <ks-state
      :loading="q.loading.value"
      :loaded="loaded"
      :error="q.error.value"
      @retry="q.reload"
    />

    <template v-if="loaded">
      <section
        class="ks-panel ks-kpis"
        :aria-label="t('ks.observability.title')"
        data-cy="kpis"
      >
        <div v-for="k in kpis" :key="k.id" class="ks-kpi">
          <div class="ks-kpi__label">{{ k.label }}</div>
          <div class="ks-kpi__value" :data-cy="`kpi-${k.id}`">
            {{ k.value }}
          </div>
        </div>
      </section>

      <section class="ks-panel q-mt-md" data-cy="models">
        <header class="ks-panel__head">
          <h2 class="ks-panel__title">
            {{ t("ks.observability.modelsTitle") }}
          </h2>
        </header>
        <p class="ks-obs-note">{{ t("ks.observability.modelsNote") }}</p>
        <q-table
          flat
          class="ks-table"
          :rows="data.models"
          :columns="modelCols"
          row-key="key"
          :pagination="{ rowsPerPage: 25 }"
          :no-data-label="t('ks.observability.none')"
          hide-pagination
        >
          <template #body-cell-model="p"
            ><q-td :props="p"
              ><span class="ks-mono">{{ p.row.model }}</span></q-td
            ></template
          >
          <template #body-cell-invalid="p"
            ><q-td :props="p"
              ><span :class="{ 'ks-obs-warn': p.row.invalid > 0 }">{{
                p.row.invalid
              }}</span></q-td
            ></template
          >
          <template #body-cell-errors="p"
            ><q-td :props="p"
              ><span :class="{ 'ks-obs-bad': p.row.errors > 0 }">{{
                p.row.errors
              }}</span></q-td
            ></template
          >
        </q-table>
      </section>

      <section class="ks-panel q-mt-md" data-cy="k8sgpt">
        <header class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.observability.k8sgptTitle") }}</h2>
        </header>
        <p class="ks-obs-note">{{ t("ks.observability.k8sgptNote") }}</p>
        <p v-if="!data.k8sgpt || !data.k8sgpt.last_seen" class="ks-muted">
          {{ t("ks.observability.k8sgptNever") }}
        </p>
        <template v-else>
          <p data-cy="k8sgpt-last">
            {{ t("ks.observability.k8sgptLast", { when: ago(data.k8sgpt.last_seen) }) }}
          </p>
          <ul data-cy="k8sgpt-severity">
            <li v-for="(n, sev) in data.k8sgpt.open_by_severity" :key="sev">
              {{ sev }}: {{ n }}
            </li>
          </ul>
        </template>
        <p v-if="data.k8sgpt && data.k8sgpt.skipped_runs.length" class="ks-obs-bad" data-cy="k8sgpt-skips">
          {{ t("ks.observability.k8sgptSkips") }}: {{ data.k8sgpt.skipped_runs.length }}
          ({{ data.k8sgpt.skipped_runs[0].reason }}, {{ ago(data.k8sgpt.skipped_runs[0].at) }})
        </p>
        <p v-else class="ks-muted">{{ t("ks.observability.k8sgptNoSkips") }}</p>
        <p v-if="data.summary.agents_stale" class="ks-obs-note" data-cy="stale-agents">
          {{ t("ks.observability.staleAgents", { n: data.summary.agents_stale }) }}
        </p>
      </section>

      <section class="ks-panel q-mt-md" data-cy="tools">
        <header class="ks-panel__head">
          <h2 class="ks-panel__title">
            {{ t("ks.observability.toolsTitle") }}
          </h2>
        </header>
        <p class="ks-obs-note">{{ t("ks.observability.toolsNote") }}</p>
        <q-table
          flat
          class="ks-table"
          :rows="data.tools"
          :columns="toolCols"
          row-key="key"
          :pagination="{ rowsPerPage: 25 }"
          :no-data-label="t('ks.observability.none')"
          hide-pagination
        >
          <template #body-cell-tool="p"
            ><q-td :props="p"
              ><span class="ks-mono">{{ p.row.tool }}</span></q-td
            ></template
          >
          <template #body-cell-rejected="p"
            ><q-td :props="p"
              ><span :class="{ 'ks-obs-warn': p.row.rejected > 0 }">{{
                p.row.rejected
              }}</span></q-td
            ></template
          >
          <template #body-cell-errors="p"
            ><q-td :props="p"
              ><span :class="{ 'ks-obs-bad': p.row.errors > 0 }">{{
                p.row.errors
              }}</span></q-td
            ></template
          >
        </q-table>
      </section>

      <section class="ks-panel q-mt-md" data-cy="writes">
        <header class="ks-panel__head">
          <h2 class="ks-panel__title">
            {{ t("ks.observability.writesTitle") }}
          </h2>
        </header>
        <q-table
          flat
          class="ks-table"
          :rows="data.writes"
          :columns="writeCols"
          row-key="key"
          :pagination="{ rowsPerPage: 25 }"
          :no-data-label="t('ks.observability.none')"
          hide-pagination
        />
      </section>

      <section class="ks-panel q-mt-md" data-cy="recent">
        <header class="ks-panel__head">
          <h2 class="ks-panel__title">
            {{ t("ks.observability.recentTitle") }}
          </h2>
        </header>
        <q-table
          flat
          class="ks-table"
          :rows="data.recent"
          :columns="recentCols"
          row-key="key"
          :pagination="{ rowsPerPage: 40 }"
          :no-data-label="t('ks.observability.none')"
          hide-pagination
        >
          <template #body-cell-source="p"
            ><q-td :props="p"
              ><span class="ks-badge">{{
                t(`ks.observability.source.${p.row.source}`)
              }}</span></q-td
            ></template
          >
          <template #body-cell-outcome="p"
            ><q-td :props="p"
              ><span :class="outcomeClass(p.row.outcome)">{{
                p.row.outcome
              }}</span></q-td
            ></template
          >
        </q-table>
      </section>
    </template>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ApiAgentObservability } from "../services/core";

const EMPTY: ApiAgentObservability = {
  hours: 24,
  summary: {
    model_calls: 0,
    model_ok: 0,
    mcp_calls: 0,
    mcp_ok: 0,
    mcp_tools_used: 0,
    agents_online: 0,
  },
  k8sgpt: { open_by_severity: {}, last_seen: null, skipped_runs: [] },
  models: [],
  tools: [],
  writes: [],
  agents: [],
  recent: [],
};

// Time since an ISO timestamp, as 12s, 5m, 3h or 2d.
export const ago = (iso: string | null | undefined): string => {
  if (!iso) return "—";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return `${Math.round(s)}s`;
  if (s < 5400) return `${Math.round(s / 60)}m`;
  if (s < 129600) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86400)}d`;
};
export const ms = (v: number | null | undefined): string =>
  v == null ? "—" : v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${v} ms`;
export const pct = (a: number, b: number): string =>
  b ? `${Math.round((a / b) * 100)}%` : "—";

export default defineComponent({
  name: "PageAgentObservability",
  components: { KsState },
  setup() {
    const { t } = useI18n();
    const hours = ref(24);
    const q = useAsync(() => core.agentObservability(hours.value), EMPTY);
    watch(hours, () => q.reload());
    const data = computed<ApiAgentObservability>(() => {
      const d = q.data.value;
      // rows need a stable key for the table
      return {
        ...d,
        models: d.models.map((m) => ({ ...m, key: `${m.kind}/${m.model}` })),
        tools: d.tools.map((x) => ({ ...x, key: `${x.server}/${x.tool}` })),
        writes: d.writes.map((w) => ({ ...w, key: `${w.actor}/${w.action}` })),
        recent: d.recent.map((r, i) => ({ ...r, key: `${i}-${r.at}` })),
      } as ApiAgentObservability;
    });
    const loaded = computed(() => q.loaded.value);
    const windows = computed(() =>
      [1, 6, 24, 168].map((n) => ({
        value: n,
        label: n === 168 ? "7 d" : t("ks.observability.hours", { n }),
      }))
    );
    const kpis = computed(() => {
      const s = data.value.summary;
      return [
        {
          id: "model-calls",
          label: t("ks.observability.kpiModelCalls"),
          value: s.model_calls,
        },
        {
          id: "model-ok",
          label: t("ks.observability.kpiModelOk"),
          value: pct(s.model_ok, s.model_calls),
        },
        {
          id: "mcp-calls",
          label: t("ks.observability.kpiMcpCalls"),
          value: s.mcp_calls,
        },
        {
          id: "mcp-tools",
          label: t("ks.observability.kpiMcpTools"),
          value: s.mcp_tools_used,
        },
        {
          id: "agents",
          label: t("ks.observability.kpiAgents"),
          value: s.agents_online,
        },
        {
          id: "k8sgpt",
          label: t("ks.observability.kpiK8sgpt"),
          value: s.k8sgpt_open ?? 0,
        },
      ];
    });
    const col = (
      name: string,
      label: string,
      field: any,
      extra: Partial<QTableColumn> = {}
    ): QTableColumn => ({
      name,
      label,
      field,
      align: "left",
      sortable: true,
      ...extra,
    });
    const num = (
      name: string,
      label: string,
      field: any,
      extra: Partial<QTableColumn> = {}
    ): QTableColumn => col(name, label, field, { align: "right", ...extra });
    const modelCols = computed<QTableColumn[]>(() => [
      col("kind", t("ks.observability.colJob"), "kind"),
      col("model", t("ks.observability.colModel"), "model"),
      num("calls", t("ks.observability.colCalls"), "calls"),
      num("ok", t("ks.observability.colValid"), "ok"),
      num("invalid", t("ks.observability.colInvalid"), "invalid"),
      num("timeouts", t("ks.observability.colTimeouts"), (r: any) => r.timeouts ?? 0),
      num("fallbacks", t("ks.observability.colFallbacks"), (r: any) => r.fallbacks ?? 0),
      num("errors", t("ks.observability.colErrors"), "errors"),
      num("p50_ms", t("ks.observability.colP50"), (r: any) => r.p50_ms, {
        format: (v: number) => ms(v),
      }),
      num("p95_ms", t("ks.observability.colP95"), (r: any) => r.p95_ms, {
        format: (v: number) => ms(v),
      }),
      num("last_at", t("ks.observability.colLast"), "last_at", {
        format: (v: string) => ago(v),
      }),
    ]);
    const toolCols = computed<QTableColumn[]>(() => [
      col("server", t("ks.observability.colServer"), "server"),
      col("tool", t("ks.observability.colTool"), "tool"),
      num("calls", t("ks.observability.colCalls"), "calls"),
      num("ok", t("ks.observability.colValid"), "ok"),
      num("rejected", t("ks.observability.colRejected"), "rejected"),
      num("errors", t("ks.observability.colErrors"), "errors"),
      num("p50_ms", t("ks.observability.colP50"), (r: any) => r.p50_ms, {
        format: (v: number) => ms(v),
      }),
      num("callers", t("ks.observability.colCallers"), "callers"),
      num("last_at", t("ks.observability.colLast"), "last_at", {
        format: (v: string) => ago(v),
      }),
    ]);
    const writeCols = computed<QTableColumn[]>(() => [
      col("actor", t("ks.observability.colActor"), "actor"),
      col("action", t("ks.observability.colAction"), "action"),
      num("n", t("ks.observability.colCount"), "n"),
      num("last_at", t("ks.observability.colLast"), "last_at", {
        format: (v: string) => ago(v),
      }),
    ]);
    const recentCols = computed<QTableColumn[]>(() => [
      col("at", t("ks.observability.colWhen"), "at", {
        format: (v: string) => ago(v),
      }),
      col("source", t("ks.observability.colSource"), "source"),
      col("what", t("ks.observability.colWhat"), "what"),
      col("actor", t("ks.observability.colActor"), "actor"),
      col("outcome", t("ks.observability.colOutcome"), "outcome"),
      num("latency_ms", t("ks.observability.colP50"), "latency_ms", {
        format: (v: number | null) => ms(v),
      }),
    ]);
    const outcomeClass = (o: string) =>
      o === "ok"
        ? ""
        : o === "rejected" || o === "invalid_output"
        ? "ks-obs-warn"
        : "ks-obs-bad";
    // MLflow on its NodePort, same host as this console; the experiment holds the agent traces.
    const mlflowUrl = `${window.location.protocol}//${window.location.hostname}:30500/#/experiments/4/traces`;
    return {
      t,
      ago,
      hours,
      q,
      data,
      loaded,
      windows,
      kpis,
      modelCols,
      toolCols,
      writeCols,
      recentCols,
      outcomeClass,
      mlflowUrl,
    };
  },
});
</script>

<style scoped lang="scss">
.ks-pagehead__acts {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.ks-obs-note {
  margin: 0 16px 8px;
  color: var(--ks-text-2);
  font-size: 13px;
}
.ks-obs-warn {
  color: var(--ks-sev-medium);
  font-weight: 600;
}
.ks-obs-bad {
  color: var(--ks-sev-high);
  font-weight: 600;
}
.ks-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--ks-border-strong);
}
</style>
