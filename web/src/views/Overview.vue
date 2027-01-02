<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.overview.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.overview.subtitle", { cluster: coreStatus.clusterName, window: windowLabel }) }}
          <template v-if="coreStatus.demo"> · <span class="ks-synthetic">{{ t("ks.synthetic") }}</span></template>
        </p>
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <section v-if="loaded" class="ks-panel ks-kpis" :aria-label="t('ks.overview.indicators')">
      <div v-for="k in kpis" :key="k.id" class="ks-kpi">
        <div class="ks-kpi__label">{{ t(`ks.overview.kpi.${k.id}.label`) }}</div>
        <div class="ks-kpi__row">
          <span class="ks-kpi__value ks-num">{{ k.value }}</span>
          <ks-sparkline
            v-if="k.trend"
            :values="k.trend"
            :color="toneColor(k.tone)"
            :mark-index="-1"
            :label="t('ks.overview.trend', { label: t(`ks.overview.kpi.${k.id}.label`), window: windowLabel })"
          />
        </div>
        <div class="ks-kpi__delta">{{ k.delta }}</div>
      </div>
    </section>

    <ks-risk-tiers v-if="loaded && risk" :overview="risk" :limit="5" class="ks-trivy-panel" />
    <p v-if="loaded && risk" class="ks-trivy__note ks-trivy-panel">
      <router-link to="/security" class="ks-link" data-test="to-security">{{ t("ks.overview.openSecurity") }}</router-link>
    </p>
    <ks-risk-trend v-if="loaded" :trend="trend" :days="trendDays" class="ks-trivy-panel" @range="setTrendRange" />

    <div v-if="loaded" class="ks-grid ks-grid--brief">
      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.briefing") }}</h2>
          <span v-if="briefing" class="ks-panel__meta">
            {{ t("ks.overview.generated", { model: briefing.model, time: timeOf(briefing.generatedAt), window: windowLabel }) }}
          </span>
        </div>
        <div class="ks-panel__body">
          <p v-if="!briefing" class="ks-muted">{{ t("ks.overview.noBriefing") }}</p>
          <ol v-else class="ks-brief">
            <li v-for="(s, i) in briefing.sentences" :key="i">
              <span>{{ s.text }}</span>
              <router-link
                v-if="s.alert"
                class="ks-evidence"
                :to="{ path: '/alerts', query: { id: s.alert } }"
                :aria-label="t('ks.overview.evidenceFor', { text: s.text })"
              >{{ s.alert.replace("ALT-", "") }}·{{ s.key }}</router-link>
              <router-link
                v-else-if="s.kind === 'security' || s.kind === 'radar'"
                class="ks-evidence"
                to="/findings"
                :aria-label="t('ks.overview.evidenceFor', { text: s.text })"
              >{{ t("ks.overview.viewFindings") }}</router-link>
              <router-link
                v-else-if="s.query"
                class="ks-evidence"
                :to="{ path: '/search', query: { q: s.query } }"
                :aria-label="t('ks.overview.evidenceFor', { text: s.text })"
              >{{ t("ks.overview.baseline") }}</router-link>
            </li>
          </ol>
          <p v-if="briefing" class="ks-brief__note">
            {{ t("ks.overview.note") }}
          </p>
        </div>
      </section>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.bySeverity") }}</h2>
          <span class="ks-panel__meta">{{ t("ks.overview.per30", { bucket: bucketLabel }) }}</span>
        </div>
        <div class="ks-panel__body ks-chart">
          <apexchart
            :type="settings.charts.overviewType"
            :height="settings.charts.height === 'compact' ? 180 : 236"
            :options="chartOptions"
            :series="chartSeries"
          />
        </div>
      </section>
    </div>

    <div v-if="loaded" class="ks-grid ks-grid--three">
      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.namespaces") }}</h2>
          <router-link to="/search" class="ks-link">{{ t("ks.discover.title") }}</router-link>
        </div>
        <table class="ks-simple">
          <thead>
            <tr>
              <th>{{ t("ks.overview.namespace") }}</th>
              <th class="num">{{ t("ks.overview.alerts") }}</th>
              <th class="num">{{ t("ks.overview.events") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="n in namespaces" :key="n.name">
              <td><span class="ks-tag">{{ n.name }}</span></td>
              <td class="num">{{ n.alerts_open }}</td>
              <td class="num">{{ n.alerts_in_window }}</td>
            </tr>
            <tr v-if="!namespaces.length">
              <td colspan="3" class="ks-muted">{{ t("ks.overview.noNamespaces") }}</td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.supply") }}</h2>
          <router-link to="/findings" class="ks-link">{{ t("menu.findings") }}</router-link>
        </div>
        <dl class="ks-facts">
          <div>
            <dt>{{ t("ks.overview.signedImages") }}</dt>
            <dd class="ks-num">{{ supply.signed }} <span>/ {{ supply.signed_total }}</span></dd>
          </div>
          <div>
            <dt>{{ t("ks.overview.sbomComponents") }}</dt>
            <dd class="ks-num">{{ supply.sbom_components.toLocaleString() }}</dd>
          </div>
          <div>
            <dt>{{ t("ks.overview.lastScan") }}</dt>
            <dd class="ks-num">{{ supply.last_scan ? timeOf(supply.last_scan) + " UTC" : "—" }}</dd>
          </div>
        </dl>
      </section>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.approvalsTitle") }}</h2>
          <router-link to="/approvals" class="ks-link">{{ t("ks.overview.allApprovals") }}</router-link>
        </div>
        <p v-if="!pending.length" class="ks-panel__body ks-muted">{{ t("ks.approvals.nonePending") }}</p>
        <ul class="ks-approvals">
          <li v-for="a in pending" :key="a.id">
            <div class="ks-approvals__what">{{ a.action }}</div>
            <div class="ks-approvals__meta">
              {{ a.alert ? a.alert + " · " : "" }}{{ a.scope }} · {{ t("ks.overview.requested", { time: timeOf(a.requested) }) }}
            </div>
            <div class="ks-approvals__acts">
              <q-btn
                outline
                no-caps
                color="primary"
                :label="t('ks.overview.review')"
                :to="{ path: '/approvals', query: { id: a.id } }"
              />
            </div>
          </li>
        </ul>
      </section>
    </div>
  </q-page>
</template>

<script lang="ts">
import { computed, defineComponent, ref, watch } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import { collapseQuiet } from "../services/briefing";
import { useStore } from "vuex";
import KsSparkline from "../components/ks/Sparkline.vue";
import KsState from "../components/ks/KsState.vue";
import KsRiskTiers from "../components/ks/RiskTiers.vue";
import KsRiskTrend from "../components/ks/RiskTrend.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { alertId, ageText, toApproval } from "../services/adapt";
import { core, type ApiOverview, type ApiSecurityOverview } from "../services/core";
import { SEVERITIES, timeOf } from "../types/ks";
import { relativeFor } from "../utils/timeRange";
import { PALETTES, settings } from "../composables/useSettings";

const chartColors: Record<string, string> = {
  critical: "#e5534b",
  high: "#f0883e",
  medium: "#e3b341",
  low: "#3fb27f",
  info: "#8b96a8",
};

const HOURS: Record<string, number> = { "1h": 1, "6h": 6, "24h": 24, "7d": 168 };
const EMPTY: ApiOverview = {
  window: { hours: 6, start: "", end: "" },
  alerts_open: {},
  alerts_open_total: 0,
  pending_approvals: 0,
  oldest_pending: null,
  findings: {
    open_by_severity: {},
    open_by_scanner: {},
    signatures: { verified: 0, total: 0 },
    fixable: 0,
    trivy: { clusters: [], totals: { critical: 0, high: 0, medium: 0, low: 0, info: 0, fixable: 0, accepted: 0, total: 0 }, last_scan: null },
  },
  supply: { signed: 0, signed_total: 0, sbom_components: 0, last_scan: null },
  timeline: { buckets: [], series: {} },
  namespaces: [],
  briefing: null,
  demo_data: false,
};

export default defineComponent({
  name: "PageOverview",
  components: { KsSparkline, KsState, KsRiskTiers, KsRiskTrend },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const store = useStore();

    const range = computed(() => relativeFor(store.state.timeRange).value);
    const hours = computed(() => HOURS[range.value] || 6);
    const windowLabel = computed(() => relativeFor(store.state.timeRange).label);

    const server = ref<{ ingest?: { state: string; age_seconds?: number; accepted_since_start: number; series?: number[] } } | null>(null);
    const pendingRows = ref<ReturnType<typeof toApproval>[]>([]);

    const { data, loading, error, loaded, reload: reloadOverview } = useAsync(
      async () => {
        const [o, st, ap] = await Promise.all([
          core.overview(hours.value),
          core.serverStatus().catch(() => null),
          core.approvals({ status: "pending", limit: 5 }).catch(() => []),
        ]);
        server.value = st as any;
        pendingRows.value = ap.map(toApproval);
        return o;
      },
      EMPTY
    );
    // The trend has its own range and a failure here must not blank the Overview.
    const trend = ref<Awaited<ReturnType<typeof core.securityTrend>> | null>(null);
    const trendDays = ref(30);
    const loadTrend = async () => {
      try { trend.value = await core.securityTrend(trendDays.value); } catch { trend.value = null; }
    };
    const setTrendRange = (d: number) => { trendDays.value = d; void loadTrend(); };
    void loadTrend();
    // The headline counts come from the BOD 26-04 timelines. Like the trend, a failure here must not blank the Overview.
    const risk = ref<ApiSecurityOverview | null>(null);
    const loadRisk = async () => {
      try { risk.value = await core.securityOverview(); } catch { risk.value = null; }
    };
    void loadRisk();
    const reload = async () => {
      await Promise.all([reloadOverview(), loadCoreStatus(true), loadTrend(), loadRisk()]);
    };
    loadCoreStatus();
    watch(hours, reload);

    const toneColor = (tone: string) =>
      tone === "action" ? "var(--ks-action)" : tone === "info" ? "var(--ks-text-2)" : `var(--ks-chart-${tone})`;


    // Findings that must be fixed within 14 days (or sooner) under CISA BOD 26-04, with how many are late and what waits.
    const riskKpi = (o: ApiOverview) => {
      const r = risk.value;
      const unscanned = o.findings.trivy.totals.unscanned ?? 0;
      const gap = unscanned ? ` · ${t("ks.overview.delta.unscanned", { n: unscanned })}` : "";
      if (!r) return { id: "vulns", value: "—", delta: t("ks.overview.delta.vulnsNone") + gap, trend: null, tone: unscanned ? "high" : "info" };
      const n = (b: string) => r.bands.find((x) => x.band === b)?.findings ?? 0;
      const soon = n("3d_forensic") + n("3d") + n("14d");
      const late = r.bands.reduce((a, x) => a + x.overdue, 0);
      const unassessed = n("unassessed");
      const delta = t("ks.overview.delta.vulns", { late, d60: n("60d").toLocaleString(), upgrade: n("upgrade").toLocaleString() })
        + (unassessed ? ` · ${t("ks.overview.delta.vulnsUnassessed", { n: unassessed })}` : "") + gap;
      // Never neutral while part of the estate is unscanned or unassessed: a low count is not an all-clear then.
      return { id: "vulns", value: soon.toLocaleString(), delta, trend: null, tone: late ? "critical" : soon || unassessed || unscanned ? "high" : "info" };
    };
    const kpis = computed(() => {
      const o = data.value;
      const crit = o.alerts_open.critical || 0;
      const high = o.alerts_open.high || 0;
      const ing = server.value?.ingest;
      const age = ing?.age_seconds != null ? ageText(ing.age_seconds) : "";
      const ingestDelta =
        !ing || ing.state === "never"
          ? t("ks.overview.delta.ingestNever")
          : ing.state === "stale"
          ? t("ks.overview.delta.ingestStale", { age })
          : t("ks.overview.delta.ingestOk", { age });
      // Writes accepted in each 5-minute bucket of the last hour, from the server. A flat zero line says nothing, so draw none.
      const raw = ing?.series;
      const ingestSeries = raw && raw.length > 1 && raw.some((n) => n > 0) ? raw : null;
      const sig = o.supply;
      const unverified = sig.signed_total - sig.signed;
      const cumulative: number[] = [];
      let run = 0;
      for (let i = 0; i < o.timeline.buckets.length; i++) {
        run += SEVERITIES.reduce((n, s) => n + (o.timeline.series[s]?.[i] || 0), 0);
        cumulative.push(run);
      }
      const oldest = o.oldest_pending ? ageText((Date.now() - new Date(o.oldest_pending).getTime()) / 1000) : "";
      return [
        { id: "alerts", value: String(o.alerts_open_total), delta: t("ks.overview.delta.alerts", { critical: crit, high }), trend: cumulative.length > 1 ? cumulative : null, tone: crit ? "critical" : high ? "high" : "info" },
        { id: "ingest", value: (ing?.accepted_since_start ?? 0).toLocaleString(), delta: ingestDelta, trend: ingestSeries, tone: ing?.state === "stale" ? "critical" : "info" },
        { id: "approvals", value: String(o.pending_approvals), delta: o.pending_approvals ? t("ks.overview.delta.approvalsOldest", { age: oldest }) : t("ks.overview.delta.approvalsNone"), trend: null, tone: "action" },
        { id: "signed", value: sig.signed_total ? `${sig.signed} / ${sig.signed_total}` : "—", delta: !sig.signed_total ? t("ks.overview.delta.signedNone") : unverified ? t("ks.overview.delta.signedSome", { n: unverified }) : t("ks.overview.delta.signedAll"), trend: null, tone: unverified ? "high" : "info" },
        riskKpi(o),
      ];
    });

    const bucketMinutes = computed(() => (hours.value * 60) / 12);
    const bucketLabel = computed(() => (bucketMinutes.value >= 120 ? `${Math.round(bucketMinutes.value / 60)} h` : `${Math.round(bucketMinutes.value)} min`));
    const labelFor = (iso: string) => (hours.value > 24 ? iso.slice(5, 10) + " " + iso.slice(11, 13) + "h" : timeOf(iso));

    const briefing = computed(() => {
      const b = data.value.briefing;
      if (!b) return null;
      return {
        model: b.model === "seed-demo" ? t("ks.synthetic").toLowerCase() : b.model,
        generatedAt: b.generated_at,
        // A quiet window makes the model repeat "no incidents" in several wordings. Show that once, and not at all
        // when there is something real to report.
        sentences: collapseQuiet(b.sentences).map((s, i) => ({
          text: s.text,
          alert: s.alert_id ? alertId(s.alert_id) : "",
          key: `E${i + 1}`,
          kind: s.kind ?? "logs",
          query: s.alert_id || s.kind === "security" || s.kind === "radar" ? "" : "level:(error OR warn)",
        })),
      };
    });

    const chartSeries = computed(() =>
      SEVERITIES.map((s) => ({ name: t(`ks.severity.${s}`), data: data.value.timeline.series[s] || [] }))
    );

    const chartOptions = computed(() => {
      const dark = $q.dark.isActive;
      const text = dark ? "#a9b3c1" : "#4f5b6d";
      const grid = dark ? "#2a2f38" : "#dfe3e9";
      return {
        chart: { stacked: settings.charts.overviewType !== "line", toolbar: { show: false }, background: "transparent", fontFamily: "Open Sans Variable, Open Sans, sans-serif", animations: { enabled: false } },
        theme: { mode: dark ? "dark" : "light" },
        colors: PALETTES[settings.charts.palette],
        stroke: { width: settings.charts.overviewType === "bar" ? 0 : 2, curve: "smooth" },
        fill: { opacity: settings.charts.overviewType === "area" ? 0.35 : 1 },
        plotOptions: { bar: { columnWidth: "62%" } },
        dataLabels: { enabled: settings.charts.labels },
        legend: { position: "top", horizontalAlign: "left", fontSize: "12px", labels: { colors: text }, markers: { width: 8, height: 8, radius: 8 } },
        grid: { borderColor: grid, strokeDashArray: 0 },
        xaxis: { categories: data.value.timeline.buckets.map(labelFor), labels: { style: { colors: text, fontSize: "11px" } }, axisBorder: { color: grid }, axisTicks: { color: grid } },
        yaxis: { tickAmount: 3, labels: { style: { colors: text, fontSize: "11px" } } },
        tooltip: { theme: dark ? "dark" : "light" },
      };
    });

    return {
      t, coreStatus, kpis, briefing, namespaces: computed(() => data.value.namespaces), supply: computed(() => data.value.supply),
      risk, trend, trendDays, setTrendRange,
      pending: pendingRows, chartSeries, chartOptions, settings, toneColor, timeOf, windowLabel, bucketLabel,
      loading, loaded, error, reload,
    };
  },
});
</script>

<style lang="scss">
.ks-trivy-panel {
  margin-bottom: 16px;
}

.ks-page {
  padding: 20px 24px 32px;
  max-width: 1680px;
}

.ks-pagehead {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 16px;
}

.ks-pagehead__sub {
  margin: 2px 0 0;
  font-size: 13px;
  color: var(--ks-text-2);
}

.ks-synthetic {
  display: inline-block;
  padding: 0 6px;
  border: 1px dashed var(--ks-border-strong);
  border-radius: 4px;
  font-size: 12px;
  color: var(--ks-text-2);
}

.ks-kpis {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  margin-bottom: 16px;
}

.ks-kpi {
  padding: 12px 16px 14px;
  border-right: 1px solid var(--ks-border);

  &:last-child {
    border-right: 0;
  }
}

.ks-kpi__label {
  font-size: 13px;
  color: var(--ks-text-2);
}

.ks-kpi__row {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  margin-top: 4px;
}

.ks-kpi__value {
  font-size: 28px;
  font-weight: 600;
  line-height: 34px;
  white-space: nowrap;
}

.ks-kpi__delta {
  margin-top: 2px;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-grid {
  display: grid;
  gap: 16px;
  margin-bottom: 16px;
}

.ks-grid--brief {
  grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
}

.ks-grid--three {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.ks-brief {
  margin: 0;
  padding: 0 0 0 20px;
  font-size: 15px;
  line-height: 24px;
  max-width: 72ch;

  li + li {
    margin-top: 8px;
  }

  li::marker {
    color: var(--ks-text-3);
    font-size: 13px;
  }
}

a.ks-evidence {
  text-decoration: none;
}

.ks-brief__note {
  margin: 16px 0 0;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-chart {
  padding: 4px 8px 0;
}

.ks-link {
  font-size: 13px;
  font-weight: 600;
  color: var(--ks-action);
  text-decoration: none;

  &:hover {
    text-decoration: underline;
    text-underline-offset: 3px;
  }
}

.ks-simple {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;

  th {
    text-align: left;
    font-size: 12px;
    font-weight: 600;
    color: var(--ks-text-3);
    padding: 10px 16px 6px;
  }

  td {
    padding: 8px 16px;
    border-top: 1px solid var(--ks-border);
    font-variant-numeric: tabular-nums;
  }

  .num {
    text-align: right;
  }

  .ks-up {
    color: var(--ks-text);
    font-weight: 700;
  }
}

.ks-facts {
  margin: 0;
  padding: 4px 16px 12px;

  div {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    padding: 9px 0;
    border-bottom: 1px solid var(--ks-border);

    &:last-child {
      border-bottom: 0;
    }
  }

  dt {
    font-size: 13px;
    color: var(--ks-text-2);
  }

  dd {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
    display: flex;
    gap: 12px;

    span:not(.ks-sev) {
      color: var(--ks-text-3);
      font-weight: 400;
    }
  }
}

.ks-approvals {
  list-style: none;
  margin: 0;
  padding: 0;

  li {
    padding: 12px 16px;
    border-bottom: 1px solid var(--ks-border);

    &:last-child {
      border-bottom: 0;
    }
  }
}

.ks-approvals__what {
  font-weight: 600;
  font-size: 14px;
}

.ks-approvals__meta {
  margin-top: 2px;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-approvals__acts {
  margin-top: 10px;
}

@media (max-width: 1280px) {
  .ks-kpis {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .ks-kpi:nth-child(3) {
    border-right: 0;
  }
  .ks-kpi:nth-child(n + 4) {
    border-top: 1px solid var(--ks-border);
  }
  .ks-grid--three {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 900px) {
  .ks-page {
    padding: 16px;
  }
  .ks-pagehead {
    flex-direction: column;
    align-items: flex-start;
  }
  .ks-kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .ks-kpi {
    border-right: 0;
    border-top: 1px solid var(--ks-border);
  }
  .ks-kpi:nth-child(-n + 2) {
    border-top: 0;
  }
  .ks-grid--brief,
  .ks-grid--three {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
