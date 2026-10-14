<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.overview.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.overview.subtitle", { cluster: cluster.name, window: briefing.window }) }} ·
          <span class="ks-synthetic">{{ t("ks.synthetic") }}</span>
        </p>
      </div>
    </header>

    <section class="ks-panel ks-kpis" :aria-label="t('ks.overview.indicators')">
      <div v-for="(k, i) in kpis" :key="k.id" class="ks-kpi">
        <div class="ks-kpi__label">{{ t(`ks.overview.kpi.${k.id}.label`) }}</div>
        <div class="ks-kpi__row">
          <span class="ks-kpi__value ks-num">{{ k.value }}</span>
          <ks-sparkline
            :values="k.trend"
            :color="toneColor(k.tone)"
            :mark-index="i === 1 ? 9 : k.tone === 'critical' ? 9 : -1"
            :label="t('ks.overview.trend', { label: t(`ks.overview.kpi.${k.id}.label`), window: briefing.window })"
          />
        </div>
        <div class="ks-kpi__delta">{{ t(`ks.overview.kpi.${k.id}.delta`) }}</div>
      </div>
    </section>

    <div class="ks-grid ks-grid--brief">
      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.briefing") }}</h2>
          <span class="ks-panel__meta">
            {{ t("ks.overview.generated", { model: cluster.model, time: timeOf(briefing.generatedAt), events: briefing.events.toLocaleString() }) }}
          </span>
        </div>
        <div class="ks-panel__body">
          <ol class="ks-brief">
            <li v-for="(s, i) in briefing.sentences" :key="i">
              <span>{{ s.text }}</span>
              <router-link
                v-if="s.alert"
                class="ks-evidence"
                :to="{ path: '/alerts', query: { id: s.alert } }"
                :aria-label="t('ks.overview.evidenceFor', { text: s.text })"
              >{{ s.alert.replace("ALT-", "") }}·{{ s.key }}</router-link>
              <router-link
                v-else-if="s.query"
                class="ks-evidence"
                :to="{ path: '/search', query: { q: s.query } }"
                :aria-label="t('ks.overview.evidenceFor', { text: s.text })"
              >{{ t("ks.overview.baseline") }}</router-link>
            </li>
          </ol>
          <p class="ks-brief__note">
            {{ t("ks.overview.note") }}
          </p>
        </div>
      </section>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.bySeverity") }}</h2>
          <span class="ks-panel__meta">{{ t("ks.overview.per30") }}</span>
        </div>
        <div class="ks-panel__body ks-chart">
          <apexchart
            type="bar"
            height="236"
            :options="chartOptions"
            :series="chartSeries"
          />
        </div>
      </section>
    </div>

    <div class="ks-grid ks-grid--three">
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
              <th class="num">{{ t("ks.overview.vsPrior") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="n in namespaces" :key="n.name">
              <td><span class="ks-tag">{{ n.name }}</span></td>
              <td class="num">{{ n.alerts }}</td>
              <td class="num">{{ n.events.toLocaleString() }}</td>
              <td class="num" :class="{ 'ks-up': n.change.startsWith('+8') }">
                <q-icon v-if="n.change.startsWith('+8')" name="trending_up" size="16px" />
                {{ n.change }}
              </td>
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
            <dd class="ks-num">58 <span>/ 63</span></dd>
          </div>
          <div>
            <dt>{{ t("ks.overview.critHigh") }}</dt>
            <dd class="ks-num">
              <span class="ks-sev ks-sev--critical">2</span>
              <span class="ks-sev ks-sev--high">11</span>
            </dd>
          </div>
          <div>
            <dt>{{ t("ks.overview.sbomComponents") }}</dt>
            <dd class="ks-num">4,812</dd>
          </div>
          <div>
            <dt>{{ t("ks.overview.lastScan") }}</dt>
            <dd class="ks-num">20:20 UTC</dd>
          </div>
        </dl>
      </section>

      <section class="ks-panel">
        <div class="ks-panel__head">
          <h2 class="ks-panel__title">{{ t("ks.overview.approvalsTitle") }}</h2>
          <router-link to="/approvals" class="ks-link">{{ t("ks.overview.allApprovals") }}</router-link>
        </div>
        <ul class="ks-approvals">
          <li v-for="a in pending" :key="a.id">
            <div class="ks-approvals__what">{{ a.action }}</div>
            <div class="ks-approvals__meta">
              {{ a.alert }} · {{ a.scope }} · {{ t("ks.overview.requested", { time: timeOf(a.requested) }) }}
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
import { computed, defineComponent } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import KsSparkline from "../components/ks/Sparkline.vue";
import {
  approvals,
  briefing,
  cluster,
  histogram,
  kpis,
  namespaces,
  SEVERITIES,
  timeOf,
} from "../mock/demo";

const chartColors: Record<string, string> = {
  critical: "#e5534b",
  high: "#f0883e",
  medium: "#e3b341",
  low: "#3fb27f",
  info: "#8b96a8",
};

export default defineComponent({
  name: "PageOverview",
  components: { KsSparkline },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();

    const toneColor = (tone: string) =>
      tone === "action"
        ? "var(--ks-action)"
        : tone === "info"
        ? "var(--ks-text-2)"
        : `var(--ks-chart-${tone})`;

    const chartSeries = SEVERITIES.map((s) => ({
      name: t(`ks.severity.${s}`),
      data: histogram.series[s],
    }));

    const chartOptions = computed(() => {
      const dark = $q.dark.isActive;
      const text = dark ? "#a9b3c1" : "#4f5b6d";
      const grid = dark ? "#2a2f38" : "#dfe3e9";
      return {
        chart: {
          stacked: true,
          toolbar: { show: false },
          background: "transparent",
          fontFamily: "Open Sans Variable, Open Sans, sans-serif",
          animations: { enabled: false },
        },
        theme: { mode: dark ? "dark" : "light" },
        colors: SEVERITIES.map((s) => chartColors[s]),
        plotOptions: { bar: { columnWidth: "62%" } },
        dataLabels: { enabled: false },
        legend: {
          position: "top",
          horizontalAlign: "left",
          fontSize: "12px",
          labels: { colors: text },
          markers: { width: 8, height: 8, radius: 8 },
        },
        grid: { borderColor: grid, strokeDashArray: 0 },
        xaxis: {
          categories: histogram.buckets,
          labels: { style: { colors: text, fontSize: "11px" } },
          axisBorder: { color: grid },
          axisTicks: { color: grid },
        },
        yaxis: {
          tickAmount: 3,
          labels: { style: { colors: text, fontSize: "11px" } },
        },
        tooltip: { theme: dark ? "dark" : "light" },
        annotations: {
          xaxis: [
            {
              x: "19:30",
              borderColor: chartColors.critical,
              strokeDashArray: 3,
              label: {
                text: t("ks.overview.onset", { time: "19:42" }),
                orientation: "horizontal",
                borderWidth: 0,
                style: {
                  background: "transparent",
                  color: dark ? "#ff7b72" : "#c9302c",
                  fontSize: "11px",
                },
              },
            },
          ],
        },
      };
    });

    return {
      t,
      kpis,
      briefing,
      cluster,
      namespaces,
      pending: approvals.filter((a) => a.state === "pending"),
      chartSeries,
      chartOptions,
      toneColor,
      timeOf,
    };
  },
});
</script>

<style lang="scss">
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
