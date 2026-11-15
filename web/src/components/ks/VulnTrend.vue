<template>
  <section class="ks-panel ks-vtrend" :aria-label="t('ks.trend.title')">
    <div class="ks-panel__head">
      <h2 class="ks-panel__title">{{ t("ks.trend.title") }}</h2>
      <div class="ks-vtrend__ranges" role="group" :aria-label="t('ks.trend.range')">
        <button v-for="d in ranges" :key="d" type="button" class="ks-vtrend__range" :class="{ 'is-on': d === days }" :aria-pressed="d === days" :data-test="`range-${d}`" @click="$emit('range', d)">
          {{ t("ks.trend.lastDays", { n: d }) }}
        </button>
      </div>
    </div>

    <div v-if="!trend || !trend.points.length" class="ks-panel__body ks-muted">{{ t("ks.trend.empty") }}</div>
    <template v-else>
      <dl class="ks-vtrend__kpis">
        <div v-for="s in severities" :key="s" class="ks-vtrend__kpi" :data-test="`kpi-${s}`">
          <dt><span class="ks-vtrend__dot" :style="{ background: colors[s] }"></span>{{ t(`ks.severity.${s}`) }}</dt>
          <dd class="ks-num">{{ trend.current[s].toLocaleString() }}</dd>
          <dd class="ks-vtrend__delta" :class="deltaClass(trend.change[s])" :aria-label="deltaLabel(trend.change[s])">
            {{ trend.change[s] > 0 ? "▲" : trend.change[s] < 0 ? "▼" : "–" }} {{ Math.abs(trend.change[s]).toLocaleString() }}
          </dd>
        </div>
        <div class="ks-vtrend__kpi" data-test="kpi-total">
          <dt>{{ t("ks.trend.total") }}</dt>
          <dd class="ks-num">{{ trend.current.total.toLocaleString() }}</dd>
          <dd class="ks-vtrend__delta" :class="deltaClass(trend.change.total)">{{ trend.change.total > 0 ? "▲" : trend.change.total < 0 ? "▼" : "–" }} {{ Math.abs(trend.change.total).toLocaleString() }}</dd>
        </div>
      </dl>
      <div class="ks-panel__body ks-chart">
        <apexchart type="area" height="260" :options="options" :series="series" />
      </div>
      <p class="ks-vtrend__note">{{ t("ks.trend.note", { cluster: trend.cluster }) }}</p>
    </template>
  </section>
</template>

<script lang="ts">
import { useQuasar } from "quasar";
import { computed, defineComponent, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import type { ApiVulnTrend } from "../../services/core";

type Sev = "critical" | "high" | "medium" | "low";

export default defineComponent({
  name: "KsVulnTrend",
  props: { trend: { type: Object as PropType<ApiVulnTrend | null>, default: null }, days: { type: Number, default: 30 } },
  emits: ["range"],
  setup(props) {
    const $q = useQuasar();
    const { t } = useI18n();
    const severities: Sev[] = ["critical", "high", "medium", "low"];
    const ranges = [7, 30, 90];
    const colors = computed<Record<Sev, string>>(() => ($q.dark.isActive
      ? { critical: "#ff7b72", high: "#f0a35e", medium: "#d4b24a", low: "#4cc38a" }
      : { critical: "#c9302c", high: "#b85c00", medium: "#8a6d00", low: "#1f7a5a" }));
    // Stacked from the least to the most severe so the critical band sits on top, as in a risk-first view.
    const order: Sev[] = ["low", "medium", "high", "critical"];
    const series = computed(() => order.map((s) => ({ name: t(`ks.severity.${s}`), data: (props.trend?.points ?? []).map((p) => p[s]) })));
    const options = computed(() => {
      const dark = $q.dark.isActive;
      const text = dark ? "#a9b3c1" : "#4f5b6d";
      const grid = dark ? "#2a2f38" : "#dfe3e9";
      return {
        chart: { type: "area", stacked: true, toolbar: { show: false }, zoom: { enabled: false }, background: "transparent", fontFamily: "Open Sans Variable, Open Sans, sans-serif", animations: { enabled: false } },
        theme: { mode: dark ? "dark" : "light" },
        colors: order.map((s) => colors.value[s]),
        stroke: { width: 2, curve: "smooth" },
        fill: { type: "gradient", gradient: { shadeIntensity: 1, opacityFrom: 0.45, opacityTo: 0.06, stops: [0, 95, 100] } },
        dataLabels: { enabled: false },
        legend: { position: "top", horizontalAlign: "left", fontSize: "12px", labels: { colors: text }, markers: { width: 8, height: 8, radius: 8 } },
        grid: { borderColor: grid, strokeDashArray: 3 },
        xaxis: { categories: (props.trend?.points ?? []).map((p) => p.date.slice(5)), tickAmount: Math.min(8, props.trend?.points.length ?? 8), labels: { style: { colors: text, fontSize: "11px" }, rotate: 0 }, axisBorder: { color: grid }, axisTicks: { color: grid } },
        yaxis: { tickAmount: 4, labels: { style: { colors: text, fontSize: "11px" }, formatter: (v: number) => Math.round(v).toLocaleString() } },
        tooltip: { theme: dark ? "dark" : "light", shared: true, intersect: false },
      };
    });
    // More open vulnerabilities is the bad direction, so an increase is shown as a warning and a decrease as an improvement.
    const deltaClass = (n: number) => (n > 0 ? "is-worse" : n < 0 ? "is-better" : "is-flat");
    const deltaLabel = (n: number) => (n > 0 ? t("ks.trend.more", { n }) : n < 0 ? t("ks.trend.fewer", { n: -n }) : t("ks.trend.same"));
    return { t, severities, ranges, colors, series, options, deltaClass, deltaLabel };
  },
});
</script>

<style lang="scss">
.ks-vtrend__ranges {
  display: inline-flex;
  gap: 4px;
  padding: 2px;
  border: 1px solid var(--ks-border);
  border-radius: 8px;
}

.ks-vtrend__range {
  padding: 4px 10px;
  border: 0;
  border-radius: 6px;
  background: transparent;
  color: var(--ks-text-2);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;

  &.is-on {
    background: var(--ks-ground);
    color: var(--ks-text);
    box-shadow: inset 0 0 0 1px var(--ks-border);
  }
}

.ks-vtrend__kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 16px;
  margin: 0;
  padding: 16px;
  border-bottom: 1px solid var(--ks-border);

  dt {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ks-text-2);
  }

  dd {
    margin: 2px 0 0;
  }

  dd.ks-num {
    font-size: 28px;
    line-height: 34px;
    font-weight: 700;
  }
}

.ks-vtrend__dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
}

.ks-vtrend__delta {
  font-size: 12px;
  font-weight: 600;

  &.is-worse { color: var(--ks-sev-critical); }
  &.is-better { color: var(--ks-sev-low); }
  &.is-flat { color: var(--ks-text-3); }
}

.ks-vtrend__note {
  margin: 0;
  padding: 10px 16px;
  font-size: 12px;
  color: var(--ks-text-3);
}
</style>
