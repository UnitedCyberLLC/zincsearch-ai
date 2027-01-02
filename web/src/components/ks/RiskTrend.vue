<template>
  <section class="ks-panel ks-rtrend" :aria-label="t('ks.riskTrend.title')" data-test="risk-trend">
    <div class="ks-panel__head">
      <h2 class="ks-panel__title">{{ t("ks.riskTrend.title") }}</h2>
      <div class="ks-rtrend__ranges" role="group" :aria-label="t('ks.trend.range')">
        <button v-for="d in ranges" :key="d" type="button" class="ks-rtrend__range" :class="{ 'is-on': d === days }" :aria-pressed="d === days" :data-test="`range-${d}`" @click="$emit('range', d)">
          {{ t("ks.trend.lastDays", { n: d }) }}
        </button>
      </div>
    </div>

    <div v-if="!trend || !trend.points.length" class="ks-panel__body ks-muted" data-test="risk-trend-empty">{{ t("ks.riskTrend.empty") }}</div>
    <template v-else>
      <dl class="ks-rtrend__kpis">
        <div v-for="k in kpis" :key="k.id" class="ks-rtrend__kpi" :data-test="`kpi-${k.id}`">
          <dt><span class="ks-rtrend__dot" :style="{ background: k.color }"></span>{{ t(`ks.riskTrend.${k.id}`) }}</dt>
          <dd class="ks-num">{{ trend.current[k.id].toLocaleString() }}</dd>
          <dd class="ks-rtrend__delta" :class="deltaClass(trend.change[k.id])" :aria-label="deltaLabel(trend.change[k.id])">
            {{ trend.change[k.id] > 0 ? "▲" : trend.change[k.id] < 0 ? "▼" : "–" }} {{ Math.abs(trend.change[k.id]).toLocaleString() }}
          </dd>
        </div>
      </dl>
      <div class="ks-panel__body ks-chart">
        <apexchart type="area" height="240" :options="options" :series="series" />
      </div>
      <p class="ks-rtrend__note">{{ t("ks.riskTrend.note", { cluster: trend.cluster }) }}</p>
    </template>
  </section>
</template>

<script lang="ts">
import { useQuasar } from "quasar";
import { computed, defineComponent, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import type { ApiSecurityTrend } from "../../services/core";

type Key = "overdue" | "soon" | "d60" | "upgrade" | "unassessed";

export default defineComponent({
  name: "KsRiskTrend",
  props: { trend: { type: Object as PropType<ApiSecurityTrend | null>, default: null }, days: { type: Number, default: 30 } },
  emits: ["range"],
  setup(props) {
    const $q = useQuasar();
    const { t } = useI18n();
    const ranges = [7, 30, 90];
    const colors = computed<Record<Key, string>>(() => ($q.dark.isActive
      ? { overdue: "#ff7b72", soon: "#f0a35e", d60: "#d4b24a", upgrade: "#8b96a8", unassessed: "#a371f7" }
      : { overdue: "#c9302c", soon: "#b85c00", d60: "#8a6d00", upgrade: "#5b6778", unassessed: "#6e40c9" }));
    // Past due first, then what is due soon. Unassessed is shown only when something is in it: it means KEV data has not been fetched.
    const kpis = computed(() => (["overdue", "soon", "d60", "upgrade", "unassessed"] as Key[])
      .filter((k) => k !== "unassessed" || (props.trend?.current.unassessed ?? 0) > 0 || (props.trend?.change.unassessed ?? 0) !== 0)
      .map((id) => ({ id, color: colors.value[id] })));
    // Two lines on purpose: the 60-day and upgrade counts are in the hundreds and would flatten the lines that need action.
    const series = computed(() => (["overdue", "soon"] as Key[]).map((k) => ({ name: t(`ks.riskTrend.${k}`), data: (props.trend?.points ?? []).map((p) => p[k]) })));
    const options = computed(() => {
      const dark = $q.dark.isActive;
      const text = dark ? "#a9b3c1" : "#4f5b6d";
      const grid = dark ? "#2a2f38" : "#dfe3e9";
      return {
        chart: { type: "area", toolbar: { show: false }, zoom: { enabled: false }, background: "transparent", fontFamily: "Open Sans Variable, Open Sans, sans-serif" },
        theme: { mode: dark ? "dark" : "light" },
        colors: [colors.value.overdue, colors.value.soon],
        stroke: { width: 2, curve: "stepline" },
        fill: { type: "gradient", gradient: { shadeIntensity: 1, opacityFrom: 0.35, opacityTo: 0.05, stops: [0, 95, 100] } },
        dataLabels: { enabled: false },
        legend: { position: "top", horizontalAlign: "left", fontSize: "12px", labels: { colors: text }, markers: { width: 8, height: 8, radius: 8 } },
        grid: { borderColor: grid, strokeDashArray: 3 },
        xaxis: { categories: (props.trend?.points ?? []).map((p) => p.date.slice(5)), tickAmount: Math.min(8, props.trend?.points.length ?? 8), labels: { style: { colors: text, fontSize: "11px" }, rotate: 0 }, axisBorder: { show: false }, axisTicks: { show: false } },
        yaxis: { min: 0, tickAmount: 4, labels: { style: { colors: text, fontSize: "11px" }, formatter: (v: number) => Math.round(v).toLocaleString() } },
        tooltip: { theme: dark ? "dark" : "light", shared: true, intersect: false },
      };
    });
    // More late or soon-due findings is the bad direction, and so is more of anything waiting.
    const deltaClass = (n: number) => (n > 0 ? "is-worse" : n < 0 ? "is-better" : "is-flat");
    const deltaLabel = (n: number) => (n > 0 ? t("ks.trend.more", { n }) : n < 0 ? t("ks.trend.fewer", { n: -n }) : t("ks.trend.same"));
    return { t, ranges, kpis, series, options, deltaClass, deltaLabel };
  },
});
</script>

<style lang="scss">
.ks-rtrend__ranges { display: inline-flex; gap: 4px; padding: 2px; border: 1px solid var(--ks-border); border-radius: 8px; }
.ks-rtrend__range {
  padding: 4px 10px; border: 0; border-radius: 6px; background: transparent; color: var(--ks-text-2); font-size: 12px; font-weight: 600; cursor: pointer;
  &.is-on { background: var(--ks-ground); color: var(--ks-text); box-shadow: inset 0 0 0 1px var(--ks-border); }
}
.ks-rtrend__kpis {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 16px; margin: 0; padding: 16px; border-bottom: 1px solid var(--ks-border);
  dt { display: flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; color: var(--ks-text-2); }
  dd { margin: 2px 0 0; }
  dd.ks-num { font-size: 28px; line-height: 34px; font-weight: 700; }
}
.ks-rtrend__dot { width: 8px; height: 8px; border-radius: 50%; flex: none; }
.ks-rtrend__delta { font-size: 12px; font-weight: 600; &.is-worse { color: var(--ks-sev-critical, #c9302c); } &.is-better { color: var(--ks-sev-low, #1f7a5a); } &.is-flat { color: var(--ks-text-3); } }
.ks-rtrend__note { margin: 0; padding: 8px 16px 14px; font-size: 12px; color: var(--ks-text-3); }
</style>
