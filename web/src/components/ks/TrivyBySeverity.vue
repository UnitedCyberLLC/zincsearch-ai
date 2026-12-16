<template>
  <section class="ks-panel ks-trivy" :aria-label="t('ks.trivy.title')">
    <div class="ks-panel__head">
      <h2 class="ks-panel__title">{{ t("ks.trivy.title") }}</h2>
      <span class="ks-panel__meta">
        {{ summary.last_scan ? t("ks.trivy.lastScan", { time: summary.last_scan.slice(0, 16).replace("T", " ") }) : t("ks.trivy.neverScanned") }}
      </span>
    </div>

    <div v-if="!summary.clusters.length" class="ks-panel__body ks-muted">{{ t("ks.trivy.empty") }}</div>

    <template v-else>
      <dl class="ks-trivy__totals">
        <div v-for="s in severities" :key="s">
          <dt :class="`ks-sev ks-sev--${s}`">{{ t(`ks.severity.${s}`) }}</dt>
          <dd class="ks-num" :data-test="`total-${s}`">{{ summary.totals[s].toLocaleString() }}</dd>
          <dd v-if="series(s)" class="ks-trivy__spark">
            <ks-sparkline
              :values="series(s)!"
              :color="`var(--ks-chart-${s})`"
              :width="96"
              :height="24"
              :label="t('ks.trivy.sparkLabel', { severity: t(`ks.severity.${s}`), days: trend!.days })"
            />
          </dd>
        </div>
        <div v-if="summary.totals.cves != null">
          <dt>{{ t("ks.trivy.cves") }}</dt>
          <dd class="ks-num" data-test="total-cves">{{ summary.totals.cves.toLocaleString() }}</dd>
          <dd class="ks-trivy__hint">{{ t("ks.trivy.cvesHint", { fixable: (summary.totals.fixable_cves ?? 0).toLocaleString(), images: (summary.totals.images ?? 0).toLocaleString() }) }}</dd>
        </div>
        <div>
          <dt>{{ t("ks.trivy.fixable") }}</dt>
          <dd class="ks-num" data-test="total-fixable">{{ summary.totals.fixable.toLocaleString() }}</dd>
          <dd class="ks-trivy__hint">{{ t("ks.trivy.fixableHint") }}</dd>
        </div>
        <div v-if="(summary.totals.deferred ?? 0) > 0">
          <dt>{{ t("ks.trivy.deferred") }}</dt>
          <dd class="ks-num" data-test="total-deferred">{{ (summary.totals.deferred ?? 0).toLocaleString() }}</dd>
          <dd class="ks-trivy__hint">{{ t("ks.trivy.deferredHint", { cves: (summary.totals.deferred_cves ?? 0).toLocaleString() }) }}</dd>
        </div>
        <div>
          <dt>{{ t("ks.trivy.accepted") }}</dt>
          <dd class="ks-num" data-test="total-accepted">{{ summary.totals.accepted.toLocaleString() }}</dd>
          <dd class="ks-trivy__hint">
            <router-link to="/risk-acceptance" class="ks-link">{{ t("menu.risk") }}</router-link>
          </dd>
        </div>
      </dl>

      <table class="ks-table ks-trivy__table">
        <thead>
          <tr>
            <th>{{ t("ks.trivy.cluster") }}</th>
            <th v-for="s in severities" :key="s" class="ks-trivy__n">{{ t(`ks.severity.${s}`) }}</th>
            <th class="ks-trivy__n">{{ t("ks.trivy.fixable") }}</th>
            <th class="ks-trivy__n">{{ t("ks.trivy.accepted") }}</th>
            <th class="ks-trivy__bar-col" aria-hidden="true"></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in summary.clusters" :key="c.cluster" :data-test="`cluster-${c.cluster}`">
            <td>
              <router-link :to="{ path: '/findings', query: { cluster: c.cluster } }" class="ks-link ks-mono">{{ c.cluster }}</router-link>
            </td>
            <td v-for="s in severities" :key="s" class="ks-trivy__n ks-num" :class="c[s] ? `ks-sev--${s}` : 'ks-muted'">{{ c[s].toLocaleString() }}</td>
            <td class="ks-trivy__n ks-num">{{ c.fixable.toLocaleString() }}</td>
            <td class="ks-trivy__n ks-num">{{ c.accepted.toLocaleString() }}</td>
            <td class="ks-trivy__bar-col" aria-hidden="true">
              <span class="ks-trivy__bar">
                <span v-for="s in severities" :key="s" :class="`ks-trivy__seg ks-trivy__seg--${s}`" :style="{ width: share(c, s) }"></span>
              </span>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-if="staleAge" class="ks-trivy__note ks-trivy__stale" data-test="stale-scan" role="status">{{ t("ks.trivy.staleScan", { age: staleAge }) }}</p>
      <p class="ks-trivy__note">{{ t("ks.trivy.note") }}</p>
    </template>
  </section>
</template>

<script lang="ts">
import { computed, defineComponent, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import KsSparkline from "./Sparkline.vue";
import type { ApiTrivyCluster, ApiTrivySummary, ApiVulnTrend } from "../../services/core";

type Sev = "critical" | "high" | "medium" | "low";

export default defineComponent({
  name: "KsTrivyBySeverity",
  components: { KsSparkline },
  props: {
    summary: { type: Object as PropType<ApiTrivySummary>, required: true },
    trend: { type: Object as PropType<ApiVulnTrend | null>, default: null },
  },
  setup(props) {
    // One line per severity over the trend window; absent until there are two days to draw.
    const series = (s: Sev) => (props.trend && props.trend.points.length > 1 ? props.trend.points.map((p) => p[s]) : null);
    const { t } = useI18n();
    const severities: Sev[] = ["critical", "high", "medium", "low"];
    // Each cluster's bar shows its own mix, so a small cluster is as readable as a large one.
    const share = (c: ApiTrivyCluster, s: Sev) => {
      const total = severities.reduce((n, k) => n + c[k], 0);
      return total ? `${(c[s] / total) * 100}%` : "0%";
    };
    // A scan more than a day old describes an earlier cluster: say so instead of presenting its counts as current.
    const staleAge = computed(() => {
      const at = props.summary.last_scan ? new Date(props.summary.last_scan).getTime() : NaN;
      const hours = (Date.now() - at) / 3600e3;
      if (!Number.isFinite(hours) || hours < 24) return "";
      return hours < 48 ? `${Math.round(hours)} hours` : `${Math.round(hours / 24)} days`;
    });
    return { t, severities, share, series, staleAge };
  },
});
</script>

<style lang="scss">
.ks-trivy__stale {
  color: var(--ks-sev-high, #b45309);
}

.ks-trivy__totals {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 16px;
  margin: 0;
  padding: 16px;
  border-bottom: 1px solid var(--ks-border);

  dt {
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

.ks-trivy__spark {
  margin-top: 4px !important;
  line-height: 0;
}

.ks-trivy__hint {
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-trivy__table {
  width: 100%;
  border-collapse: collapse;

  th,
  td {
    padding: 8px 16px;
    text-align: left;
    border-bottom: 1px solid var(--ks-border);
    font-size: 13px;
  }

  th {
    font-weight: 600;
    color: var(--ks-text-2);
  }
}

.ks-trivy__n {
  text-align: right !important;
  white-space: nowrap;
}

.ks-trivy__bar-col {
  width: 22%;
  min-width: 90px;
}

.ks-trivy__bar {
  display: flex;
  height: 8px;
  border-radius: 4px;
  overflow: hidden;
  background: var(--ks-ground);
}

.ks-trivy__seg--critical { background: var(--ks-sev-critical); }
.ks-trivy__seg--high { background: var(--ks-sev-high); }
.ks-trivy__seg--medium { background: var(--ks-sev-medium); }
.ks-trivy__seg--low { background: var(--ks-sev-low); }

.ks-trivy__note {
  margin: 0;
  padding: 10px 16px;
  font-size: 12px;
  color: var(--ks-text-3);
}
</style>
