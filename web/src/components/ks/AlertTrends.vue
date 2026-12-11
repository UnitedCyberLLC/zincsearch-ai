<template>
  <section
    class="ks-panel ks-alerttrends"
    :aria-label="t('ks.alerts.trends.title')"
    data-cy="alert-trends"
  >
    <div class="ks-alerttrends__grid">
      <div v-for="s in trends" :key="s.severity" class="ks-alerttrends__tile">
        <span :class="`ks-sev ks-sev--${s.severity}`">{{
          t(`ks.severity.${s.severity}`)
        }}</span>
        <div class="ks-alerttrends__row">
          <span class="ks-alerttrends__value ks-num">{{ s.open }}</span>
          <ks-sparkline
            :values="s.values"
            :color="`var(--ks-chart-${s.severity})`"
            :height="32"
            :label="
              t('ks.alerts.trends.spark', {
                severity: t(`ks.severity.${s.severity}`),
                days: DAYS,
                values: s.values.join(', '),
              })
            "
          />
        </div>
        <div class="ks-alerttrends__delta">
          {{ t("ks.alerts.trends.fresh", { n: s.fresh }) }}
        </div>
      </div>
    </div>
    <p class="ks-alerttrends__note">
      {{ t("ks.alerts.trends.note", { days: DAYS }) }}
      <template v-if="total > alerts.length">
        {{ t("ks.alerts.trends.partial", { shown: alerts.length, total }) }}
      </template>
    </p>
  </section>
</template>

<script lang="ts">
import { computed, defineComponent, PropType } from "vue";
import { useI18n } from "vue-i18n";
import { Alert } from "../../types/ks";
import { alertTrends } from "../../utils/alertTrend";
import KsSparkline from "./Sparkline.vue";

const DAYS = 14;

export default defineComponent({
  name: "KsAlertTrends",
  components: { KsSparkline },
  props: {
    alerts: { type: Array as PropType<Alert[]>, required: true },
    // How many alerts exist; the list request stops at 200.
    total: { type: Number, required: true },
  },
  setup(props) {
    const { t } = useI18n();
    const trends = computed(() => alertTrends(props.alerts, Date.now(), DAYS));
    return { t, trends, DAYS };
  },
});
</script>

<style lang="scss">
.ks-alerttrends {
  margin-bottom: 16px;
}

.ks-alerttrends__grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
}

.ks-alerttrends__tile {
  padding: 12px 16px 10px;
  border-right: 1px solid var(--ks-border);

  &:last-child {
    border-right: 0;
  }
}

.ks-alerttrends__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.ks-alerttrends__value {
  font-size: 28px;
  font-weight: 600;
  line-height: 34px;
}

.ks-alerttrends__delta,
.ks-alerttrends__note {
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-alerttrends__note {
  margin: 0;
  padding: 6px 16px 8px;
  border-top: 1px solid var(--ks-border);
}

@media (max-width: 900px) {
  .ks-alerttrends__grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
