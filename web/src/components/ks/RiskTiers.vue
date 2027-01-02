<template>
  <section class="ks-panel ks-risk" data-test="risk-tiers">
    <header class="ks-risk__head">
      <h2 class="ks-panel__title">{{ t("ks.security.tiersTitle") }}</h2>
      <p class="ks-trivy__note">{{ t("ks.security.tiersNote") }}</p>
    </header>
    <div class="ks-risk__bands">
      <div v-for="b in shown" :key="b.band" class="ks-risk__band" :class="`ks-risk__band--${b.band}`" :data-test="`band-${b.band}`">
        <div class="ks-risk__deadline">{{ t(`ks.security.band.${b.band}`) }}</div>
        <div class="ks-risk__n">{{ b.findings }}</div>
        <div class="ks-muted">{{ t("ks.security.cves", { n: b.cves }) }}</div>
        <div v-if="b.overdue" class="ks-risk__overdue">{{ t("ks.security.overdue", { n: b.overdue }) }}</div>
      </div>
    </div>
    <p class="ks-trivy__note" data-test="coverage">
      {{ t("ks.security.coverage", { known: overview.enrichment.cves_known, kev: overview.enrichment.in_kev, public: overview.public_targets.length }) }}
      <template v-if="overview.enrichment.last_fetched"> {{ t("ks.security.fetched", { when: overview.enrichment.last_fetched.slice(0, 16).replace("T", " ") }) }}</template>
      <template v-else> {{ t("ks.security.neverFetched") }}</template>
    </p>
    <template v-if="overview.urgent.length">
      <h3 class="ks-risk__sub">{{ t("ks.security.dueSoonest") }}</h3>
      <q-markup-table flat dense class="ks-table" data-test="urgent">
        <thead><tr><th class="text-left">{{ t("ks.security.colTimeline") }}</th><th class="text-left">{{ t("ks.security.colDue") }}</th><th class="text-left">CVE</th><th class="text-left">{{ t("ks.security.colWhy") }}</th><th class="text-left">{{ t("ks.security.colImage") }}</th><th class="text-left">{{ t("ks.security.colFix") }}</th></tr></thead>
        <tbody>
          <tr v-for="u in rows" :key="u.id">
            <td>{{ t(`ks.security.band.${u.risk.band}`) }}</td>
            <td :class="{ 'ks-risk__overdue': u.risk.overdue }">{{ u.risk.due ?? "—" }}<span v-if="u.risk.overdue"> · {{ t("ks.security.late") }}</span></td>
            <td class="ks-mono">{{ u.vuln_id }}</td>
            <td>{{ why(u.risk) }}</td>
            <td class="ks-mono ks-risk__image" :title="u.target">{{ shortImage(u.target) }}</td>
            <td class="ks-mono">{{ u.fixed_version ?? t("ks.findings.noFix") }}</td>
          </tr>
        </tbody>
      </q-markup-table>
    </template>
  </section>
</template>

<script lang="ts">
import { computed, defineComponent, type PropType } from "vue";
import { useI18n } from "vue-i18n";
import type { ApiRisk, ApiSecurityOverview } from "../../services/core";
import { shortImage } from "../../utils/image";

export default defineComponent({
  name: "KsRiskTiers",
  props: { overview: { type: Object as PropType<ApiSecurityOverview>, required: true }, limit: { type: Number, default: 25 } },
  setup(props) {
    const { t } = useI18n();
    // Unassessed is shown only when there is something in it: it means KEV status has not been looked up yet.
    const shown = computed(() => props.overview.bands.filter((b) => b.band !== "unassessed" || b.findings > 0));
    const rows = computed(() => props.overview.urgent.slice(0, props.limit));
    const why = (r: ApiRisk) =>
      [r.exposed ? t("ks.security.exposed") : t("ks.security.internal"), r.kev ? t("ks.security.kev") : null,
       r.automatable === "yes" ? t("ks.security.automatable") : null, r.technical_impact === "total" ? t("ks.security.totalControl") : t("ks.security.partialControl")]
        .filter(Boolean).join(" · ") + (r.assumed.length ? ` (${t("ks.security.assumed")})` : "");
    return { t, shown, rows, why, shortImage };
  },
});
</script>

<style scoped>
.ks-risk__bands { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 12px 0; }
.ks-risk__band { border: 1px solid var(--ks-line, #d0d5dd); border-radius: 8px; padding: 12px; }
.ks-risk__band--3d_forensic, .ks-risk__band--3d { border-color: #d92d20; }
.ks-risk__band--14d { border-color: #f79009; }
.ks-risk__deadline { font-weight: 600; }
.ks-risk__sub { margin: 16px 0 8px; font-size: 14px; font-weight: 600; }
.ks-risk__image { max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ks-risk__n { font-size: 2rem; font-weight: 700; line-height: 1.2; }
.ks-risk__overdue { color: #d92d20; font-weight: 600; }
</style>
