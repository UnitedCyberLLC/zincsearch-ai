<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.alerts.title") }}</h1>
        <p class="ks-pagehead__sub">
          {{ t("ks.alerts.count", { shown: filtered.length, active: activeInRange, range: rangeLabel }) }}
          <template v-if="coreStatus.demo"> · <span class="ks-synthetic">{{ t("ks.synthetic") }}</span></template>
        </p>
      </div>
    </header>

    <ks-state :loading="loading" :loaded="loaded" :error="error" @retry="reload" />

    <ks-alert-trends v-if="loaded" :alerts="alerts" :total="total" />

    <section v-if="loaded" class="ks-panel q-mb-md" data-cy="alert-summary">
      <header class="ks-panel__head">
        <h2 class="ks-panel__title">{{ t("ks.alerts.aiSummary.title") }}</h2>
        <q-btn
          outline
          no-caps
          dense
          color="primary"
          icon="auto_awesome"
          :label="
            t(
              sumReply
                ? 'ks.alerts.aiSummary.rewrite'
                : 'ks.alerts.aiSummary.write'
            )
          "
          :loading="sumLoading"
          @click="writeSummary"
        />
      </header>
      <div class="ks-panel__body">
        <p v-if="!sumReply && !sumLoading && !sumFailed" class="ks-muted">
          {{ t("ks.alerts.aiSummary.hint") }}
        </p>
        <p v-if="sumLoading" class="ks-muted" role="status">
          {{ t("ks.alerts.aiSummary.working") }}
        </p>
        <p v-if="sumFailed" class="ks-about-error" role="status">
          {{ t("ks.alerts.aiSummary.failed") }}
        </p>
        <template v-if="sumReply && !sumLoading">
          <p class="ks-muted ks-num" data-cy="summary-counts">
            {{
              t("ks.alerts.aiSummary.counts", {
                total: sumReply.stats.total,
                fresh: sumReply.stats.new_24h,
                ns: sumReply.stats.namespaces,
              })
            }}
          </p>
          <p v-if="sumReply.stats.total === 0">
            {{ t("ks.alerts.aiSummary.quiet") }}
          </p>
          <template v-if="sumReply.summary">
            <p class="ks-sum__head">
              <span :class="`ks-sev ks-sev--${sumReply.summary.severity}`">{{
                t(`ks.severity.${sumReply.summary.severity}`)
              }}</span>
              {{ sumReply.summary.headline }}
            </p>
            <p>{{ sumReply.summary.overview }}</p>
            <h3 v-if="sumReply.summary.issues.length" class="ks-sum__h">
              {{ t("ks.alerts.aiSummary.issues") }}
            </h3>
            <ul v-if="sumReply.summary.issues.length" class="ks-sum__list">
              <li v-for="i in sumReply.summary.issues" :key="i.alert_id">
                <span class="ks-mono">#{{ i.alert_id }}</span> {{ i.statement }}
                <span v-for="r in i.runbooks" :key="r" class="ks-tag q-ml-xs">{{
                  r
                }}</span>
              </li>
            </ul>
            <h3 v-if="sumReply.summary.next_steps.length" class="ks-sum__h">
              {{ t("ks.alerts.aiSummary.steps") }}
            </h3>
            <ol v-if="sumReply.summary.next_steps.length" class="ks-sum__list">
              <li v-for="(n, k) in sumReply.summary.next_steps" :key="k">
                {{ n }}
              </li>
            </ol>
            <h3 v-if="sumReply.summary.commands.length" class="ks-sum__h">
              {{ t("ks.alerts.aiSummary.commands") }}
            </h3>
            <pre
              v-if="sumReply.summary.commands.length"
              class="ks-sum__cmds ks-mono"
              >{{ sumReply.summary.commands.join("\n") }}</pre
            >
            <p class="ks-muted">
              {{
                t("ks.alerts.aiSummary.model", {
                  model: sumReply.model,
                  shown: sumReply.alerts_shown,
                })
              }}
            </p>
          </template>
          <p v-else-if="sumReply.stats.total > 0" class="ks-muted">
            {{
              t("ks.alerts.aiSummary.noModel", { error: sumReply.error || "-" })
            }}
          </p>
        </template>
      </div>
    </section>

    <section v-if="loaded" class="ks-panel ks-filterbar" :aria-label="t('ks.alerts.filter')">
      <q-input
        v-model="query"
        dense
        outlined
        clearable
        class="ks-filterbar__query"
        :placeholder="t('ks.alerts.filter')"
        :aria-label="t('ks.alerts.filter')"
      >
        <template #prepend><q-icon name="filter_list" size="18px" /></template>
      </q-input>

      <div class="ks-chips" role="group" :aria-label="t('ks.alerts.severity')">
        <button
          v-for="s in SEVERITIES"
          :key="s"
          type="button"
          class="ks-chip"
          :class="{ 'ks-chip--on': sevFilter.includes(s) }"
          :aria-pressed="sevFilter.includes(s)"
          @click="toggleSev(s)"
        >
          <span :class="`ks-sev ks-sev--${s}`">{{ t(`ks.severity.${s}`) }}</span>
          <span class="ks-chip__count ks-num">{{ countBy(s) }}</span>
        </button>
      </div>

      <q-btn-toggle
        v-model="groupBy"
        no-caps
        unelevated
        dense
        class="ks-range"
        toggle-color="primary"
        :options="groupOptions"
        :aria-label="t('ks.alerts.groupBy')"
      />

      <q-select
        v-model="statusFilter"
        dense
        outlined
        emit-value
        map-options
        :options="statusOptions"
        class="ks-filterbar__status"
        :aria-label="t('ks.alerts.col.status')"
      />
    </section>

    <section v-if="groupBy !== 'none'" class="ks-panel">
      <q-table
        flat
        class="ks-table"
        :rows="groups"
        :columns="groupColumns"
        row-key="key"
        :pagination="{ rowsPerPage: 25, sortBy: 'count', descending: true }"
        @row-click="(_e, row) => drill(row)"
      >
        <template #body-cell-top="props">
          <q-td :props="props">
            <span :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span>
          </q-td>
        </template>
        <template #body-cell-key="props">
          <q-td :props="props">
            <span v-if="groupBy === 'severity'" :class="`ks-sev ks-sev--${props.value}`">{{ t(`ks.severity.${props.value}`) }}</span>
            <span v-else-if="groupBy === 'namespace'" class="ks-tag">{{ props.value }}</span>
            <strong v-else>{{ props.value }}</strong>
          </q-td>
        </template>
      </q-table>
    </section>

    <section v-else class="ks-panel">
      <q-table
        flat
        class="ks-table"
        :rows="filtered"
        :columns="columns"
        row-key="id"
        :pagination="{ rowsPerPage: 25, sortBy: 'severity' }"
        :rows-per-page-options="[25, 50, 100]"
        @row-click="(_e, row) => open(row)"
      >
        <template #body-cell-severity="props">
          <q-td :props="props">
            <span :class="`ks-sev ks-sev--${props.row.severity}`">{{ t(`ks.severity.${props.row.severity}`) }}</span>
          </q-td>
        </template>
        <template #body-cell-rule="props">
          <q-td :props="props">
            <div class="ks-rule">{{ props.row.rule }}</div>
            <div class="ks-rule__sub">{{ props.row.workload }}</div>
          </q-td>
        </template>
        <template #body-cell-namespace="props">
          <q-td :props="props"><span class="ks-tag">{{ props.row.namespace }}</span></q-td>
        </template>
        <template #body-cell-techniques="props">
          <q-td :props="props">
            <span v-for="tid in techniques(props.row)" :key="tid" class="ks-tag ks-mono q-mr-xs">{{ tid }}</span>
            <span v-if="!techniques(props.row).length" class="ks-muted">—</span>
          </q-td>
        </template>
        <template #body-cell-status="props">
          <q-td :props="props">
            <span class="ks-status" :class="`ks-status--${props.row.status}`">{{ t(`ks.status.${props.row.status}`) }}</span>
          </q-td>
        </template>
        <template #no-data>
          <div class="ks-empty">
            <q-icon name="filter_alt_off" size="28px" />
            <div>
              <strong>{{ t("ks.alerts.emptyTitle") }}</strong>
              <p>{{ t("ks.alerts.emptyHint") }}</p>
            </div>
            <q-btn flat no-caps color="primary" :label="t('ks.alerts.reset')" @click="reset" />
          </div>
        </template>
      </q-table>
    </section>

    <q-drawer
      v-model="detailOpen"
      side="right"
      overlay
      bordered
      :width="560"
      class="ks-detail"
    >
      <article v-if="selected" class="ks-detail__inner">
        <header class="ks-detail__head">
          <div>
            <div class="ks-detail__id ks-mono">{{ selected.id }} · {{ selected.source }}</div>
            <h2>{{ selected.rule }}</h2>
            <div class="ks-detail__tags">
              <span :class="`ks-sev ks-sev--${selected.severity}`">{{ t(`ks.severity.${selected.severity}`) }}</span>
              <span class="ks-tag">{{ selected.namespace }}</span>
              <span class="ks-tag ks-mono">{{ selected.workload }}</span>
            </div>
          </div>
          <q-btn flat round dense icon="close" :aria-label="t('ks.alerts.closeDetails')" @click="detailOpen = false" />
        </header>

        <section class="ks-detail__section">
          <h3>{{ t("ks.alerts.summary") }}</h3>
          <p class="ks-detail__summary">{{ selected.summary }}</p>
          <p class="ks-detail__note">{{ t("ks.alerts.summaryNote", { model: coreStatus.model || "—" }) }}</p>
        </section>

        <section class="ks-detail__section">
          <h3>{{ t("ks.alerts.evidence") }}</h3>
          <ul class="ks-evlist">
            <li v-for="e in selected.evidence" :key="e.key">
              <span class="ks-evidence">{{ e.key }}</span>
              <div class="ks-evlist__body">
                <code class="ks-mono">{{ e.query }}</code>
                <div class="ks-evlist__meta">{{ e.index }}</div>
              </div>
              <q-btn
                flat
                dense
                no-caps
                color="primary"
                :label="t('ks.alerts.openInDiscover')"
                :to="{ path: '/search', query: { q: e.query, index: e.index } }"
              />
            </li>
          </ul>
        </section>

        <section v-if="techniques(selected).length" class="ks-detail__section">
          <h3>{{ t("ks.alerts.framework") }}</h3>
          <div class="ks-detail__tags">
            <span v-for="tid in selected.attack || []" :key="tid" class="ks-tag ks-mono">ATT&amp;CK {{ tid }}</span>
            <span v-for="tid in selected.atlas || []" :key="tid" class="ks-tag ks-mono">ATLAS {{ tid }}</span>
          </div>
        </section>

        <section class="ks-detail__section">
          <h3>{{ t("ks.alerts.timeline") }}</h3>
          <dl class="ks-kv">
            <div><dt>{{ t("ks.alerts.firstSeen") }}</dt><dd class="ks-num">{{ fmt(selected.firstSeen) }}</dd></div>
            <div><dt>{{ t("ks.alerts.lastSeen") }}</dt><dd class="ks-num">{{ fmt(selected.lastSeen) }}</dd></div>
            <div><dt>{{ t("ks.alerts.occurrences") }}</dt><dd class="ks-num">{{ selected.count }}</dd></div>
          </dl>
        </section>

        <section v-if="selected.proposal" class="ks-detail__section ks-proposal">
          <h3>{{ t("ks.alerts.proposed") }}</h3>
          <p>{{ selected.proposal }}</p>
          <p class="ks-detail__note">{{ t("ks.alerts.proposedNote") }}</p>
          <q-btn unelevated no-caps color="primary" :label="t('ks.alerts.reviewInApprovals')" to="/approvals" />
        </section>

        <footer class="ks-detail__foot">
          <q-btn outline no-caps color="primary" :label="t('ks.alerts.acknowledge')" :disable="selected.status !== 'new'" @click="setStatus('acknowledged')" />
          <q-btn flat no-caps :label="t('ks.alerts.close')" :disable="selected.status === 'closed'" @click="setStatus('closed')" />
        </footer>
      </article>
    </q-drawer>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { useQuasar } from "quasar";
import { useStore } from "vuex";
import { useI18n } from "vue-i18n";
import KsAlertTrends from "../components/ks/AlertTrends.vue";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { coreStatus, loadCoreStatus } from "../composables/useCoreStatus";
import { statusToApi, toAlert } from "../services/adapt";
import { core, type AlertSummaryReply } from "../services/core";
import { Alert, Severity, SEVERITIES } from "../types/ks";
import { relativeFor, rangeMs } from "../utils/timeRange";

const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default defineComponent({
  name: "PageAlerts",
  components: { KsAlertTrends, KsState },
  setup() {
    const route = useRoute();
    const $q = useQuasar();
    const store = useStore();
    const { t } = useI18n();
    const total = ref(0);
    const { data: alerts, loading, loaded, error, reload } = useAsync(async () => {
      const reply = await core.alerts();
      total.value = reply.total;
      return reply.items.map(toAlert);
    }, [] as Alert[]);
    loadCoreStatus();

    const sumReply = ref<AlertSummaryReply | null>(null);
    const sumLoading = ref(false);
    const sumFailed = ref(false);
    async function writeSummary() {
      sumLoading.value = true;
      sumFailed.value = false;
      try {
        sumReply.value = await core.alertSummary();
      } catch {
        sumFailed.value = true;
      } finally {
        sumLoading.value = false;
      }
    }
    const rangeLabel = computed(() => relativeFor(store.state.timeRange).label);
    const query = ref("");
    const sevFilter = ref<Severity[]>([...SEVERITIES]);
    const statusFilter = ref("open");
    const statusOptions = [
      { label: t("ks.alerts.statusOpen"), value: "open" },
      { label: t("ks.alerts.statusAll"), value: "all" },
      { label: t("ks.status.new"), value: "new" },
      { label: t("ks.status.acknowledged"), value: "acknowledged" },
      { label: t("ks.status.closed"), value: "closed" },
    ];

    const techniques = (a: Alert) => [...(a.attack || []), ...(a.atlas || [])];
    const fmt = (iso: string) => iso.replace("T", " ").replace("Z", " UTC");

    const statusMatch = (a: Alert) =>
      statusFilter.value === "all" ||
      (statusFilter.value === "open" ? a.status !== "closed" : a.status === statusFilter.value);

    const filtered = computed(() => {
      const q = (query.value || "").toLowerCase();
      return alerts.value
        .filter((a) => sevFilter.value.includes(a.severity) && statusMatch(a))
        .filter((a) =>
          !q ||
          [a.rule, a.namespace, a.workload, a.id, ...techniques(a)].join(" ").toLowerCase().includes(q)
        );
    });

    // The list shows every open alert, so the badge in the menu and the table agree. The range only says how many of them
    // had activity (were seen again) inside it: the rest are quiet, such as image-signature alerts that stay open until fixed.
    const activeInRange = computed(() => {
      const since = Date.now() - rangeMs(store.state.timeRange);
      return filtered.value.filter((a) => new Date(a.lastSeen).getTime() >= since).length;
    });

    const countBy = (s: Severity) => alerts.value.filter((a) => a.severity === s && statusMatch(a)).length;
    const toggleSev = (s: Severity) => {
      sevFilter.value = sevFilter.value.includes(s)
        ? sevFilter.value.filter((x) => x !== s)
        : [...sevFilter.value, s];
    };
    const reset = () => {
      query.value = "";
      sevFilter.value = [...SEVERITIES];
      statusFilter.value = "all";
    };

    const groupBy = ref<"none" | "rule" | "namespace" | "severity">("none");
    const groupOptions = [
      { label: t("ks.alerts.group.none"), value: "none" },
      { label: t("ks.alerts.group.rule"), value: "rule" },
      { label: t("ks.alerts.group.namespace"), value: "namespace" },
      { label: t("ks.alerts.group.severity"), value: "severity" },
    ];
    const groups = computed(() => {
      if (groupBy.value === "none") return [];
      const map = new Map<string, { key: string; count: number; alerts: number; top: Severity; lastSeen: string }>();
      for (const a of filtered.value) {
        const key = String(a[groupBy.value]);
        const g = map.get(key) || { key, count: 0, alerts: 0, top: a.severity, lastSeen: a.lastSeen };
        g.count += a.count;
        g.alerts += 1;
        if (rank[a.severity] < rank[g.top]) g.top = a.severity;
        if (a.lastSeen > g.lastSeen) g.lastSeen = a.lastSeen;
        map.set(key, g);
      }
      return [...map.values()];
    });
    const groupColumns: QTableColumn[] = [
      { name: "key", label: t("ks.alerts.col.group"), field: "key", align: "left", sortable: true },
      { name: "alerts", label: t("ks.alerts.col.alerts"), field: "alerts", align: "right", sortable: true },
      { name: "count", label: t("ks.alerts.col.occurrences"), field: "count", align: "right", sortable: true },
      { name: "top", label: t("ks.alerts.col.highest"), field: "top", align: "left", sortable: true, sort: (a: Severity, b: Severity) => rank[a] - rank[b] },
      { name: "lastSeen", label: t("ks.alerts.col.lastSeen"), field: "lastSeen", align: "left", sortable: true, format: (v: string) => v.slice(11, 19) },
    ];
    const drill = (row: { key: string }) => {
      if (groupBy.value === "severity") {
        sevFilter.value = [row.key as Severity];
      } else {
        query.value = row.key;
      }
      groupBy.value = "none";
    };

    const columns: QTableColumn[] = [
      { name: "severity", label: t("ks.alerts.col.severity"), field: "severity", align: "left", sortable: true, sort: (a: Severity, b: Severity) => rank[a] - rank[b] },
      { name: "rule", label: t("ks.alerts.col.rule"), field: "rule", align: "left", sortable: true },
      { name: "namespace", label: t("ks.alerts.col.namespace"), field: "namespace", align: "left", sortable: true },
      { name: "source", label: t("ks.alerts.col.source"), field: "source", align: "left", sortable: true },
      { name: "techniques", label: t("ks.alerts.col.techniques"), field: "id", align: "left" },
      { name: "count", label: t("ks.alerts.col.count"), field: "count", align: "right", sortable: true },
      { name: "lastSeen", label: t("ks.alerts.col.lastSeen"), field: "lastSeen", align: "left", sortable: true, format: (v: string) => v.slice(11, 19) },
      { name: "status", label: t("ks.alerts.col.status"), field: "status", align: "left", sortable: true },
    ];

    const detailOpen = ref(false);
    const selected = ref<Alert | null>(null);
    const open = async (row: Alert) => {
      selected.value = row;
      detailOpen.value = true;
      try {
        // The list does not carry linked proposals; the detail does.
        const d = toAlert(await core.alert(row.apiId));
        if (selected.value?.apiId === row.apiId) selected.value = { ...row, proposal: d.proposal };
      } catch {
        /* the list data is enough to show the drawer */
      }
    };
    const setStatus = async (s: Alert["status"]) => {
      const row = selected.value;
      if (!row) return;
      try {
        await core.setAlertStatus(row.apiId, statusToApi(s));
        row.status = s;
        const inList = alerts.value.find((a) => a.apiId === row.apiId);
        if (inList) inList.status = s;
      } catch {
        $q.notify({ message: t("ks.core.failed"), color: "negative", position: "bottom-right" });
      }
    };

    watch(
      () => route.query.id,
      (id) => {
        const hit = alerts.value.find((a) => a.id === id);
        if (hit) open(hit);
      },
      { immediate: true }
    );
    // A deep link to an alert (?id=ALT-0412) opens once the list has arrived.
    watch(alerts, () => {
      const id = route.query.id;
      const hit = id ? alerts.value.find((a) => a.id === id) : undefined;
      if (hit && !detailOpen.value) open(hit);
    });

    return {
      total,
      sumReply,
      sumLoading,
      sumFailed,
      writeSummary,
      t, coreStatus, rangeLabel, loading, loaded, error, reload, alerts, query, sevFilter, statusFilter, statusOptions, SEVERITIES,
      filtered, activeInRange, columns, countBy, toggleSev, reset, techniques, fmt,
      detailOpen, selected, open, setStatus,
      groupBy, groupOptions, groups, groupColumns, drill,
    };
  },
});
</script>

<style lang="scss">
.ks-filterbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  padding: 12px 16px;
  margin-bottom: 16px;
}

.ks-filterbar__query {
  flex: 1 1 320px;
}

.ks-filterbar__status {
  flex: 0 0 180px;
}

.ks-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.ks-chip {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 32px;
  padding: 0 10px;
  border: 1px solid var(--ks-border-strong);
  border-radius: var(--ks-radius);
  background: transparent;
  color: var(--ks-text);
  font: inherit;
  cursor: pointer;
  opacity: 0.55;
  transition: opacity 150ms ease-out, background-color 150ms ease-out;

  &:hover {
    background: var(--ks-panel-2);
  }
}

.ks-chip--on {
  opacity: 1;
  background: var(--ks-panel-2);
}

.ks-chip__count {
  font-size: 12px;
  color: var(--ks-text-2);
}

.ks-table .q-table tbody tr {
  cursor: pointer;
}

.ks-rule {
  font-weight: 600;
}

.ks-rule__sub {
  font-family: var(--ks-mono);
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-status {
  font-size: 13px;
  color: var(--ks-text-2);
}

.ks-status--new {
  color: var(--ks-text);
  font-weight: 600;
}

.ks-status--escalated {
  color: var(--ks-sev-high);
  font-weight: 600;
}

.ks-empty {
  display: flex;
  align-items: center;
  gap: 16px;
  width: 100%;
  padding: 24px 8px;
  color: var(--ks-text-2);

  p {
    margin: 2px 0 0;
    font-size: 13px;
  }
}

.ks-detail.q-drawer,
.q-drawer.ks-detail {
  background: var(--ks-panel);
}

.ks-detail__inner {
  padding: 20px 24px 24px;
}

.ks-detail__head {
  display: flex;
  justify-content: space-between;
  gap: 16px;

  h2 {
    margin: 4px 0 8px;
    font-size: 18px;
    font-weight: 600;
    line-height: 26px;
  }
}

.ks-detail__id {
  color: var(--ks-text-3);
}

.ks-detail__tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ks-detail__section {
  margin-top: 24px;

  h3 {
    margin: 0 0 8px;
    font-size: 13px;
    font-weight: 600;
    color: var(--ks-text-2);
  }
}

.ks-detail__summary {
  margin: 0;
  font-size: 15px;
  line-height: 24px;
}

.ks-detail__note {
  margin: 8px 0 0;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-evlist {
  list-style: none;
  margin: 0;
  padding: 0;

  li {
    display: grid;
    grid-template-columns: auto 1fr auto;
    gap: 10px;
    align-items: start;
    padding: 10px 0;
    border-top: 1px solid var(--ks-border);
  }

  code {
    display: block;
    word-break: break-word;
    color: var(--ks-text);
  }
}

.ks-evlist__meta {
  margin-top: 2px;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-kv {
  margin: 0;

  div {
    display: flex;
    justify-content: space-between;
    padding: 6px 0;
    border-top: 1px solid var(--ks-border);
  }

  dt {
    color: var(--ks-text-2);
  }

  dd {
    margin: 0;
  }
}

.ks-proposal {
  padding: 14px 16px;
  border: 1px solid var(--ks-border-strong);
  border-radius: var(--ks-radius);
  background: var(--ks-panel-2);

  p {
    margin: 0 0 8px;
  }
}

.ks-detail__foot {
  display: flex;
  gap: 8px;
  margin-top: 24px;
  padding-top: 16px;
  border-top: 1px solid var(--ks-border);
}
.ks-sum__head {
  font-weight: 600;
  margin: 0 0 var(--ks-space-2, 8px);
}
.ks-sum__h {
  font-size: 0.8125rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  margin: var(--ks-space-3, 16px) 0 var(--ks-space-1, 4px);
}
.ks-sum__list {
  margin: 0;
  padding-left: 1.25rem;
}
.ks-sum__cmds {
  margin: 0;
  padding: 8px 12px;
  overflow-x: auto;
  white-space: pre;
}
</style>
