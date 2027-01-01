<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.integrations.title") }}</h1>
      </div>
      <div class="ks-pagehead__acts">
        <span v-if="lastChecked" class="ks-muted" data-cy="last-checked">{{ t("ks.integrations.lastChecked", { time: lastChecked }) }}</span>
        <q-btn outline no-caps color="primary" icon="update" :label="t('ks.integrations.checkUpdates')" :loading="checking" data-cy="check-updates" @click="checkUpdates" />
      </div>
    </header>

    <ks-state :loading="loading" :loaded="true" :error="error" @retry="reloadAll" />

    <section v-for="g in groups" :key="g.id" class="ks-igroup ks-igroup--compact" :aria-labelledby="`ig-${g.id}`">
      <h2 :id="`ig-${g.id}`" class="ks-igroup__title">{{ g.title }}</h2>
      <div class="ks-itiles">
        <article
          v-for="c in g.cards"
          :key="c.id"
          class="ks-itile"
          :class="`ks-itile--${c.state}`"
          :data-cy="`integration-${c.id}`"
          role="button"
          tabindex="0"
          :title="c.desc"
          @click="detailId = c.id"
          @keydown.enter.prevent="detailId = c.id"
          @keydown.space.prevent="detailId = c.id"
        >
          <q-icon :name="c.icon" size="20px" class="ks-itile__icon" aria-hidden="true" />
          <div class="ks-itile__main">
            <h3 class="ks-itile__title">{{ c.title }}</h3>
            <div v-if="c.tool" class="ks-itile__ver ks-mono" :data-cy="`version-${c.id}`">{{ c.tool.installed || t("ks.integrations.unknownVersion") }}<template v-if="c.tool.latest && c.tool.latest !== c.tool.installed"> → {{ c.tool.latest }}</template></div>
            <div v-else class="ks-itile__ver ks-muted">{{ stateLabel(c.state) }}</div>
          </div>
          <div class="ks-itile__badges">
            <span class="ks-badge" :class="`ks-badge--${c.state}`">{{ stateLabel(c.state) }}</span>
            <span v-if="c.tool && c.tool.status !== 'current'" class="ks-badge" :class="`ks-badge--${toolBadge(c.tool.status)}`" :data-cy="`status-${c.id}`">{{ t(`ks.integrations.toolStatus.${c.tool.status}`) }}</span>
            <span v-else-if="c.tool" class="ks-sr" :data-cy="`status-${c.id}`">{{ t(`ks.integrations.toolStatus.${c.tool.status}`) }}</span>
          </div>
        </article>
      </div>
    </section>

    <div v-if="upgradeRequests.length" class="ks-irequests">
      <q-btn flat dense no-caps color="primary" icon="pending_actions" :label="t('ks.integrations.upgradeRequests') + ' (' + upgradeRequests.length + ')'" data-cy="open-upgrade-requests" @click="requestsOpen = true" />
    </div>

    <q-dialog :model-value="!!detailCard" @update:model-value="(v: boolean) => { if (!v) detailId = null; }">
      <q-card class="ks-dialog ks-idetail">
        <q-card-section v-if="detailCard">
          <template v-for="c in [detailCard]" :key="c.id">
          <article class="ks-icard" :data-cy="`detail-${c.id}`">
          <header class="ks-icard__head">
            <q-icon :name="c.icon" size="22px" class="ks-icard__icon" aria-hidden="true" />
            <h3 class="ks-icard__title">{{ c.title }}</h3>
            <span class="ks-badge" :class="`ks-badge--${c.state}`">{{ stateLabel(c.state) }}</span>
          </header>
          <p class="ks-icard__desc">{{ c.desc }}</p>

          <dl v-if="c.tool" class="ks-icard__ver" :data-cy="`version-${c.id}`">
            <div>
              <dt>{{ t("ks.integrations.installed") }}</dt>
              <dd class="ks-mono">{{ c.tool.installed || t("ks.integrations.unknownVersion") }}</dd>
              <dd v-if="c.tool.installed_source" class="ks-icard__src">{{ t(`ks.integrations.source.${c.tool.installed_source}`) }}</dd>
              <dd v-else class="ks-icard__src" :data-cy="`hint-${c.id}`">{{ c.tool.group === "alerting" || c.tool.group === "tooling" ? t("ks.integrations.notReportedServer") : t("ks.integrations.notReported") }}</dd>
            </div>
            <div>
              <dt>{{ t("ks.integrations.latest") }}</dt>
              <dd class="ks-mono">
                <a v-if="c.tool.latest && c.tool.latest_url" :href="c.tool.latest_url" target="_blank" rel="noopener noreferrer">{{ c.tool.latest }}</a>
                <template v-else>{{ c.tool.latest || "—" }}</template>
              </dd>
            </div>
            <div>
              <dt>{{ t("ks.integrations.updateStatus") }}</dt>
              <dd><span class="ks-badge" :class="`ks-badge--${toolBadge(c.tool.status)}`" :data-cy="`status-${c.id}`">{{ t(`ks.integrations.toolStatus.${c.tool.status}`) }}</span></dd>
            </div>
          </dl>
          <p v-if="c.tool && c.tool.status === 'major_upgrade'" class="ks-icard__error">{{ t("ks.integrations.majorWarning") }}</p>
          <p v-if="c.tool && c.tool.check_error" class="ks-icard__error">{{ t("ks.integrations.checkFailed") }}: {{ c.tool.check_error }}</p>

          <dl v-if="c.stats" class="ks-icard__stats">
            <div><dt>{{ t("ks.integrations.sent") }}</dt><dd>{{ c.stats.sent }}</dd></div>
            <div><dt>{{ t("ks.integrations.pending") }}</dt><dd>{{ c.stats.pending }}</dd></div>
            <div><dt>{{ t("ks.integrations.failed") }}</dt><dd>{{ c.stats.failed }}</dd></div>
            <div><dt>{{ t("ks.integrations.lastSent") }}</dt><dd>{{ c.stats.last_sent_at ? ago(c.stats.last_sent_at) : t("ks.integrations.never") }}</dd></div>
          </dl>
          <p v-if="c.stats && c.stats.last_error" class="ks-icard__error" role="status">
            {{ t("ks.integrations.lastError") }}: {{ c.stats.last_error }}
          </p>
          <p v-if="c.note" class="ks-icard__note">{{ c.note }}</p>

          <div class="ks-icard__actions">
            <q-btn v-if="c.tool && canUpgrade(c.tool)" unelevated dense no-caps color="primary" icon="system_update_alt" :label="t('ks.integrations.update', { version: c.tool.latest })" :data-cy="`update-${c.id}`" @click="c.tool && openUpgrade(c.tool)" />
            <span v-if="c.tool && c.tool.upgrade_request" class="ks-tag" :data-cy="`requested-${c.id}`">{{ t("ks.integrations.upgradeRequested", { id: c.tool.upgrade_request }) }}</span>
            <q-btn v-if="c.test" outline dense no-caps color="primary" icon="send" :label="t('ks.integrations.test')" :loading="testing === c.id" @click="c.test && runTest(c.test)" />
            <q-btn v-if="c.connect" outline dense no-caps color="primary" icon="link" :label="t('ks.integrations.connect')" :data-cy="`connect-${c.id}`" @click="openConnect" />
            <q-btn v-if="c.link" flat dense no-caps color="primary" icon-right="arrow_forward" :label="t('ks.integrations.open')" :to="c.link" />
            <q-btn v-if="c.href" flat dense no-caps color="primary" icon-right="open_in_new" :label="t('ks.integrations.openUi')" :href="c.href" target="_blank" rel="noopener noreferrer" :data-cy="`open-${c.id}`" />
            <q-btn v-if="c.setup" flat dense no-caps color="primary" :icon-right="open[c.id] ? 'expand_less' : 'expand_more'" :label="open[c.id] ? t('ks.integrations.hide') : t('ks.integrations.setup')" :aria-expanded="!!open[c.id]" @click="open[c.id] = !open[c.id]" />
          </div>
          <div v-if="c.setup && open[c.id]" class="ks-icard__setup">
            <p v-if="c.env" class="ks-muted">{{ t("ks.integrations.envNote") }}</p>
            <pre class="ks-code ks-mono" tabindex="0">{{ c.setup }}</pre>
            <q-btn flat dense no-caps color="primary" icon="content_copy" :label="copied === c.id ? t('ks.integrations.copied') : t('ks.integrations.copy')" @click="c.setup && copy(c.id, c.setup)" />
          </div>
          </article>
          </template>
        </q-card-section>
        <q-card-actions align="right"><q-btn flat no-caps :label="t('ks.tokens.done')" @click="detailId = null" /></q-card-actions>
      </q-card>
    </q-dialog>

    <q-dialog v-model="requestsOpen">
      <q-card class="ks-dialog ks-idetail">
        <q-card-section>
    <section data-cy="upgrade-requests">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.integrations.upgradeRequests") }}</h2></header>
      <article v-for="r in upgradeRequests" :key="r.id" class="ks-urequest">
        <div class="ks-urequest__main">
          <div>
            <strong>{{ r.payload.name }}</strong>
            <span class="ks-mono"> {{ r.payload.from || t("ks.integrations.unknownVersion") }} → {{ r.payload.to }}</span>
            <span class="ks-decision" :class="`ks-decision--${r.status}`">{{ t(`ks.risk.state.${r.status}`) }}</span>
          </div>
          <p class="ks-icard__note">{{ t("ks.risk.requestedBy", { who: r.requested_by }) }} · {{ r.reason }}</p>
          <p class="ks-urequest__how">{{ r.payload.instructions }}</p>
          <p v-if="r.payload.major" class="ks-icard__error">{{ t("ks.integrations.majorWarning") }}</p>
          <p v-if="r.status !== 'pending' && r.decision_reason" class="ks-icard__note">{{ r.decided_by }}: {{ r.decision_reason }}</p>
        </div>
        <div v-if="r.status === 'pending'" class="ks-approval__acts">
          <q-btn unelevated no-caps color="primary" :label="t('ks.approvals.approve')" :disable="!canDecide(r)" @click="decideUpgrade(r, true)" />
          <q-btn outline no-caps color="primary" :label="t('ks.approvals.reject')" :disable="!canDecide(r)" @click="decideUpgrade(r, false)" />
          <p v-if="isMine(r)" class="ks-icard__note">{{ allowSelf ? t("ks.risk.ownAllowed") : t("ks.risk.own") }}</p>
        </div>
      </article>
      <p class="ks-icard__note q-pa-md">{{ t("ks.integrations.upgradeNote") }}</p>
    </section>

        </q-card-section>
        <q-card-actions align="right"><q-btn flat no-caps :label="t('ks.tokens.done')" @click="requestsOpen = false" /></q-card-actions>
      </q-card>
    </q-dialog>

    <q-dialog v-model="upgrade.open" persistent>
      <q-card class="ks-dialog ks-connect" data-cy="upgrade-dialog">
        <q-card-section>
          <h2 class="ks-dialog__title">{{ t("ks.integrations.upgradeTitle", { name: upgrade.tool?.name }) }}</h2>
          <p class="ks-mono">{{ upgrade.tool?.installed || t("ks.integrations.unknownVersion") }} → {{ upgrade.tool?.latest }}</p>
          <p v-if="upgrade.tool?.status === 'major_upgrade'" class="ks-icard__error">{{ t("ks.integrations.majorWarning") }}</p>
          <p class="ks-muted">{{ t(allowSelf ? "ks.integrations.upgradeTextSelf" : "ks.integrations.upgradeText") }}</p>
          <q-input v-model="upgrade.reason" outlined autogrow :label="t('ks.risk.reasonLabel')" data-cy="upgrade-reason" />
        </q-card-section>
        <q-card-actions align="right">
          <q-btn flat no-caps :label="t('ks.approvals.cancel')" @click="upgrade.open = false" />
          <q-btn unelevated no-caps color="primary" :label="t('ks.integrations.requestUpgrade')" :disable="upgrade.reason.trim().length < 3" :loading="upgrade.busy" data-cy="upgrade-submit" @click="submitUpgrade" />
        </q-card-actions>
      </q-card>
    </q-dialog>

    <q-dialog v-model="connectOpen" persistent>
      <q-card class="ks-dialog ks-connect" data-cy="connect-dialog">
        <q-card-section>
          <h2 class="ks-dialog__title">{{ t("ks.integrations.connectTitle") }}</h2>
          <template v-if="!connectToken">
            <p>{{ t("ks.integrations.connectText") }}</p>
            <q-select v-model="connectDays" dense outlined emit-value map-options :options="dayOptions" :label="t('ks.tokens.lifetime')" />
          </template>
          <template v-else>
            <p class="ks-muted">{{ t("ks.integrations.connectShown") }}</p>
            <h3>{{ t("ks.integrations.connectAgent") }}</h3>
            <pre class="ks-code ks-mono" tabindex="0" data-cy="connect-agent">{{ agentCommand }}</pre>
            <h3>{{ t("ks.integrations.connectFluent") }}</h3>
            <pre class="ks-code ks-mono" tabindex="0" data-cy="connect-fluent">{{ fluentBlock }}</pre>
            <h3>{{ t("ks.integrations.connectTest") }}</h3>
            <pre class="ks-code ks-mono" tabindex="0">{{ testCommand }}</pre>
          </template>
        </q-card-section>
        <q-card-actions align="right">
          <q-btn v-if="connectToken" outline no-caps color="primary" icon="content_copy" :label="copied === 'all' ? t('ks.integrations.copied') : t('ks.integrations.copyAll')" @click="copy('all', allText)" />
          <q-btn flat no-caps :label="connectToken ? t('ks.tokens.done') : t('ks.approvals.cancel')" @click="closeConnect" />
          <q-btn v-if="!connectToken" unelevated no-caps color="primary" :label="t('ks.integrations.connectCreate')" :loading="connecting" @click="createConnection" />
        </q-card-actions>
      </q-card>
    </q-dialog>

    <section class="ks-panel q-mt-lg">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.integrations.agentsTitle") }}</h2></header>
      <q-table flat class="ks-table" :rows="agents" :columns="agentCols" row-key="name" hide-pagination :pagination="{ rowsPerPage: 0 }" :no-data-label="t('ks.integrations.agentsNone')" />
    </section>

    <section class="ks-panel q-mt-lg">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.integrations.deliveriesTitle") }}</h2></header>
      <q-table flat class="ks-table" :rows="deliveries" :columns="deliveryCols" row-key="id" hide-pagination :pagination="{ rowsPerPage: 0 }" :no-data-label="t('ks.integrations.deliveriesNone')">
        <template #body-cell-status="props">
          <q-td :props="props"><span class="ks-tag" :title="props.row.last_error || ''">{{ props.value }}</span></q-td>
        </template>
      </q-table>
    </section>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, onMounted, reactive, ref } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import { useStore } from "vuex";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ApiGovernanceRequest, type ApiTool, type ChannelKind, type ChannelStats, type ToolStatus } from "../services/core";

type CardState = "active" | "off" | "attention" | "waiting" | "available";
interface Card {
  id: string;
  icon: string;
  title: string;
  desc: string;
  state: CardState;
  stats?: ChannelStats;
  note?: string;
  test?: ChannelKind;
  connect?: boolean;
  link?: string;
  href?: string;
  setup?: string;
  env?: boolean;
  tool?: ApiTool;
}

const origin = window.location.origin;
// The read-only Chainloop UI runs on the same machine as this console (chainloop-ui, 127.0.0.1:18090), so it follows the host you opened.
const chainloopUrl = `${window.location.protocol}//${window.location.hostname}:18090`;
// Radar (read-only Kubernetes UI with an MCP server) is a ClusterIP service in the radar namespace. It is opened through
// a port-forward on this machine: kubectl -n radar port-forward svc/radar 9280:9280
const radarUrl = `${window.location.protocol}//${window.location.hostname}:9280`;

export default defineComponent({
  name: "PageIntegrations",
  components: { KsState },
  setup() {
    const $q = useQuasar();
    const { t } = useI18n();
    const ints = useAsync(() => core.integrations(), null as Awaited<ReturnType<typeof core.integrations>> | null);
    const agentsQ = useAsync(() => core.agents(), [] as Awaited<ReturnType<typeof core.agents>>);
    const deliveriesQ = useAsync(() => core.notifications(), [] as Awaited<ReturnType<typeof core.notifications>>);
    const status = useAsync(() => core.status(), null as Awaited<ReturnType<typeof core.status>> | null);
    const server = useAsync(() => core.serverStatus(), null as Awaited<ReturnType<typeof core.serverStatus>> | null);
    const toolsQ = useAsync(() => core.tools(), { tools: [] as ApiTool[] });
    const upgradesQ = useAsync(() => core.governance({ kind: "tool_upgrade" }), { items: [] as ApiGovernanceRequest[], max_days: 90 });
    const store = useStore();

    const loading = computed(() => ints.loading.value || agentsQ.loading.value);
    const error = computed(() => ints.error.value);
    const reloadAll = async () => {
      await Promise.all([ints.reload(), agentsQ.reload(), deliveriesQ.reload(), status.reload(), server.reload(), toolsQ.reload(), upgradesQ.reload()]);
    };

    // Whether a UI on this machine answers. The page cannot read its reply (another origin), only that something answered.
    const answers = async (url: string): Promise<boolean> => {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 4000);
      try {
        await fetch(url, { mode: "no-cors", signal: ctl.signal });
        return true;
      } catch {
        return false;
      } finally {
        clearTimeout(timer);
      }
    };
    const chainloopUp = ref<boolean | null>(null);
    const radarUp = ref<boolean | null>(null);
    const upState = (up: boolean | null): CardState => (up === null ? "waiting" : up ? "active" : "attention");
    const chainloopState = computed<CardState>(() => upState(chainloopUp.value));
    const radarState = computed<CardState>(() => upState(radarUp.value));
    onMounted(async () => {
      [chainloopUp.value, radarUp.value] = await Promise.all([answers(chainloopUrl), answers(radarUrl)]);
    });

    const open = reactive<Record<string, boolean>>({});
    const detailId = ref<string | null>(null);
    const requestsOpen = ref(false);
    const copied = ref("");
    const testing = ref("");

    const ago = (iso: string) => {
      const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
      if (s < 90) return `${Math.round(s)}s`;
      if (s < 5400) return `${Math.round(s / 60)}m`;
      if (s < 129600) return `${Math.round(s / 3600)}h`;
      return `${Math.round(s / 86400)}d`;
    };
    const channelState = (c?: ChannelStats): CardState => (!c || !c.configured ? "off" : c.failed > 0 || (c.pending > 0 && c.last_error) ? "attention" : "active");

    const agentFresh = computed(() => agentsQ.data.value.some((a) => Date.now() - new Date(a.last_seen).getTime() < 5 * 60_000));
    const minSev = computed(() => ints.data.value?.min_severity ?? "high");

    const groups = computed(() => {
      const sev = t("ks.integrations.minSeverity", { severity: minSev.value });
      const chan = (id: ChannelKind, icon: string, title: string, desc: string, setup: string): Card => {
        const c = ints.data.value?.channels[id];
        return { id, icon, title, desc, state: channelState(c), stats: c?.configured ? c : undefined, note: c?.configured ? [c.host, sev].filter(Boolean).join(" · ") : undefined, test: c?.configured ? id : undefined, env: true, setup };
      };
      const tail = `KUBESEARCH_NOTIFY_MIN_SEVERITY=high\nKUBESEARCH_CONSOLE_URL=${origin}`;
      const alerting: Card[] = [
        chan("keep", "notifications_active", "Keep", t("ks.integrations.keepDesc"), `KUBESEARCH_KEEP_URL=http://keep-backend.keep.svc:8080\nKUBESEARCH_KEEP_API_KEY=<a Keep API key that may write alerts>\n${tail}`),
        chan("mattermost", "forum", "Mattermost", t("ks.integrations.mattermostDesc"), `KUBESEARCH_MATTERMOST_WEBHOOK_URL=https://chat.example.com/hooks/<webhook id>\n${tail}`),
        chan("slack", "tag", "Slack", t("ks.integrations.slackDesc"), `KUBESEARCH_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/<ids>\n${tail}`),
        chan("pagerduty", "emergency", "PagerDuty", t("ks.integrations.pagerdutyDesc"), `KUBESEARCH_PAGERDUTY_ROUTING_KEY=<an Events API v2 integration key>\n${tail}`),
        chan("webhook", "webhook", t("ks.integrations.webhookTitle"), t("ks.integrations.webhookDesc"), `KUBESEARCH_WEBHOOK_URL=https://receiver.example.com/kubesearch\nKUBESEARCH_WEBHOOK_SECRET=<a long random secret>\n# each request carries X-KubeSearch-Timestamp and X-KubeSearch-Signature: sha256=HMAC(secret, timestamp + "." + body)\n${tail}`),
        chan("email", "mail", t("ks.integrations.emailTitle"), t("ks.integrations.emailDesc"), `KUBESEARCH_SMTP_HOST=smtp.example.com\nKUBESEARCH_SMTP_PORT=587\nKUBESEARCH_SMTP_TLS=starttls\nKUBESEARCH_SMTP_USER=<login>\nKUBESEARCH_SMTP_PASSWORD=<password>\nKUBESEARCH_SMTP_FROM=kubesearch@example.com\nKUBESEARCH_SMTP_TO=ops@example.com, oncall@example.com\n${tail}`),
      ];
      const collection: Card[] = [
        {
          id: "agent", icon: "memory", title: t("ks.cli.goAgent"), desc: t("ks.integrations.agentDesc"), state: agentFresh.value ? "active" : agentsQ.data.value.length ? "attention" : "available", connect: true,
          setup: `# create an ingest token on the API tokens page, then:\nexport KUBESEARCH_INGEST_TOKEN=ksat_...\nkubesearch-agent --server ${origin} --cluster my-cluster --exclude-namespaces kube-system\n\n# read and redact without sending anything:\nkubesearch-agent --server ${origin} --dry-run --once`,
        },
        {
          id: "fluentbit", icon: "stream", title: "Fluent Bit", desc: t("ks.integrations.fluentbitDesc"), connect: true, state: server.data.value?.ingest.state === "ok" ? "active" : server.data.value?.ingest.state === "stale" ? "attention" : "waiting",
          setup: "kubectl apply -f k8s/fluent-bit-daemonset.yaml\n# the DaemonSet reads its ingest token from the kubesearch-ingest Secret",
        },
      ];
      const ex = (what: string, file: string) => `kubesearch ingest ${what} ${file}`;
      const scanCounts = ints.data.value?.scanners ?? {};
      const scanState = (id: string): CardState => ((scanCounts[id] ?? 0) > 0 ? "active" : "available");
      const scanNote = (id: string): string | undefined =>
        (scanCounts[id] ?? 0) > 0 ? t("ks.integrations.openFindings", { n: (scanCounts[id] ?? 0).toLocaleString(), cluster: ints.data.value?.cluster ?? "" }) : undefined;
      const scanners: Card[] = [
        { id: "trivy", icon: "bug_report", title: "Trivy", desc: t("ks.integrations.trivyDesc"), state: scanState("trivy"), note: scanNote("trivy"), setup: `trivy image --format json -o trivy.json IMAGE\n${ex("trivy", "trivy.json")}` },
        { id: "grype", icon: "bug_report", title: "Grype", desc: t("ks.integrations.grypeDesc"), state: scanState("grype"), note: scanNote("grype"), setup: `grype IMAGE -o json > grype.json\n${ex("grype", "grype.json")}` },
        { id: "cosign", icon: "verified", title: "cosign", desc: t("ks.integrations.cosignDesc"), state: scanState("cosign"), note: scanNote("cosign"), setup: `cosign verify IMAGE --key cosign.pub --output json > cosign.json\n${ex("cosign", "cosign.json")}` },
        { id: "cyclonedx", icon: "inventory_2", title: "CycloneDX", desc: t("ks.integrations.cyclonedxDesc"), state: scanState("cyclonedx"), note: scanNote("cyclonedx"), setup: ex("cyclonedx", "bom.cdx.json") },
        { id: "radar-issues", icon: "troubleshoot", title: "Radar issues", desc: t("ks.integrations.radarIssuesDesc"), state: scanState("radar"), note: scanNote("radar"), setup: `curl -s http://127.0.0.1:9280/api/issues > radar.json
${ex("radar", "radar.json")}
# or run scripts/report-radar.sh (the kubesearch-radar.timer unit runs it every 5 minutes)` },
        { id: "owasp-cve-lite", icon: "security", title: "OWASP CVE Lite", desc: t("ks.integrations.owaspCveLiteDesc"), state: scanState("owasp-cve-lite"), note: scanNote("owasp-cve-lite") ?? t("ks.integrations.owaspNote"), setup: `owasp-cve-lite scan --format json --output owasp.json .
${ex("owasp-cve-lite", "owasp.json")}
# List the upgrades it says are needed (it changes no files):
owasp-cve-lite heal .` },
        { id: "drift", icon: "difference", title: t("ks.integrations.driftTitle"), desc: t("ks.integrations.driftDesc"), state: scanState("drift"), note: scanNote("drift"), setup: `# compares the manifests in k8s/ with the live objects; reads only, changes nothing\nuv run --package kubesearch-services python scripts/drift_check.py --out drift.json\n${ex("drift", "drift.json")}` },
      ];
      const byTool = new Map(toolsQ.data.value.tools.map((x) => [x.id, x]));
      const ollama = status.data.value?.ollama;
      const coreActive: CardState = ints.data.value || status.data.value ? "active" : "available";
      const serverActive: CardState = server.data.value || ints.data.value ? "active" : "available";
      const tooling: Card[] = [
        { id: "ollama", icon: "psychology", title: "Ollama", desc: t("ks.integrations.ollamaDesc"), state: ollama ? (ollama.reachable && !ollama.models_missing.length ? "active" : "attention") : "waiting",
          note: ollama?.models_missing.length ? ollama.models_missing.join(", ") : undefined },
        { id: "flux", icon: "sync_alt", title: "Flux", desc: t("ks.integrations.fluxDesc"), state: byTool.get("flux")?.installed ? "active" : "available", setup: "flux --version\nflux check --pre\n# bootstrap or upgrade a cluster to the version shown above:\nflux install" },
        { id: "mcp", icon: "extension", title: "MCP server", desc: t("ks.integrations.mcpDesc"), state: coreActive, setup: `kubesearch-mcp --transport http  # streamable HTTP on :8091, bearer-token auth\n# client: { "url": "http://HOST:8091/mcp", "headers": { "Authorization": "Bearer ksat_..." } }` },
        { id: "cve-now", icon: "rss_feed", title: "cve.now MCP", desc: t("ks.integrations.cveNowDesc"), state: "available", note: "https://mcp.cve.now/mcp · search, execute", setup: `claude mcp add --transport http cve-now https://mcp.cve.now/mcp\n# or in mcp_config.json / .cursor/mcp.json:\n# { "mcpServers": { "cve-now": { "url": "https://mcp.cve.now/mcp" } } }` },
        { id: "chainloop", icon: "verified_user", title: "Chainloop", desc: t("ks.integrations.chainloopDesc"), state: chainloopState.value, note: chainloopUp.value === null ? undefined : t(chainloopUp.value ? "ks.integrations.chainloopUp" : "ks.integrations.chainloopDown", { url: chainloopUrl }), href: chainloopUrl },
        { id: "radar", icon: "hub", title: "Radar", desc: t("ks.integrations.radarDesc"), state: radarState.value, note: radarUp.value === null ? undefined : t(radarUp.value ? "ks.integrations.radarUp" : "ks.integrations.radarDown", { url: radarUrl }), setup: "# Radar runs inside the cluster (radar namespace, ClusterIP). Open it on this machine with:\nkubectl -n radar port-forward svc/radar 9280:9280\n# then browse to http://127.0.0.1:9280 (read-only MCP endpoint: http://127.0.0.1:9280/mcp-readonly)", href: radarUrl },
        { id: "radar-mcp", icon: "extension", title: "Radar MCP", desc: t("ks.integrations.radarMcpDesc"), state: radarState.value, note: "http://127.0.0.1:9280/mcp-readonly", setup: "# Read-only endpoint (28 tools). Do not register /mcp: unless Radar runs with --mcp-read-only, it also lists apply_resource, delete_resource, patch_resource and manage_*.\nkubectl -n radar port-forward svc/radar 9280:9280\nclaude mcp add --transport http radar http://127.0.0.1:9280/mcp-readonly" },
        { id: "cli", icon: "terminal", title: "kubesearch CLI", desc: t("ks.integrations.cliDesc"), state: serverActive, link: "/cli" },
        { id: "sbom", icon: "fact_check", title: t("ks.integrations.sbomTitle"), desc: t("ks.integrations.sbomDesc"), state: serverActive, setup: `# these need a token with the read scope (API tokens page)\nAUTH="Authorization: Bearer $KUBESEARCH_TOKEN"\ncurl -s -H "$AUTH" ${origin}/api/sbom -o kubesearch-ai.cdx.json\ncurl -s -H "$AUTH" ${origin}/api/sbom/signature -o kubesearch-ai.cdx.json.sig\ncurl -s -H "$AUTH" ${origin}/api/sbom/key -o cosign.pub\ncosign verify-blob --key cosign.pub --signature kubesearch-ai.cdx.json.sig kubesearch-ai.cdx.json` },
      ];
      const toolId = (cardId: string) => (cardId === "fluentbit" ? "fluent-bit" : cardId);
      const withTool = (cards: Card[]): Card[] => cards.map((c) => ({ ...c, tool: byTool.get(toolId(c.id)) }));
      return [
        { id: "alerting", title: t("ks.integrations.groupAlerting"), cards: withTool(alerting) },
        { id: "collection", title: t("ks.integrations.groupCollection"), cards: withTool(collection) },
        { id: "scanners", title: t("ks.integrations.groupScanners"), cards: withTool(scanners) },
        { id: "tooling", title: t("ks.integrations.groupTooling"), cards: withTool(tooling) },
      ];
    });

    const stateLabel = (s: CardState) =>
      ({ active: t("ks.integrations.active"), off: t("ks.integrations.notConfigured"), attention: t("ks.integrations.attention"), waiting: t("ks.integrations.waiting"), available: t("ks.integrations.available") })[s];

    const copy = async (id: string, text: string) => {
      try {
        await navigator.clipboard.writeText(text);
        copied.value = id;
        setTimeout(() => (copied.value = ""), 2000);
      } catch {
        /* the text is selectable on screen */
      }
    };

    // "Connect": mint an ingest-scope token (it can write logs and read nothing), show it once with ready-to-paste commands.
    const connectOpen = ref(false);
    const connectToken = ref("");
    const connectDays = ref(90);
    const connecting = ref(false);
    const dayOptions = [30, 90, 365].map((n) => ({ label: t("ks.tokens.days", { n }), value: n }));
    const openConnect = () => { connectToken.value = ""; connectOpen.value = true; };
    const closeConnect = () => { connectToken.value = ""; connectOpen.value = false; }; // the secret leaves the page when acknowledged
    const createConnection = async () => {
      connecting.value = true;
      try {
        const r = await core.createToken(`connect-${new Date().toISOString().slice(0, 10)}`, "ingest", connectDays.value * 24);
        connectToken.value = r.token;
      } catch (e: any) {
        $q.notify({ message: String(e?.response?.data?.error || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
      } finally {
        connecting.value = false;
      }
    };
    const loc = window.location;
    const agentCommand = computed(() => `export KUBESEARCH_INGEST_TOKEN=${connectToken.value}\nkubesearch-agent --server ${origin} --cluster my-cluster --exclude-namespaces kube-system`);
    const fluentBlock = computed(() =>
      `[OUTPUT]\n    Name              http\n    Match             *\n    Host              ${loc.hostname}\n    Port              ${loc.port || (loc.protocol === "https:" ? "443" : "80")}\n    tls               ${loc.protocol === "https:" ? "On" : "Off"}\n    URI               /api/k8s-logs/_multi\n    Format            json_lines\n    json_date_key     @timestamp\n    json_date_format  iso8601\n    Header            Authorization Bearer ${connectToken.value}\n    Header            Content-Type application/x-ndjson`
    );
    const testCommand = computed(() => `curl -s -X POST ${origin}/api/k8s-logs/_multi -H "Authorization: Bearer ${connectToken.value}" -H 'Content-Type: application/x-ndjson' --data-binary $'{"@timestamp":"2026-01-01T00:00:00Z","log":"hello from curl"}\n'`);
    const allText = computed(() => `${agentCommand.value}\n\n${fluentBlock.value}\n\n${testCommand.value}\n`);

    const runTest = async (kind: ChannelKind) => {
      testing.value = kind;
      try {
        await core.testIntegration(kind);
        $q.notify({ message: t("ks.integrations.testSent"), color: "positive", position: "bottom-right" });
      } catch (e: any) {
        const detail = String(e?.response?.data?.detail || "").slice(0, 160);
        $q.notify({ message: `${t("ks.integrations.testFailed")}${detail ? `: ${detail}` : ""}`, color: "negative", position: "bottom-right" });
      } finally {
        testing.value = "";
        await Promise.all([ints.reload(), deliveriesQ.reload()]);
      }
    };


    // Versions and upgrades. An upgrade request records a decision and the steps to follow; the console runs nothing.
    const checking = ref(false);
    const lastChecked = computed(() => {
      const times = toolsQ.data.value.tools.map((x) => x.checked_at).filter((x): x is string => !!x).sort();
      return times.length ? times[times.length - 1].slice(0, 16).replace("T", " ") + " UTC" : "";
    });
    const toolBadge = (st: ToolStatus) => ({ current: "active", update: "attention", major_upgrade: "attention", unknown: "waiting", no_upstream: "off" }[st]);
    const canUpgrade = (x: ApiTool) => (x.status === "update" || x.status === "major_upgrade") && !x.upgrade_request;
    const fail = (e: any) => $q.notify({ message: String(e?.response?.data?.detail || t("ks.core.failed")).slice(0, 200), color: "negative", position: "bottom-right" });
    const checkUpdates = async () => {
      checking.value = true;
      try {
        toolsQ.data.value = await core.checkTools();
      } catch (e) {
        fail(e);
      } finally {
        checking.value = false;
      }
    };
    const upgrade = reactive({ open: false, tool: null as ApiTool | null, reason: "", busy: false });
    const openUpgrade = (x: ApiTool) => Object.assign(upgrade, { open: true, tool: x, reason: "", busy: false });
    const submitUpgrade = async () => {
      if (!upgrade.tool) return;
      upgrade.busy = true;
      try {
        await core.requestToolUpgrade(upgrade.tool.id, upgrade.reason.trim());
        upgrade.open = false;
        $q.notify({ message: t("ks.integrations.upgradeSent"), color: "dark", position: "bottom-right" });
      } catch (e) {
        fail(e);
      } finally {
        upgrade.busy = false;
        await Promise.all([toolsQ.reload(), upgradesQ.reload()]);
      }
    };
    // A request that is no longer pending says nothing useful once its tool is up to date (an expired Mattermost request
    // from before the upgrade, for example). Pending ones always show. The Approvals page keeps the whole history.
    const upgradeRequests = computed(() => {
      const status = new Map(toolsQ.data.value.tools.map((x) => [x.id, x.status]));
      return upgradesQ.data.value.items.filter((r) => r.status === "pending" || status.get(r.subject) !== "current").slice(0, 10);
    });
    // The server enforces separation of duties too; the screen just does not offer what would be refused.
    const isMine = (r: ApiGovernanceRequest) => !!r.requested_by_user && r.requested_by_user === store.state.user._id;
    const allowSelf = computed(() => !!upgradesQ.data.value.allow_self_approval);
    // With self-approval on, the server accepts your own decision only with a reason of 20 or more characters (audited).
    const canDecide = (r: ApiGovernanceRequest) => !isMine(r) || allowSelf.value;
    const minReason = (r: ApiGovernanceRequest, approve: boolean) => (isMine(r) ? 20 : approve ? 3 : 0);
    const decideUpgrade = (r: ApiGovernanceRequest, approve: boolean) => {
      $q.dialog({
        title: approve ? t("ks.integrations.approveUpgrade") : t("ks.integrations.rejectUpgrade"),
        message: `${r.payload.name} ${r.payload.from ?? ""} → ${r.payload.to}. ${t("ks.approvals.reasonHint")}`,
        prompt: { model: "", type: "text", isValid: (v: string) => v.trim().length >= minReason(r, approve), label: t("ks.approvals.reason") },
        cancel: { flat: true, noCaps: true, label: t("ks.approvals.cancel") },
        ok: { unelevated: true, noCaps: true, color: "primary", label: approve ? t("ks.approvals.approve") : t("ks.approvals.reject") },
        persistent: true,
      }).onOk(async (reason: string) => {
        try {
          await (approve ? core.approveGovernance(r.id, reason || "") : core.rejectGovernance(r.id, reason || ""));
        } catch (e) {
          fail(e);
        }
        await Promise.all([toolsQ.reload(), upgradesQ.reload()]);
      });
    };

    const agentCols: QTableColumn[] = [
      { name: "name", label: t("ks.integrations.agentName"), field: "name", align: "left", sortable: true },
      { name: "node", label: t("ks.integrations.agentNode"), field: "node", align: "left", format: (v: string | null) => v || "–" },
      { name: "pods", label: t("ks.integrations.agentPods"), field: "pods", align: "right" },
      { name: "lines", label: t("ks.integrations.agentLines"), field: "lines_total", align: "right", format: (v: number) => v.toLocaleString() },
      { name: "seen", label: t("ks.integrations.agentSeen"), field: "last_seen", align: "left", format: (v: string) => ago(v) },
    ];
    const deliveryCols: QTableColumn[] = [
      { name: "time", label: t("ks.integrations.colTime"), field: "created_at", align: "left", format: (v: string) => v.replace("T", " ").slice(0, 19) },
      { name: "channel", label: t("ks.integrations.colChannel"), field: "channel", align: "left" },
      { name: "event", label: t("ks.integrations.colEvent"), field: "event", align: "left" },
      { name: "status", label: t("ks.integrations.colStatus"), field: "status", align: "left" },
    ];

    const detailCard = computed(() => groups.value.flatMap((g) => g.cards).find((c) => c.id === detailId.value) ?? null);
    return { detailId, requestsOpen, detailCard, checking, lastChecked, toolBadge, canUpgrade, checkUpdates, upgrade, openUpgrade, submitUpgrade, upgradeRequests, isMine, allowSelf, canDecide, decideUpgrade, t, connectOpen, connectToken, connectDays, connecting, dayOptions, openConnect, closeConnect, createConnection, agentCommand, fluentBlock, testCommand, allText, groups, loading, error, reloadAll, open, copied, testing, ago, stateLabel, copy, runTest, agents: agentsQ.data, deliveries: deliveriesQ.data, agentCols, deliveryCols };
  },
});
</script>

<style scoped lang="scss">
.ks-igroup { margin-top: 24px; }
.ks-igroup--compact { margin-top: 12px; }
.ks-itiles { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 8px; }
.ks-itile { display: flex; align-items: center; gap: 10px; min-height: 56px; padding: 8px 12px; background: var(--ks-panel); border: 1px solid var(--ks-border); border-left-width: 3px; border-radius: var(--ks-radius); cursor: pointer; min-width: 0; }
.ks-itile:hover, .ks-itile:focus-visible { border-color: var(--ks-action); outline: none; }
.ks-itile--active { border-left-color: var(--ks-sev-low); }
.ks-itile--attention { border-left-color: var(--ks-sev-high); }
.ks-itile--waiting { border-left-color: var(--ks-sev-medium); }
.ks-itile__icon { color: var(--ks-action); flex: none; }
.ks-itile__main { flex: 1; min-width: 0; }
.ks-itile__title { font-size: 14px; font-weight: 600; margin: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ks-itile__ver { font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ks-itile__badges { display: flex; flex-direction: column; align-items: flex-end; gap: 3px; flex: none; }
.ks-itile__badges .ks-badge { font-size: 10px; padding: 1px 6px; }
.ks-sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.ks-irequests { margin-top: 8px; }
.ks-idetail { width: min(720px, 92vw); max-width: 92vw; }
.ks-igroup__title { font-size: 13px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--ks-text-2); margin: 0 0 10px; }
.ks-igrid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 14px; }
.ks-icard { background: var(--ks-panel); border: 1px solid var(--ks-border); border-radius: var(--ks-radius); padding: 14px 16px; display: flex; flex-direction: column; gap: 8px; }
.ks-icard__head { display: flex; align-items: center; gap: 10px; }
.ks-icard__icon { color: var(--ks-action); }
.ks-icard__title { font-size: 15px; font-weight: 600; margin: 0; flex: 1; }
.ks-icard__desc { margin: 0; color: var(--ks-text-2); line-height: 1.45; }
.ks-icard__note { margin: 0; color: var(--ks-text-3); font-size: 12px; overflow-wrap: anywhere; }
.ks-icard__error { margin: 0; color: var(--ks-sev-high); font-size: 12px; overflow-wrap: anywhere; }
.ks-icard__stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 0; div { min-width: 0; } dt { font-size: 11px; color: var(--ks-text-3); } dd { margin: 0; font-weight: 600; font-variant-numeric: tabular-nums; } }
.ks-icard__actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: auto; padding-top: 4px; }
.ks-icard__setup { border-top: 1px solid var(--ks-border); padding-top: 8px; }
.ks-code { background: var(--ks-panel-2); border: 1px solid var(--ks-border); border-radius: var(--ks-radius); padding: 10px 12px; margin: 6px 0; overflow-x: auto; font-size: 12px; line-height: 1.5; white-space: pre; }
.ks-badge { font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--ks-border-strong); color: var(--ks-text-2); }
.ks-badge--active { color: var(--ks-sev-low); border-color: currentColor; }
.ks-badge--attention { color: var(--ks-sev-high); border-color: currentColor; }
.ks-badge--waiting { color: var(--ks-sev-medium); border-color: currentColor; }
.ks-icard__ver { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; margin: 0; div { min-width: 0; } dt { font-size: 11px; color: var(--ks-text-3); } dd { margin: 0; font-size: 13px; overflow-wrap: anywhere; } }
.ks-icard__src { font-size: 11px; color: var(--ks-text-3); }
.ks-urequest { display: flex; justify-content: space-between; gap: 24px; padding: 14px 16px; border-bottom: 1px solid var(--ks-border); p { margin: 4px 0 0; } }
.ks-urequest__how { font-size: 13px; color: var(--ks-text-2); }
.ks-pagehead__acts { display: flex; align-items: center; gap: 12px; }
@media (prefers-reduced-motion: no-preference) { .ks-icard { transition: border-color 0.15s; } .ks-icard:hover { border-color: var(--ks-border-strong); } }
</style>
