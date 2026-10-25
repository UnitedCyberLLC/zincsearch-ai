<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.integrations.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.integrations.subtitle") }}</p>
      </div>
    </header>

    <ks-state :loading="loading" :loaded="true" :error="error" @retry="reloadAll" />

    <section v-for="g in groups" :key="g.id" class="ks-igroup" :aria-labelledby="`ig-${g.id}`">
      <h2 :id="`ig-${g.id}`" class="ks-igroup__title">{{ g.title }}</h2>
      <div class="ks-igrid">
        <article v-for="c in g.cards" :key="c.id" class="ks-icard" :data-cy="`integration-${c.id}`">
          <header class="ks-icard__head">
            <q-icon :name="c.icon" size="22px" class="ks-icard__icon" aria-hidden="true" />
            <h3 class="ks-icard__title">{{ c.title }}</h3>
            <span class="ks-badge" :class="`ks-badge--${c.state}`">{{ stateLabel(c.state) }}</span>
          </header>
          <p class="ks-icard__desc">{{ c.desc }}</p>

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
            <q-btn v-if="c.test" outline dense no-caps color="primary" icon="send" :label="t('ks.integrations.test')" :loading="testing === c.id" @click="c.test && runTest(c.test)" />
            <q-btn v-if="c.connect" outline dense no-caps color="primary" icon="link" :label="t('ks.integrations.connect')" :data-cy="`connect-${c.id}`" @click="openConnect" />
            <q-btn v-if="c.link" flat dense no-caps color="primary" icon-right="arrow_forward" :label="t('ks.integrations.open')" :to="c.link" />
            <q-btn v-if="c.setup" flat dense no-caps color="primary" :icon-right="open[c.id] ? 'expand_less' : 'expand_more'" :label="open[c.id] ? t('ks.integrations.hide') : t('ks.integrations.setup')" :aria-expanded="!!open[c.id]" @click="open[c.id] = !open[c.id]" />
          </div>
          <div v-if="c.setup && open[c.id]" class="ks-icard__setup">
            <p v-if="c.env" class="ks-muted">{{ t("ks.integrations.envNote") }}</p>
            <pre class="ks-code ks-mono" tabindex="0">{{ c.setup }}</pre>
            <q-btn flat dense no-caps color="primary" icon="content_copy" :label="copied === c.id ? t('ks.integrations.copied') : t('ks.integrations.copy')" @click="c.setup && copy(c.id, c.setup)" />
          </div>
        </article>
      </div>
    </section>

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
import { computed, defineComponent, reactive, ref } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ChannelKind, type ChannelStats } from "../services/core";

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
  setup?: string;
  env?: boolean;
}

const origin = window.location.origin;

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

    const loading = computed(() => ints.loading.value || agentsQ.loading.value);
    const error = computed(() => ints.error.value);
    const reloadAll = async () => {
      await Promise.all([ints.reload(), agentsQ.reload(), deliveriesQ.reload(), status.reload(), server.reload()]);
    };

    const open = reactive<Record<string, boolean>>({});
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
      const scanNote = (id: string): string | undefined => ((scanCounts[id] ?? 0) > 0 ? `${scanCounts[id]} findings` : undefined);
      const scanners: Card[] = [
        { id: "trivy", icon: "bug_report", title: "Trivy", desc: t("ks.integrations.trivyDesc"), state: scanState("trivy"), note: scanNote("trivy"), setup: `trivy image --format json -o trivy.json IMAGE\n${ex("trivy", "trivy.json")}` },
        { id: "grype", icon: "bug_report", title: "Grype", desc: t("ks.integrations.grypeDesc"), state: scanState("grype"), note: scanNote("grype"), setup: `grype IMAGE -o json > grype.json\n${ex("grype", "grype.json")}` },
        { id: "cosign", icon: "verified", title: "cosign", desc: t("ks.integrations.cosignDesc"), state: scanState("cosign"), note: scanNote("cosign"), setup: `cosign verify IMAGE --key cosign.pub --output json > cosign.json\n${ex("cosign", "cosign.json")}` },
        { id: "cyclonedx", icon: "inventory_2", title: "CycloneDX", desc: t("ks.integrations.cyclonedxDesc"), state: scanState("cyclonedx"), note: scanNote("cyclonedx"), setup: ex("cyclonedx", "bom.cdx.json") },
        { id: "k8sgpt", icon: "troubleshoot", title: "k8sgpt", desc: t("ks.integrations.k8sgptDesc"), state: scanState("k8sgpt"), note: scanNote("k8sgpt"), setup: `k8sgpt analyze --output json > k8sgpt.json\n${ex("k8sgpt", "k8sgpt.json")}\n# or let kubesearch-agent run it on a schedule` },
        { id: "owasp-cve-lite", icon: "security", title: "OWASP CVE Lite", desc: t("ks.integrations.owaspCveLiteDesc"), state: "active", note: "Air-gapped self-healing · 7-day policy", setup: `owasp-cve-lite scan --format json .\n# Self-heal dependencies & sync waivers:\nowasp-cve-lite heal .` },
      ];
      const ollama = status.data.value?.ollama;
      const coreActive: CardState = ints.data.value || status.data.value ? "active" : "available";
      const serverActive: CardState = server.data.value || ints.data.value ? "active" : "available";
      const tooling: Card[] = [
        { id: "ollama", icon: "psychology", title: "Ollama", desc: t("ks.integrations.ollamaDesc"), state: ollama ? (ollama.reachable && !ollama.models_missing.length ? "active" : "attention") : "waiting",
          note: ollama?.models_missing.length ? ollama.models_missing.join(", ") : undefined },
        { id: "mcp", icon: "extension", title: "MCP server", desc: t("ks.integrations.mcpDesc"), state: coreActive, setup: `kubesearch-mcp --transport http  # streamable HTTP on :8091, bearer-token auth\n# client: { "url": "http://HOST:8091/mcp", "headers": { "Authorization": "Bearer ksat_..." } }` },
        { id: "cve-now", icon: "rss_feed", title: "cve.now MCP", desc: t("ks.integrations.cveNowDesc"), state: "active", note: "https://mcp.cve.now/mcp · get_vulnerability, list_feed, check_stack", setup: `claude mcp add --transport http cve-now https://mcp.cve.now/mcp\n# or in mcp_config.json / .cursor/mcp.json:\n# { "mcpServers": { "cve-now": { "url": "https://mcp.cve.now/mcp" } } }` },
        { id: "cli", icon: "terminal", title: "kubesearch CLI", desc: t("ks.integrations.cliDesc"), state: serverActive, link: "/cli" },
        { id: "sbom", icon: "fact_check", title: t("ks.integrations.sbomTitle"), desc: t("ks.integrations.sbomDesc"), state: serverActive, setup: `curl -s ${origin}/api/sbom -o kubesearch-ai.cdx.json\ncurl -s ${origin}/api/sbom/signature -o kubesearch-ai.cdx.json.sig\ncurl -s ${origin}/api/sbom/key -o cosign.pub\ncosign verify-blob --key cosign.pub --signature kubesearch-ai.cdx.json.sig kubesearch-ai.cdx.json` },
      ];
      return [
        { id: "alerting", title: t("ks.integrations.groupAlerting"), cards: alerting },
        { id: "collection", title: t("ks.integrations.groupCollection"), cards: collection },
        { id: "scanners", title: t("ks.integrations.groupScanners"), cards: scanners },
        { id: "tooling", title: t("ks.integrations.groupTooling"), cards: tooling },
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

    return { t, connectOpen, connectToken, connectDays, connecting, dayOptions, openConnect, closeConnect, createConnection, agentCommand, fluentBlock, testCommand, allText, groups, loading, error, reloadAll, open, copied, testing, ago, stateLabel, copy, runTest, agents: agentsQ.data, deliveries: deliveriesQ.data, agentCols, deliveryCols };
  },
});
</script>

<style scoped lang="scss">
.ks-igroup { margin-top: 24px; }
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
@media (prefers-reduced-motion: no-preference) { .ks-icard { transition: border-color 0.15s; } .ks-icard:hover { border-color: var(--ks-border-strong); } }
</style>
