<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.cli.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.cli.subtitle") }}</p>
      </div>
      <div class="ks-pagehead__actions">
        <q-btn outline no-caps color="primary" icon="vpn_key" :label="t('ks.cli.tokens')" to="/tokens" />
        <q-btn flat no-caps color="primary" icon="description" :label="t('ks.cli.docs')" href="/swagger/index.html" target="_blank" rel="noopener" />
      </div>
    </header>

    <section class="ks-panel">
      <header class="ks-panel__head"><h2 class="ks-panel__title">1 · {{ t("ks.cli.install") }}</h2></header>
      <div class="ks-panel__body">
        <p class="ks-muted">{{ t("ks.cli.installNote") }}</p>
        <pre class="ks-code ks-mono" tabindex="0">go build -o kubesearch ./cmd/kubesearch
go build -o kubesearch-agent ./cmd/kubesearch-agent</pre>
      </div>
    </section>

    <section class="ks-panel q-mt-md">
      <header class="ks-panel__head"><h2 class="ks-panel__title">2 · {{ t("ks.cli.login") }}</h2></header>
      <div class="ks-panel__body">
        <p class="ks-muted">{{ t("ks.cli.loginNote") }}</p>
        <pre class="ks-code ks-mono" tabindex="0">kubesearch login --server {{ origin }} --user YOUR_USER
kubesearch doctor</pre>
      </div>
    </section>

    <section class="ks-panel q-mt-md">
      <header class="ks-panel__head"><h2 class="ks-panel__title">3 · {{ t("ks.cli.commands") }}</h2></header>
      <q-markup-table flat class="ks-table" dense>
        <tbody>
          <tr v-for="c in commands" :key="c.cmd">
            <td>{{ t(`ks.cli.${c.label}`) }}</td>
            <td><code class="ks-mono">{{ c.cmd }}</code></td>
          </tr>
        </tbody>
      </q-markup-table>
      <p class="ks-muted ks-panel__body">{{ t("ks.cli.exitCodes") }}</p>
    </section>
  </q-page>
</template>

<script lang="ts">
import { defineComponent } from "vue";
import { useI18n } from "vue-i18n";

export default defineComponent({
  name: "PageCli",
  setup() {
    const { t } = useI18n();
    const commands = [
      { label: "cmdSearch", cmd: "kubesearch logs search 'OOMKilled' --namespace shop --since 30m" },
      { label: "cmdTail", cmd: "kubesearch logs tail 'level:error'" },
      { label: "cmdAlerts", cmd: "kubesearch alerts ls --status open --severity high" },
      { label: "cmdFindings", cmd: "kubesearch findings ls --scanner trivy --severity critical" },
      { label: "cmdApprovals", cmd: "kubesearch approvals ls --status pending" },
      { label: "cmdAsk", cmd: "kubesearch ask 'why is checkout restarting?'" },
      { label: "cmdIngest", cmd: "kubesearch ingest trivy trivy.json" },
      { label: "cmdStatus", cmd: "kubesearch status" },
      { label: "cmdDoctor", cmd: "kubesearch doctor" },
      { label: "cmdSbom", cmd: "kubesearch sbom" },
    ];
    return { t, commands, origin: window.location.origin };
  },
});
</script>

<style scoped lang="scss">
.ks-pagehead__actions { display: flex; gap: 8px; flex-wrap: wrap; }
.ks-code { background: var(--ks-panel-2); border: 1px solid var(--ks-border); border-radius: var(--ks-radius); padding: 10px 12px; margin: 6px 0 0; overflow-x: auto; font-size: 12px; line-height: 1.5; white-space: pre; }
</style>
