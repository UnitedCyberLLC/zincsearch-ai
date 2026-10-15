<template>
  <q-page class="ks-page">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.about.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.about.subtitle") }}</p>
      </div>
    </header>

    <ks-state :loading="about.loading.value" :loaded="about.loaded.value" :error="about.error.value" @retry="reloadAll" />

    <template v-if="info">
      <section class="ks-panel ks-about-version" data-cy="about-version">
        <div class="ks-about-version__main">
          <div class="ks-about-version__label">{{ t("ks.about.version") }}</div>
          <div class="ks-about-version__number ks-mono">{{ info.version.version }}</div>
          <span class="ks-state-chip" :class="`ks-state-chip--${tone}`" data-cy="update-state">{{ stateLabel }}</span>
          <p class="ks-about-version__text">{{ stateText }}</p>
        </div>
        <dl class="ks-about-facts">
          <div><dt>{{ t("ks.about.build") }}</dt><dd class="ks-mono">{{ fact(info.version.build) }}</dd></div>
          <div><dt>{{ t("ks.about.commit") }}</dt><dd class="ks-mono">{{ short(fact(info.version.commit_hash)) }}</dd></div>
          <div><dt>{{ t("ks.about.branch") }}</dt><dd class="ks-mono">{{ fact(info.version.branch) }}</dd></div>
          <div><dt>{{ t("ks.about.builtOn") }}</dt><dd class="ks-mono">{{ fact(info.version.build_date) }}</dd></div>
          <div><dt>{{ t("ks.about.runtime") }}</dt><dd class="ks-mono">{{ info.version.go_version }} · {{ info.version.os }}/{{ info.version.arch }}</dd></div>
        </dl>
      </section>

      <section v-if="upd && upd.newer.length" class="ks-panel q-mt-md" data-cy="update-newer">
        <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.newerTitle") }}</h2></header>
        <div class="ks-panel__body">
          <release-list :releases="upd.newer" :current="info.version.version" :open-all="true" />
        </div>
      </section>

      <section class="ks-panel q-mt-md" data-cy="update-settings">
        <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.updates") }}</h2></header>
        <div class="ks-panel__body ks-about-updates">
          <fieldset class="ks-about-freq">
            <legend>{{ t("ks.about.frequency") }}</legend>
            <q-option-group v-model="frequency" :options="freqOptions" type="radio" inline :disable="!canEdit || saving" @update:model-value="saveFrequency" />
            <p v-if="!canEdit" class="ks-muted">{{ t("ks.about.frequencyHint") }}</p>
          </fieldset>
          <dl class="ks-about-facts ks-about-facts--stack">
            <div><dt>{{ t("ks.about.lastChecked") }}</dt><dd>{{ when(upd?.checked_at) }}</dd></div>
            <div v-if="upd?.feed_configured"><dt>{{ t("ks.about.nextCheck") }}</dt><dd>{{ when(upd?.next_check_at) }}</dd></div>
            <div><dt>{{ upd?.source === "remote" ? t("ks.about.sourceRemote") : t("ks.about.sourceEmbedded") }}</dt>
              <dd><span class="ks-tag">{{ upd?.source === "remote" ? (upd?.verified ? t("ks.about.verified") : t("ks.about.unverified")) : "—" }}</span></dd></div>
          </dl>
          <p v-if="upd && !upd.feed_configured" class="ks-muted" data-cy="no-feed">{{ t("ks.about.noFeed") }}</p>
          <p v-if="upd?.error" class="ks-about-error" role="status">{{ t("ks.about.feedError", { error: upd.error }) }}</p>
          <q-btn v-if="canEdit && upd?.feed_configured" outline no-caps color="primary" icon="refresh" :label="t('ks.about.checkNow')" :loading="checking" @click="checkNow" />
        </div>
      </section>

      <section class="ks-panel q-mt-md" data-cy="release-notes">
        <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.releaseNotes") }}</h2></header>
        <div class="ks-panel__body">
          <release-list :releases="upd?.releases ?? []" :current="info.version.version" :open-all="false" />
        </div>
      </section>
    </template>

    <section class="ks-panel q-mt-md" data-cy="components">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.components") }}</h2></header>
      <dl class="ks-about-components">
        <div>
          <dt>{{ t("ks.about.server") }}</dt>
          <dd>{{ serverLine }}</dd>
        </div>
        <div>
          <dt>{{ t("ks.about.core") }}</dt>
          <dd>
            <span class="ks-state-chip" :class="`ks-state-chip--${coreTone}`" data-cy="core-state">{{ coreLabel }}</span>
            <p v-if="coreHelp" class="ks-muted">{{ coreHelp }}</p>
          </dd>
        </div>
        <div>
          <dt>{{ t("ks.about.logIndex") }}</dt>
          <dd>{{ server.data.value ? t("ks.about.indexes", { n: server.data.value.indexes }) : "—" }}</dd>
        </div>
        <div>
          <dt>{{ t("ks.about.models") }}</dt>
          <dd>{{ modelsLine }}</dd>
        </div>
        <div>
          <dt>{{ t("ks.about.openui") }}</dt>
          <dd data-cy="openui">{{ t("ks.about.openuiValue", { version: openuiVersion }) }}</dd>
        </div>
      </dl>
    </section>

    <section class="ks-panel q-mt-md" data-cy="about-agents">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.agents") }}</h2></header>
      <q-table flat class="ks-table" :rows="agentRows" :columns="agentCols" row-key="name" hide-pagination :pagination="{ rowsPerPage: 0 }"
               :no-data-label="agentsDenied ? t('ks.about.agentsDenied') : t('ks.about.agentsNone')" />
      <div class="ks-panel__body"><q-btn flat dense no-caps color="primary" icon-right="arrow_forward" :label="t('ks.about.agentsOpen')" to="/integrations" /></div>
    </section>

    <section class="ks-panel q-mt-md">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.supply") }}</h2></header>
      <div class="ks-panel__body">
        <p>{{ t("ks.about.supplyText") }}</p>
        <div class="ks-about-links">
          <a href="/api/sbom" target="_blank" rel="noopener">{{ t("ks.about.bom") }}</a>
          <a href="/api/sbom/signature" target="_blank" rel="noopener">{{ t("ks.about.bomSig") }}</a>
          <a href="/api/sbom/key" target="_blank" rel="noopener">{{ t("ks.about.bomKey") }}</a>
          <router-link to="/api-docs">{{ t("ks.about.apiDocs") }}</router-link>
        </div>
      </div>
    </section>

    <section class="ks-panel q-mt-md q-mb-lg">
      <header class="ks-panel__head"><h2 class="ks-panel__title">{{ t("ks.about.license") }}</h2></header>
      <div class="ks-panel__body"><p>{{ t("ks.about.licenseText") }}</p></div>
    </section>
  </q-page>
</template>

<script lang="ts">
import type { QTableColumn } from "quasar";
import { computed, defineComponent, h, ref, watch, type PropType } from "vue";
import { useQuasar } from "quasar";
import { useI18n } from "vue-i18n";
import KsState from "../components/ks/KsState.vue";
import { useAsync } from "../composables/useAsync";
import { core, type ReleaseInfo } from "../services/core";

// One release per row, as text only. A release the running version is missing is marked; security fixes list their CVEs.
const ReleaseList = defineComponent({
  props: { releases: { type: Array as PropType<ReleaseInfo[]>, required: true }, current: { type: String, required: true }, openAll: { type: Boolean, default: false } },
  setup(p) {
    const { t } = useI18n();
    return () =>
      h(
        "div",
        { class: "ks-releases" },
        p.releases.map((r, i) =>
          h("details", { class: "ks-release", open: p.openAll || i === 0 }, [
            h("summary", [
              h("strong", { class: "ks-mono" }, r.version),
              r.version === p.current.replace(/^v/, "") ? h("span", { class: "ks-tag" }, t("ks.about.installed")) : null,
              r.security ? h("span", { class: "ks-tag ks-tag--security" }, t("ks.about.fixes", { n: r.security.cves.length })) : null,
              h("span", { class: "ks-muted" }, `${r.date} · ${r.title}`),
            ]),
            r.security ? h("p", { class: "ks-release__cves ks-mono" }, `${r.security.severity}: ${r.security.cves.join(", ")}${r.security.summary ? ` — ${r.security.summary}` : ""}`) : null,
            r.notes.length ? h("ul", r.notes.map((n) => h("li", n))) : h("p", { class: "ks-muted" }, t("ks.about.noNotes")),
          ])
        )
      );
  },
});

export default defineComponent({
  name: "PageAbout",
  components: { KsState, ReleaseList },
  setup() {
    const { t } = useI18n();
    const $q = useQuasar();
    const about = useAsync(() => core.about(), null as Awaited<ReturnType<typeof core.about>> | null);
    const server = useAsync(() => core.serverStatus(), null as Awaited<ReturnType<typeof core.serverStatus>> | null);
    const status = useAsync(() => core.status(), null as Awaited<ReturnType<typeof core.status>> | null);
    const agents = useAsync(() => core.agents(), [] as Awaited<ReturnType<typeof core.agents>>);
    const session = useAsync(() => fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({})), {} as { user?: { role?: string } });

    const info = computed(() => about.data.value);
    const upd = computed(() => about.data.value?.update);
    const canEdit = computed(() => session.data.value?.user?.role === "admin");
    const frequency = ref<"daily" | "monthly">("daily");
    watch(upd, (u) => u && (frequency.value = u.frequency), { immediate: true });
    const freqOptions = computed(() => [
      { label: t("ks.about.daily"), value: "daily" },
      { label: t("ks.about.monthly"), value: "monthly" },
    ]);

    const state = computed(() => upd.value?.state ?? "unknown_version");
    const tone = computed(() => ({ up_to_date: "ok", update_available: "warn", update_required: "bad", security_update_required: "bad", unknown_version: "muted" })[state.value]);
    const stateLabel = computed(() => ({ up_to_date: t("ks.about.stateUpToDate"), update_available: t("ks.about.stateAvailable"), update_required: t("ks.about.stateRequired"), security_update_required: t("ks.about.stateSecurity"), unknown_version: t("ks.about.stateUnknown") })[state.value]);
    const stateText = computed(() => {
      const latest = upd.value?.latest ?? "";
      return { up_to_date: t("ks.about.textUpToDate"), update_available: t("ks.about.textAvailable", { latest }), update_required: t("ks.about.textRequired", { latest }), security_update_required: t("ks.about.textSecurity", { latest }), unknown_version: t("ks.about.textUnknown") }[state.value];
    });

    const saving = ref(false);
    const saveFrequency = async (v: "daily" | "monthly") => {
      saving.value = true;
      try {
        about.data.value = await core.setUpdateFrequency(v);
        $q.notify({ message: t("ks.about.saved"), color: "positive", position: "bottom-right" });
      } catch {
        $q.notify({ message: t("ks.core.failed"), color: "negative", position: "bottom-right" });
        await about.reload();
      } finally {
        saving.value = false;
      }
    };
    const checking = ref(false);
    const checkNow = async () => {
      checking.value = true;
      try {
        about.data.value = await core.checkUpdates();
      } catch (e: any) {
        $q.notify({ message: `${t("ks.about.checkFailed")}: ${String(e?.response?.data?.error || "").slice(0, 160)}`, color: "negative", position: "bottom-right" });
      } finally {
        checking.value = false;
      }
    };

    const when = (iso?: string) => (iso ? iso.replace("T", " ").slice(0, 19) + " UTC" : t("ks.about.never"));
    // A build made without the release flags reports "0" for these: say "not recorded" instead of a bare zero.
    const fact = (s: string) => (s && s !== "0" ? s : "—");
    const short = (s: string) => (s && s.length > 12 ? s.slice(0, 12) : s);

    const coreState = computed(() => server.data.value?.core);
    const coreTone = computed(() => (!coreState.value ? "muted" : !coreState.value.configured ? "warn" : coreState.value.state === "ok" ? "ok" : "bad"));
    const coreLabel = computed(() => (!coreState.value ? "—" : !coreState.value.configured ? t("ks.about.coreOff") : coreState.value.state === "ok" ? t("ks.about.coreOk") : t("ks.about.coreDown")));
    const coreHelp = computed(() => (!coreState.value ? "" : !coreState.value.configured ? t("ks.about.coreOffHelp") : coreState.value.state === "ok" ? "" : t("ks.about.coreDownHelp")));
    const serverLine = computed(() => (server.data.value ? `${server.data.value.version} · ${server.data.value.status}` : "—"));
    const modelsLine = computed(() => {
      const o = status.data.value?.ollama;
      if (!o) return "—";
      return o.reachable ? [...o.models_ready].join(", ") || "—" : t("ks.about.ollamaOff");
    });

    const agentRows = computed(() => agents.data.value);
    const agentsDenied = computed(() => agents.error.value === "denied");
    const ago = (iso: string) => {
      const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
      return s < 90 ? `${Math.round(s)}s` : s < 5400 ? `${Math.round(s / 60)}m` : s < 129600 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`;
    };
    const agentCols: QTableColumn[] = [
      { name: "name", label: t("ks.integrations.agentName"), field: "name", align: "left", sortable: true },
      { name: "version", label: t("ks.about.version"), field: "version", align: "left", format: (v: string | null) => v || "—" },
      { name: "node", label: t("ks.integrations.agentNode"), field: "node", align: "left", format: (v: string | null) => v || "—" },
      { name: "pods", label: t("ks.integrations.agentPods"), field: "pods", align: "right" },
      { name: "lines", label: t("ks.integrations.agentLines"), field: "lines_total", align: "right", format: (v: number) => v.toLocaleString() },
      { name: "seen", label: t("ks.integrations.agentSeen"), field: "last_seen", align: "left", format: (v: string) => ago(v) },
    ];

    const reloadAll = async () => {
      await Promise.all([about.reload(), server.reload(), status.reload(), agents.reload()]);
    };

    return {
      t, about, server, info, upd, canEdit, frequency, freqOptions, tone, stateLabel, stateText, saving, saveFrequency, checking, checkNow, when, short, fact,
      coreTone, coreLabel, coreHelp, serverLine, modelsLine, agentRows, agentsDenied, agentCols, reloadAll, openuiVersion: __OPENUI_LANG_CORE_VERSION__,
    };
  },
});
</script>

<style lang="scss">
.ks-about-version {
  display: flex;
  gap: 32px;
  flex-wrap: wrap;
  padding: 20px 24px;
}

.ks-about-version__main {
  flex: 1 1 320px;
}

.ks-about-version__label {
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--ks-text-3);
}

.ks-about-version__number {
  font-size: 34px;
  line-height: 1.2;
  margin: 2px 0 8px;
}

.ks-about-version__text {
  margin: 10px 0 0;
  max-width: 52ch;
  line-height: 1.5;
}

.ks-state-chip {
  display: inline-block;
  padding: 2px 10px;
  border-radius: 999px;
  border: 1px solid currentColor;
  font-size: 12px;
  font-weight: 700;
}

.ks-state-chip--ok { color: var(--ks-sev-low); }
.ks-state-chip--warn { color: var(--ks-sev-medium); }
.ks-state-chip--bad { color: var(--ks-sev-critical); }
.ks-state-chip--muted { color: var(--ks-text-2); }

.ks-about-facts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px 24px;
  margin: 0;
  flex: 1 1 360px;

  dt { font-size: 12px; color: var(--ks-text-3); }
  dd { margin: 2px 0 0; overflow-wrap: anywhere; }
}

.ks-about-facts--stack { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); margin-top: 12px; flex: none; }
.ks-about-updates { display: flex; flex-direction: column; gap: 8px; }
.ks-about-freq { border: 0; margin: 0; padding: 0; legend { font-weight: 600; padding: 0; margin-bottom: 4px; } }
.ks-about-error { color: var(--ks-sev-high); margin: 0; overflow-wrap: anywhere; }

.ks-about-components {
  margin: 0;
  padding: 8px 16px 16px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 14px 24px;

  dt { font-size: 12px; font-weight: 700; color: var(--ks-text-3); text-transform: uppercase; letter-spacing: 0.04em; }
  dd { margin: 2px 0 0; overflow-wrap: anywhere; p { margin: 6px 0 0; } }
}

.ks-about-links { display: flex; gap: 16px; flex-wrap: wrap; }

.ks-release { border-top: 1px solid var(--ks-border); padding: 8px 0;
  summary { cursor: pointer; display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }
  ul { margin: 8px 0 0; padding-left: 22px; line-height: 22px; }
}
.ks-release__cves { margin: 6px 0 0; font-size: 12px; color: var(--ks-sev-high); overflow-wrap: anywhere; }
.ks-tag--security { color: var(--ks-sev-critical); border-color: currentColor; }
</style>
