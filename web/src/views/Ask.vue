<template>
  <q-page class="ks-page ks-chat">
    <header class="ks-pagehead">
      <div>
        <h1 class="ks-page-title">{{ t("ks.ask.title") }}</h1>
        <p class="ks-pagehead__sub">{{ t("ks.ask.subtitle") }}</p>
      </div>
      <div class="ks-chat-tools">
        <q-select
          v-model="selectedModel"
          dense
          outlined
          emit-value
          map-options
          :options="modelOptions"
          :label="t('ks.ask.modelLabel')"
          class="ks-chat-model"
          data-cy="model"
        />
        <q-select
          v-model="distro"
          dense
          outlined
          emit-value
          map-options
          :options="distroOptions"
          :label="t('ks.ask.distroLabel')"
          class="ks-chat-distro"
          data-cy="distro"
        />
        <q-btn flat no-caps color="primary" icon="add_comment" :label="t('ks.ask.newChat')" :disable="!messages.length || busy" @click="reset" />
      </div>
    </header>

    <section class="ks-chat-log" aria-live="polite" :aria-busy="busy" data-cy="chat-log">
      <div v-if="!messages.length" class="ks-chat-empty">
        <p class="ks-muted">{{ t("ks.ask.empty") }}</p>
        <h2 class="ks-chat-sugg-title">{{ t("ks.ask.suggestionsTitle") }}</h2>
        <div class="ks-chat-sugg">
          <button v-for="s in suggestions" :key="s" type="button" class="ks-chat-sugg-btn" @click="send(s)">{{ s }}</button>
        </div>
      </div>

      <article v-for="m in messages" :key="m.id" class="ks-msg" :class="`ks-msg--${m.role}`" :data-cy="`msg-${m.role}`">
        <header class="ks-msg__who">{{ m.role === "user" ? t("ks.ask.you") : t("ks.ask.assistant") }}<span v-if="m.distro" class="ks-tag q-ml-sm">{{ t("ks.ask.assuming", { distro: distroName(m.distro) }) }}</span></header>
        <p v-if="m.role === 'user'" class="ks-msg__text">{{ m.text }}</p>
        <template v-else-if="m.failed">
          <p class="ks-msg__text ks-msg__error" role="alert">{{ t("ks.ask.error") }}</p>
          <div class="ks-chat-retry-actions">
            <q-btn flat dense no-caps color="primary" icon="refresh" :label="t('ks.ask.retry')" :disable="busy" @click="retry(m)" />
            <div class="ks-chat-fallback-models">
              <span class="ks-chat-fallback-label">{{ t("ks.ask.modelFallbackSwitch") }}</span>
              <div class="ks-chat-fallback-btns">
                <q-btn
                  v-for="fModel in fallbackModels"
                  :key="fModel.id"
                  outline
                  dense
                  no-caps
                  size="sm"
                  color="secondary"
                  :label="fModel.name"
                  :disable="busy"
                  @click="switchAndRetry(m, fModel.id)"
                />
              </div>
            </div>
          </div>
        </template>
        <template v-else>
          <OpenUiRender :program="m.program" :fallback="m.text" @assistant="send" />
          <p class="ks-msg__note">{{ m.local ? t("ks.ask.localNote") : t("ks.ask.aiNote", { model: m.model }) }}</p>
        </template>
      </article>

      <p v-if="busy" class="ks-muted ks-chat-busy" role="status">{{ t("ks.ask.thinking") }} {{ t("ks.ask.slow") }}</p>
      <div ref="end" />
    </section>

    <form class="ks-chat-composer" @submit.prevent="send()">
      <q-input
        v-model="draft"
        outlined
        autogrow
        autofocus
        :placeholder="t('ks.ask.placeholder2')"
        :aria-label="t('ks.ask.title')"
        :hint="t('ks.ask.composerHint') + ' · ' + t('ks.ask.logsHint')"
        :disable="busy"
        maxlength="2000"
        data-cy="composer"
        @keydown.enter.exact.prevent="send()"
      />
      <q-btn unelevated no-caps color="primary" type="submit" icon="send" :label="t('ks.ask.send')" :loading="busy" :disable="draft.trim().length < 3" />
    </form>
  </q-page>
</template>

<script lang="ts">
import { computed, defineComponent, nextTick, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import OpenUiRender from "../openui/Render.vue";
import { answerToProgram, logSearchProgram, parseLogsCommand } from "../openui/program";
import { core, type ChatTurn, type Distro } from "../services/core";

interface Msg {
  id: number;
  role: "user" | "assistant";
  text: string;
  program: string;
  model: string;
  distro?: string | null;
  failed?: boolean;
  question?: string;
  local?: boolean; // answered in the browser (a log search), not by the model
}

const DISTROS: { id: Distro; name: string }[] = [
  { id: "kubernetes", name: "Kubernetes" },
  { id: "microk8s", name: "MicroK8s" },
  { id: "kind", name: "kind" },
  { id: "minikube", name: "minikube" },
  { id: "docker-desktop", name: "Docker Desktop" },
  { id: "k3s", name: "K3s" },
];

const AVAILABLE_MODELS = [
  { id: "auto", name: "Default (Server Configured)" },
  { id: "granite4.2-3b-32k", name: "Granite 4.2 3B (32k Local)" },
  { id: "granite4.2:3b", name: "Granite 4.2 3B" },
  { id: "qwen2:7b", name: "Qwen 2 7B" },
  { id: "llama3.1:8b", name: "Llama 3.1 8B" },
  { id: "unitedcybergcp/k8s-log-summarizer:latest", name: "K8s Log Summarizer" },
  { id: "unitedcybergcp/gemma4-log-analysis:latest", name: "Gemma 4 Log Analysis" },
  { id: "gemma4:cloud", name: "Gemma 4 (Cloud)" },
];

const FALLBACK_MODELS = [
  { id: "granite4.2-3b-32k", name: "Granite 4.2 3B" },
  { id: "qwen2:7b", name: "Qwen 2 7B" },
  { id: "llama3.1:8b", name: "Llama 3.1 8B" },
];

export default defineComponent({
  name: "PageAsk",
  components: { OpenUiRender },
  setup() {
    const { t } = useI18n();
    const draft = ref("");
    const busy = ref(false);
    const messages = ref<Msg[]>([]);
    const distro = ref<Distro>("auto");
    const selectedModel = ref<string>("auto");
    const end = ref<HTMLElement | null>(null);
    let seq = 0;

    const distroOptions = computed(() => [{ label: t("ks.ask.distroAuto"), value: "auto" }, ...DISTROS.map((d) => ({ label: d.name, value: d.id }))]);
    const distroName = (id: string) => DISTROS.find((d) => d.id === id)?.name ?? id;
    // The server says which models it accepts (installed in Ollama, configured, and cloud); until it answers, the built-in list.
    const serverModels = ref<string[] | null>(null);
    const nameOf = (id: string) => AVAILABLE_MODELS.find((m) => m.id === id)?.name ?? id;
    const modelOptions = computed(() => [
      { label: t("ks.ask.modelAuto"), value: "auto" },
      ...(serverModels.value ?? AVAILABLE_MODELS.filter((m) => m.id !== "auto").map((m) => m.id)).map((id) => ({ label: nameOf(id), value: id })),
    ]);
    const fallbackModels = computed(() => (serverModels.value ? FALLBACK_MODELS.filter((m) => serverModels.value!.includes(m.id)) : FALLBACK_MODELS));
    onMounted(async () => {
      try {
        const s = await core.status();
        if (Array.isArray(s.ask_models) && s.ask_models.length) serverModels.value = s.ask_models;
      } catch { /* keep the built-in list */ }
    });
    const suggestions = computed(() => [
      t("ks.ask.s1"),
      t("ks.ask.s2"),
      t("ks.ask.s3"),
      t("ks.ask.s4", { distro: distro.value === "auto" ? "MicroK8s" : distroName(distro.value) }),
      t("ks.ask.s5"),
      t("ks.ask.s6"),
    ]);

    const scroll = () => nextTick(() => end.value?.scrollIntoView?.({ block: "end", behavior: "smooth" }));

    // Earlier turns go with each question as context. The server treats them as data, never as instructions.
    const historyFor = (upTo: number): ChatTurn[] =>
      messages.value
        .slice(0, upTo)
        .filter((m) => !m.failed && m.text)
        .slice(-6)
        .map((m) => ({ role: m.role, text: m.text.slice(0, 1500) }));

    // Suggested next questions, from what the answer actually contains.
    const followupsFor = (r: Awaited<ReturnType<typeof core.ask>>): string[] => {
      const out: string[] = [];
      if (r.answer.steps?.length) out.push(t("ks.ask.fuStep", { step: r.answer.steps[0].slice(0, 120) }));
      if (r.answer.commands?.length) out.push(t("ks.ask.fuCommands"));
      if (r.logs?.length) out.push(t("ks.ask.fuLogs"));
      return out;
    };

    const ask = async (question: string, history: ChatTurn[], modelOverride?: string) => {
      busy.value = true;
      const modelToUse = modelOverride ?? (selectedModel.value !== "auto" ? selectedModel.value : undefined);
      try {
        const r = await core.ask(question, history, distro.value, modelToUse);
        messages.value.push({
          id: ++seq,
          role: "assistant",
          text: r.answer.text,
          program: answerToProgram(r.answer, { distro: r.distro, sources: r.sources, proposals: r.proposals, notes: r.notes, logs: r.logs, logCaption: t("ks.ask.logsUsed"), followups: followupsFor(r) }),
          model: r.model,
          distro: r.distro,
        });
      } catch {
        messages.value.push({ id: ++seq, role: "assistant", text: "", program: "", model: modelToUse || "", failed: true, question });
      } finally {
        busy.value = false;
        scroll();
      }
    };

    // "/logs [15m|2h] QUERY" searches the logs straight from the chat, with no model call: an OpenUI Query runs the
    // read-only search_logs tool as the signed-in user. Only the query text enters the conversation history, never the lines.
    const searchLogs = (q: string) => {
      const cmd = parseLogsCommand(q);
      if (!cmd) return false;
      const label = cmd.query || "*";
      messages.value.push({
        id: ++seq,
        role: "assistant",
        text: t("ks.ask.searchedLogs", { query: label }),
        program: logSearchProgram(cmd.query, cmd.minutes, { title: t("ks.ask.logSearchTitle", { query: label, minutes: cmd.minutes }), caption: t("ks.ask.logLines"), link: t("ks.ask.openDiscover") }),
        model: "",
        local: true,
      });
      scroll();
      return true;
    };

    const send = async (preset?: string) => {
      const q = (preset ?? draft.value).trim();
      if ((q.length < 3 && !q.startsWith("/")) || busy.value) return;
      messages.value.push({ id: ++seq, role: "user", text: q, program: "", model: "" });
      draft.value = "";
      scroll();
      if (searchLogs(q)) return;
      await ask(q, historyFor(messages.value.length - 1));
    };

    const retry = async (m: Msg) => {
      const i = messages.value.indexOf(m);
      if (i < 0 || !m.question) return;
      const history = historyFor(i - 1);
      messages.value.splice(i, 1);
      await ask(m.question, history);
    };

    const switchAndRetry = async (m: Msg, newModel: string) => {
      selectedModel.value = newModel;
      const i = messages.value.indexOf(m);
      if (i < 0 || !m.question) return;
      const history = historyFor(i - 1);
      messages.value.splice(i, 1);
      await ask(m.question, history, newModel);
    };

    const reset = () => {
      messages.value = [];
    };

    return {
      t,
      draft,
      busy,
      messages,
      distro,
      distroOptions,
      distroName,
      selectedModel,
      modelOptions,
      fallbackModels,
      suggestions,
      send,
      retry,
      switchAndRetry,
      reset,
      end,
    };
  },
});
</script>

<style lang="scss">
.ks-chat {
  display: flex;
  flex-direction: column;
  min-height: calc(100vh - 56px);
}

.ks-chat-tools {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.ks-chat-model {
  min-width: 220px;
}

.ks-chat-distro {
  min-width: 190px;
}

.ks-chat-retry-actions {
  display: flex;
  flex-direction: column;
  gap: 10px;
  align-items: flex-start;
  margin-top: 8px;
}

.ks-chat-fallback-models {
  display: flex;
  flex-direction: column;
  gap: 6px;
  background: var(--ks-panel);
  border: 1px solid var(--ks-border);
  border-radius: 6px;
  padding: 8px 12px;
}

.ks-chat-fallback-label {
  font-size: 12px;
  color: var(--ks-text-2);
}

.ks-chat-fallback-btns {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.ks-chat-log {
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 8px 0 16px;
  max-width: 880px;
  width: 100%;
}

.ks-chat-sugg-title {
  margin: 18px 0 8px;
  font-size: 12px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--ks-text-3);
}

.ks-chat-sugg {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 8px;
}

.ks-chat-sugg-btn {
  text-align: left;
  padding: 10px 12px;
  background: var(--ks-panel);
  border: 1px solid var(--ks-border);
  border-radius: var(--ks-radius);
  color: var(--ks-text);
  font: inherit;
  cursor: pointer;

  &:hover {
    border-color: var(--ks-action);
  }

  &:focus-visible {
    outline: 2px solid var(--ks-focus);
    outline-offset: 2px;
  }
}

.ks-msg {
  padding: 12px 16px;
  border-radius: var(--ks-radius);
  border: 1px solid var(--ks-border);
  background: var(--ks-panel);
  max-width: 100%;
}

.ks-msg--user {
  align-self: flex-end;
  background: var(--ks-action-soft);
  max-width: 85%;
}

.ks-msg__who {
  font-size: 12px;
  font-weight: 700;
  color: var(--ks-text-3);
  margin-bottom: 6px;
}

.ks-msg__text {
  margin: 0;
  white-space: pre-wrap;
  line-height: 22px;
}

.ks-msg__error {
  color: var(--ks-sev-critical);
}

.ks-msg__note {
  margin: 12px 0 0;
  font-size: 12px;
  color: var(--ks-text-3);
}

.ks-chat-composer {
  position: sticky;
  bottom: 0;
  display: flex;
  gap: 12px;
  align-items: flex-start;
  padding: 12px 0 16px;
  background: var(--ks-ground);
  max-width: 880px;
  width: 100%;

  .q-field {
    flex: 1 1 auto;
    min-width: 0;
  }
}

// OpenUI components
.ks-chat-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.ks-chat-h {
  margin: 0;
  font-size: 15px;
}

.ks-chat-p {
  margin: 0;
  line-height: 24px;
  white-space: pre-wrap;
  font-size: 15px;
}

.ks-chat-steps {
  margin: 0;
  padding-left: 22px;
  line-height: 22px;
}

.ks-chat-evidence,
.ks-chat-cmds,
.ks-chat-sources {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.ks-chat-sources {
  align-items: flex-start;
  flex-direction: column;
  gap: 2px;

  ul {
    margin: 0;
    padding-left: 18px;
  }
}

.ks-chip {
  padding: 1px 6px;
  border: 1px solid var(--ks-border-strong);
  border-radius: 4px;
  font-size: 12px;
  color: var(--ks-action);
  text-decoration: none;
}

.ks-chat-cmds {
  flex-direction: column;
  align-items: stretch;
}

.ks-chat-cmd {
  display: flex;
  gap: 8px;
  align-items: center;
  background: var(--ks-panel-2);
  border: 1px solid var(--ks-border);
  border-radius: var(--ks-radius);
  padding: 6px 10px;

  code {
    flex: 1 1 auto;
    overflow-x: auto;
    white-space: pre;
    font-size: 12px;
  }
}

.ks-chat-copy {
  background: none;
  border: 0;
  color: var(--ks-action);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}

.ks-callout {
  padding: 8px 12px;
  border-radius: var(--ks-radius);
  border-left: 3px solid var(--ks-border-strong);
  background: var(--ks-panel-2);
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.ks-callout--warning {
  border-left-color: var(--ks-sev-high);
}

.ks-callout--critical {
  border-left-color: var(--ks-sev-critical);
}

.ks-callout--ok {
  border-left-color: var(--ks-sev-low);
}
</style>
