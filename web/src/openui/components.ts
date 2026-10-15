import { defineComponent as vueComponent, h, type PropType, type VNode } from "vue";
import { RouterLink } from "vue-router";
import i18n from "../locales";

// The only things the assistant may put on screen. Every prop is rendered as text: there is no HTML, no
// markdown and no script path from a model's output to the page, and links are limited to the app's own routes.

const mono = "ks-mono";
// The global composer: these components are plain render functions, so they read the active language directly.
const t = (key: string, named?: Record<string, unknown>): string => (i18n.global as unknown as { t: (k: string, n?: unknown) => string }).t(key, named);

export const KsHeading = vueComponent({
  props: { text: { type: String, required: true } },
  setup: (p) => () => h("h3", { class: "ks-chat-h" }, p.text),
});

export const KsText = vueComponent({
  props: { text: { type: String, required: true } },
  setup: (p) => () => h("p", { class: "ks-chat-p" }, p.text),
});

export const KsCallout = vueComponent({
  props: { tone: { type: String as PropType<"info" | "warning" | "critical" | "ok">, default: "info" }, title: { type: String, default: "" }, text: { type: String, required: true } },
  setup: (p) => () =>
    h("div", { class: ["ks-callout", `ks-callout--${["info", "warning", "critical", "ok"].includes(p.tone) ? p.tone : "info"}`], role: "note" }, [
      p.title ? h("strong", p.title) : null,
      h("span", p.text),
    ]),
});

export const KsSteps = vueComponent({
  props: { items: { type: Array as PropType<string[]>, required: true } },
  setup: (p) => () => h("ol", { class: "ks-chat-steps" }, p.items.map((s) => h("li", String(s)))),
});

export const KsEvidence = vueComponent({
  props: { keys: { type: Array as PropType<string[]>, required: true } },
  setup(p) {
    return () =>
      h("div", { class: "ks-chat-evidence" }, [
        h("span", { class: "ks-muted" }, t("ks.ask.evidence")),
        ...p.keys.map((k) => {
          const key = String(k);
          const slash = key.indexOf("/");
          return h(RouterLink, { class: [mono, "ks-chip"], title: key, to: { path: "/search", query: { q: `_id:${key.slice(slash + 1)}`, index: slash > 0 ? key.slice(0, slash) : "k8s-logs" } } }, () => key);
        }),
      ]);
  },
});

export const KsCommands = vueComponent({
  props: { commands: { type: Array as PropType<string[]>, required: true } },
  setup(p) {
    const copy = (c: string) => navigator.clipboard?.writeText(c).catch(() => undefined);
    return () =>
      h("div", { class: "ks-chat-cmds" }, [
        h("span", { class: "ks-muted" }, t("ks.ask.commandsNote")),
        ...p.commands.map((c) =>
          h("div", { class: "ks-chat-cmd" }, [h("code", { class: mono, tabindex: 0 }, String(c)), h("button", { type: "button", class: "ks-chat-copy", onClick: () => copy(String(c)), "aria-label": t("ks.integrations.copy") }, t("ks.integrations.copy"))])
        ),
      ]);
  },
});

const DOC_HOSTS = new Set(["kubernetes.io", "microk8s.io", "canonical.com", "kind.sigs.k8s.io", "minikube.sigs.k8s.io", "docs.docker.com", "docs.k3s.io"]);
const safeDocUrl = (u: string): string | null => {
  try {
    const url = new URL(u);
    return url.protocol === "https:" && DOC_HOSTS.has(url.hostname) ? url.href : null;
  } catch {
    return null;
  }
};

export const KsSources = vueComponent({
  props: { titles: { type: Array as PropType<string[]>, required: true }, urls: { type: Array as PropType<string[]>, required: true }, licenses: { type: Array as PropType<string[]>, default: () => [] } },
  setup(p) {
    return () =>
      h("div", { class: "ks-chat-sources" }, [
        h("span", { class: "ks-muted" }, t("ks.ask.sources")),
        h(
          "ul",
          p.urls.map((u, i) => {
            const href = safeDocUrl(String(u));
            const label = `${String(p.titles[i] ?? u)}${p.licenses[i] ? ` · ${p.licenses[i]}` : ""}`;
            return h("li", href ? h("a", { href, target: "_blank", rel: "noopener noreferrer" }, label) : label);
          })
        ),
      ]);
  },
});

export const KsProposal = vueComponent({
  props: { id: { type: Number, required: true } },
  setup(p) {
    return () => h("div", { class: "ks-callout ks-callout--warning" }, [h("span", t("ks.ask.proposed", { id: p.id })), " ", h(RouterLink, { to: "/approvals" }, () => t("ks.ask.review"))]);
  },
});

export type Renderable = (props: Record<string, unknown>, renderChild: (v: unknown) => VNode | string | null) => VNode;
