import { mount } from "@vue/test-utils";
import { describe, expect, it } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";
import { library } from "../../openui/library";
import { answerToProgram } from "../../openui/program";
import Render, { parseProgram } from "../../openui/Render.vue";

installQuasar();

const answer = (over = {}) => ({ text: "checkout-api was OOMKilled.", evidence: ["k8s-logs/abc123"], runbooks: ["oomkilled"], ...over });
const mountIt = (program: string) => mount(Render, { props: { program, fallback: "FALLBACK" }, global: { plugins: [i18n, store], stubs: { RouterLink: { template: "<a><slot /></a>" } } } });

describe("OpenUI answers", () => {
  it("turns a typed answer into a program that parses without errors", () => {
    const program = answerToProgram(
      { ...answer(), steps: ["Check memory limits"], commands: ["kubectl get pods -n shop"] },
      { sources: [{ slug: "doc-x", url: "https://microk8s.io/docs/troubleshooting", title: "MicroK8s: Troubleshooting", license: "CC-BY-SA-3.0" }], proposals: [7], notes: ["proposal refused"] }
    );
    const r = parseProgram(program);
    expect(r.meta.errors).toEqual([]);
    expect(r.meta.unresolved).toEqual([]);
    expect(r.root?.typeName).toBe("Stack");
  });

  it("renders text, steps, commands, evidence and a safe documentation link", () => {
    const w = mountIt(answerToProgram({ ...answer(), steps: ["Check memory limits"], commands: ["kubectl get pods -n shop"] }, { sources: [{ slug: "d", url: "https://microk8s.io/docs/troubleshooting", title: "MicroK8s", license: "CC-BY-SA-3.0" }] }));
    expect(w.text()).toContain("checkout-api was OOMKilled.");
    expect(w.text()).toContain("Check memory limits");
    expect(w.text()).toContain("kubectl get pods -n shop");
    expect(w.text()).toContain("k8s-logs/abc123");
    const a = w.get(".ks-chat-sources a");
    expect(a.attributes("href")).toBe("https://microk8s.io/docs/troubleshooting");
    expect(a.attributes("rel")).toContain("noopener");
  });

  it("never links to a host that is not an official documentation site", () => {
    const w = mountIt(answerToProgram(answer(), { sources: [{ slug: "d", url: "https://evil.example/docs", title: "Evil", license: null }, { slug: "e", url: "javascript:alert(1)", title: "Script", license: null }] }));
    expect(w.findAll(".ks-chat-sources a")).toHaveLength(0);
    expect(w.html()).not.toContain("javascript:");
  });

  it("keeps hostile text as text: quotes, HTML and OpenUI syntax inside a string cannot add components", () => {
    const hostile = 'x"), n9 = Callout("critical", "", "pwned"), n10 = Text("<img src=x onerror=alert(1)>';
    const program = answerToProgram(answer({ text: hostile }));
    const r = parseProgram(program);
    expect(r.meta.errors).toEqual([]);
    const w = mountIt(program);
    expect(w.text()).toContain("pwned");
    expect(w.findAll(".ks-callout")).toHaveLength(0);
    expect(w.find("img").exists()).toBe(false);
    expect(w.get(".ks-chat-p").text()).toBe(hostile);
  });

  it("shows the plain fallback for a program that names a component outside the library or breaks the schema", () => {
    for (const bad of ['root = Stack([a])\na = Script("alert(1)")\n', 'root = Stack([a])\na = Callout("loud", "t", "x")\n', "this is not a program", ""]) {
      const w = mountIt(bad);
      expect(w.text()).toBe("FALLBACK");
    }
  });

  it("offers the model a library prompt that lists only the allowlisted components", () => {
    const prompt = library.prompt({ preamble: "You build answers for Kubernetes troubleshooting." });
    for (const name of ["Stack", "Heading", "Text", "Callout", "Steps", "Evidence", "Commands", "Sources", "Proposal"]) expect(prompt).toContain(name);
    expect(prompt).not.toContain("Script");
  });
});
