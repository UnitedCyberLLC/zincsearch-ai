import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();

vi.mock("../../services/core", () => ({
  core: { ask: vi.fn() },
  classify: () => "other",
}));
vi.mock("../../services/http", () => ({ default: () => ({ post: vi.fn().mockResolvedValue({ data: { hits: { total: { value: 1 }, hits: [{ _id: "a", _source: { "@timestamp": "2026-10-15T12:00:00Z", kubernetes: { namespace_name: "shop", pod_name: "web-1" }, level: "error", log: "boom from the logs" } }] } } }) }) }));
vi.mock("../../services/adapt", () => ({ approvalId: (n: number) => `a${n}` }));

import { core } from "../../services/core";
import Ask from "../../views/Ask.vue";

const ask = core.ask as unknown as ReturnType<typeof vi.fn>;
const mountIt = () => mount(Ask, { global: { plugins: [i18n, store], stubs: { RouterLink: { template: "<a><slot /></a>" } } } });

describe("Ask (chat)", () => {
  beforeEach(() => ask.mockReset());

  it("shows the answer through the OpenUI renderer: text, steps, commands and evidence all appear", async () => {
    ask.mockResolvedValue({
      answer: { text: "The container is OOMKilled.", evidence: ["k8s-logs/abc"], runbooks: ["crashloopbackoff"], steps: ["Raise the memory limit"], commands: ["kubectl get pods -n shop"] },
      model: "m:1", proposals: [], distro: "microk8s", sources: [],
    });
    const w = mountIt();
    await w.get("button.ks-chat-sugg-btn").trigger("click");
    await flushPromises();
    const msg = w.get('[data-cy="msg-assistant"]');
    expect(msg.find("openui-render").exists()).toBe(false); // the component resolved: no unknown element in the DOM
    expect(msg.text()).toContain("The container is OOMKilled.");
    expect(msg.text()).toContain("Raise the memory limit");
    expect(msg.text()).toContain("kubectl get pods -n shop");
    expect(msg.text()).toContain("k8s-logs/abc");
    expect(msg.text()).toContain("MicroK8s");
    expect(ask).toHaveBeenCalledTimes(1);
    expect(ask.mock.calls[0][1]).toEqual([]); // first question: no history
  });

  it("sends earlier turns as history and offers a retry when the assistant fails", async () => {
    ask.mockResolvedValueOnce({ answer: { text: "First answer.", evidence: [], runbooks: [] }, model: "m", proposals: [] });
    ask.mockRejectedValueOnce(new Error("502"));
    const w = mountIt();
    const input = w.get("textarea");
    await input.setValue("why is checkout restarting");
    await w.get("form").trigger("submit");
    await flushPromises();
    await input.setValue("and what about cart");
    await w.get("form").trigger("submit");
    await flushPromises();
    expect(ask.mock.calls[1][1]).toEqual([{ role: "user", text: "why is checkout restarting" }, { role: "assistant", text: "First answer." }]);
    expect(w.text()).toContain("could not produce a validated answer");
    expect(w.text()).toContain("Try again");
  });

  it("searches the logs from the chat with /logs, without calling the model", async () => {
    const w = mountIt();
    const input = w.get("textarea");
    await input.setValue("/logs 15m level:error");
    await w.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    expect(ask).not.toHaveBeenCalled();
    const msg = w.get('[data-cy="msg-assistant"]');
    expect(msg.text()).toContain("boom from the logs");
    expect(msg.text()).toContain("shop/web-1");
    expect(msg.text()).toContain("No model was used");
    // a follow-up question sends the query text as history, never the log lines
    ask.mockResolvedValue({ answer: { text: "ok", evidence: [], runbooks: [] }, model: "m", proposals: [] });
    await input.setValue("what does that mean");
    await w.get("form").trigger("submit");
    await flushPromises();
    const history = JSON.stringify(ask.mock.calls[0][1]);
    expect(history).toContain("level:error");
    expect(history).not.toContain("boom from the logs");
  });

  it("allows switching model and retrying with another model on failure", async () => {
    ask.mockRejectedValueOnce(new Error("504 timeout"));
    ask.mockResolvedValueOnce({
      answer: { text: "Recovered with Granite model.", evidence: [], runbooks: [] },
      model: "granite4.2-3b-32k",
      proposals: [],
    });
    const w = mountIt();
    const input = w.get("textarea");
    await input.setValue("why is payment slow");
    await w.get("form").trigger("submit");
    await flushPromises();
    expect(w.text()).toContain("Switch to another model and retry");
    const fallbackBtn = w.findAll(".ks-chat-fallback-btns button").find((b) => b.text().includes("Granite"));
    expect(fallbackBtn).toBeDefined();
    await fallbackBtn!.trigger("click");
    await flushPromises();
    expect(ask).toHaveBeenCalledTimes(2);
    expect(ask.mock.calls[1][3]).toBe("granite4.2-3b-32k");
    expect(w.text()).toContain("Recovered with Granite model.");
  });
});
