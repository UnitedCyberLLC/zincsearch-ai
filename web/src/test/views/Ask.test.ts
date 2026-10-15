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
});
