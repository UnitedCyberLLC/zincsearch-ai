import { flushPromises, mount } from "@vue/test-utils";
import { describe, expect, it, vi } from "vitest";
import spec from "../../../../docs/api/kubesearch-openapi.json";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();
vi.mock("../../services/http", () => ({ default: () => ({ get: vi.fn().mockResolvedValue({ data: (globalThis as any).__spec }) }) }));
vi.mock("../../services/core", () => ({ core: { serverStatus: vi.fn() }, classify: () => "other" }));
import ApiDocs from "../../views/ApiDocs.vue";

const mountIt = async (doc: unknown) => {
  (globalThis as any).__spec = doc;
  const w = mount(ApiDocs, { global: { plugins: [i18n, store] } });
  await flushPromises();
  return w;
};

describe("API docs page", () => {
  it("lists the endpoints with their scope and a command, and filters them", async () => {
    const w = await mountIt(spec);
    const op = w.get('[data-cy="op-post-api-v1-ask"]');
    expect(op.text()).toContain("/api/v1/ask");
    expect(op.text()).toContain("approve");
    expect(op.text()).toContain("KUBESEARCH_TOKEN");
    const filter = w.get("input");
    await filter.setValue("heartbeat");
    expect(w.findAll(".ks-op")).toHaveLength(1);
    expect(w.get(".ks-op").text()).toContain("/api/v1/agents/heartbeat");
  });

  it("shows text from the description as text, never as markup", async () => {
    const hostile = JSON.parse(JSON.stringify(spec));
    hostile.paths["/api/status"].get.description = "<img src=x onerror=alert(1)><script>alert(2)</script>";
    const w = await mountIt(hostile);
    expect(w.find("img").exists()).toBe(false);
    expect(w.find("script").exists()).toBe(false);
    expect(w.text()).toContain("<img src=x onerror=alert(1)>");
  });
});
