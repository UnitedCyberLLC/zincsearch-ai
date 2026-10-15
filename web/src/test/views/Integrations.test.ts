import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { Notify } from "quasar";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar({ plugins: { Notify } });

vi.mock("../../services/core", () => ({
  core: {
    integrations: vi.fn(),
    agents: vi.fn(),
    notifications: vi.fn(),
    status: vi.fn(),
    serverStatus: vi.fn(),
    testIntegration: vi.fn(),
    createToken: vi.fn(),
  },
  classify: () => "other",
}));

import { core } from "../../services/core";
import Integrations from "../../views/Integrations.vue";

const mocks = core as unknown as Record<string, ReturnType<typeof vi.fn>>;

const channel = (over = {}) => ({ configured: false, sent: 0, pending: 0, failed: 0, last_sent_at: null, last_error: null, ...over });

const mountIt = async () => {
  const w = mount(Integrations, { global: { plugins: [i18n, store], stubs: { "q-page": false } } });
  await flushPromises();
  return w;
};

describe("Integrations", () => {
  beforeEach(() => {
    Object.values(mocks).forEach((m) => m.mockReset());
    mocks.agents.mockResolvedValue([]);
    mocks.notifications.mockResolvedValue([]);
    mocks.status.mockResolvedValue({ ollama: { reachable: true, models_ready: [], models_missing: [] } });
    mocks.serverStatus.mockResolvedValue({ ingest: { state: "ok", accepted_since_start: 1 } });
  });

  it("shows an unconfigured channel as not configured with its setup, and never offers a test", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const w = await mountIt();
    const keep = w.get('[data-cy="integration-keep"]');
    expect(keep.text()).toContain("Not configured");
    expect(keep.text()).not.toContain("Send test");
    await keep.findAll("button").find((b) => b.text().includes("Set up"))!.trigger("click");
    expect(keep.text()).toContain("KUBESEARCH_KEEP_API_KEY");
    expect(keep.text()).toContain("never shown here");
  });

  it("shows delivery counts and the last error for a channel that needs attention, and sends a test", async () => {
    mocks.integrations.mockResolvedValue({
      min_severity: "high",
      channels: { mattermost: channel({ configured: true, sent: 3, failed: 1, last_error: "mattermost answered HTTP 500" }), keep: channel({ configured: true, host: "keep-backend.keep.svc:8080", sent: 7 }) },
    });
    mocks.testIntegration.mockResolvedValue({ sent: true });
    const w = await mountIt();
    const mm = w.get('[data-cy="integration-mattermost"]');
    expect(mm.text()).toContain("Needs attention");
    expect(mm.text()).toContain("mattermost answered HTTP 500");
    const keep = w.get('[data-cy="integration-keep"]');
    expect(keep.text()).toContain("Active");
    expect(keep.text()).toContain("keep-backend.keep.svc:8080");
    await keep.findAll("button").find((b) => b.text().includes("Send test"))!.trigger("click");
    await flushPromises();
    expect(mocks.testIntegration).toHaveBeenCalledWith("keep");
  });

  it("lists connected agents and marks the Go agent active when one reported recently", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.agents.mockResolvedValue([{ name: "node-a", kind: "kubesearch-agent", version: "0.1.0", node: "n1", cluster: "lab", pods: 12, lines_total: 12345, errors_total: 0, started_at: new Date().toISOString(), last_seen: new Date().toISOString() }]);
    const w = await mountIt();
    expect(w.get('[data-cy="integration-agent"]').text()).toContain("Active");
    expect(w.text()).toContain("node-a");
    expect(w.text()).toContain("12,345");
  });

  it("connects a cluster: mints an ingest token, shows commands once, and forgets the secret when done", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.createToken.mockResolvedValue({ token: "ksat_0123456789abcdef.secretsecretsecretsecret", info: {} });
    const w = await mountIt();
    await w.get('[data-cy="integration-agent"] [data-cy="connect-agent"]').trigger("click");
    await flushPromises();
    const dialog = () => document.body.querySelector('[data-cy="connect-dialog"]') as HTMLElement;
    expect(dialog()).toBeTruthy();
    const create = Array.from(dialog().querySelectorAll("button")).find((b) => b.textContent?.includes("Create token")) as HTMLElement;
    create.click();
    await flushPromises();
    expect(mocks.createToken).toHaveBeenCalledWith(expect.stringMatching(/^connect-\d{4}-\d{2}-\d{2}$/), "ingest", 90 * 24);
    expect(dialog().textContent).toContain("ksat_0123456789abcdef.secretsecretsecretsecret");
    expect(dialog().querySelector('[data-cy="connect-fluent"]')?.textContent).toContain("/api/k8s-logs/_multi");
    expect(dialog().textContent).toContain("kubesearch-agent --server");
    const done = Array.from(dialog().querySelectorAll("button")).find((b) => b.textContent?.includes("I have stored it")) as HTMLElement;
    done.click();
    await flushPromises();
    expect(document.body.textContent).not.toContain("secretsecretsecretsecret");
  });
});
