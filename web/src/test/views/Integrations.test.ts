import { DOMWrapper, flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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
    tools: vi.fn(),
    checkTools: vi.fn(),
    governance: vi.fn(),
    requestToolUpgrade: vi.fn(),
    approveGovernance: vi.fn(),
    rejectGovernance: vi.fn(),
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


// Each integration is one tile; its description, counts, notes and actions open in a dialog when the tile is clicked.
const detail = async (w: ReturnType<typeof mount>, id: string) => {
  await w.get(`[data-cy="integration-${id}"]`).trigger("click");
  await flushPromises();
  const all = document.body.querySelectorAll(`[data-cy="detail-${id}"]`);
  return new DOMWrapper(all[all.length - 1] as HTMLElement); // the newest: an earlier mount in the same test may have left its dialog behind
};

const requests = async (w: ReturnType<typeof mount>) => {
  await w.get('[data-cy="open-upgrade-requests"]').trigger("click");
  await flushPromises();
  const all = document.body.querySelectorAll('[data-cy="upgrade-requests"]');
  return new DOMWrapper(all[all.length - 1] as HTMLElement);
};

describe("Integrations", () => {
  afterEach(() => { document.body.innerHTML = ""; });
  beforeEach(() => {
    Object.values(mocks).forEach((m) => m.mockReset());
    mocks.agents.mockResolvedValue([]);
    mocks.notifications.mockResolvedValue([]);
    mocks.status.mockResolvedValue({ ollama: { reachable: true, models_ready: [], models_missing: [] } });
    mocks.serverStatus.mockResolvedValue({ ingest: { state: "ok", accepted_since_start: 1 } });
    mocks.tools.mockResolvedValue({ tools: [] });
    mocks.governance.mockResolvedValue({ items: [], max_days: 90 });
  });

  it("links the Chainloop UI on the host the console was opened from, in a new tab", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const w = await mountIt();
    const card = (await detail(w, "chainloop"));
    expect(card.text()).toContain("Chainloop");
    const link = card.get('[data-cy="open-chainloop"]');
    expect(link.attributes("href")).toBe(`${window.location.protocol}//${window.location.hostname}:18090`);
    expect(link.attributes("target")).toBe("_blank");
    expect(link.attributes("rel")).toContain("noopener");
  });

  it("shows an unconfigured channel as not configured with its setup, and never offers a test", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const w = await mountIt();
    const keep = (await detail(w, "keep"));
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
    const mm = (await detail(w, "mattermost"));
    expect(mm.text()).toContain("Needs attention");
    expect(mm.text()).toContain("mattermost answered HTTP 500");
    const keep = (await detail(w, "keep"));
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
    expect((await detail(w, "agent")).text()).toContain("Active");
    expect(w.text()).toContain("node-a");
    expect(w.text()).toContain("12,345");
  });

  it("connects a cluster: mints an ingest token, shows commands once, and forgets the secret when done", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.createToken.mockResolvedValue({ token: "ksat_0123456789abcdef.secretsecretsecretsecret", info: {} });
    const w = await mountIt();
    await (await detail(w, "agent")).get('[data-cy="connect-agent"]').trigger("click");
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

  const tool = (over = {}) => ({
    id: "trivy", name: "Trivy", group: "scanner", installed: "0.75.0", installed_source: "reported", latest: "v0.76.2", latest_url: "https://example.test/trivy",
    latest_published: "2026-11-05T00:00:00Z", checked_at: "2026-11-13T10:00:00Z", check_error: null, status: "update", upgrade_request: null, ...over,
  });

  it("shows each tool's installed and latest version with its update status", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [
      tool(),
      tool({ id: "cosign", name: "cosign", installed: "2.6.5", latest: "v3.1.4", status: "major_upgrade" }),
      tool({ id: "flux", name: "Flux", group: "gitops", installed: "v2.10.2", latest: "v2.10.2", status: "current" }),
      tool({ id: "ollama", name: "Ollama", group: "tooling", installed: null, installed_source: null, latest: "v0.40.16", status: "unknown" }),
    ] });
    const w = await mountIt();
    const trivy = (await detail(w, "trivy"));
    expect(trivy.get('[data-cy="version-trivy"]').text()).toContain("0.75.0");
    expect(trivy.get('[data-cy="version-trivy"]').text()).toContain("v0.76.2");
    expect(trivy.get('[data-cy="status-trivy"]').text()).toBe("Update available");
    expect((await detail(w, "cosign")).text()).toContain("A major version change");
    expect(w.get('[data-cy="status-cosign"]').text()).toBe("Major upgrade");
    expect(w.get('[data-cy="status-flux"]').text()).toBe("Up to date");
    expect(w.get('[data-cy="version-ollama"]').text()).toContain("not reported");
    expect(w.get('[data-cy="status-ollama"]').text()).toBe("Installed version not reported");
    expect((await detail(w, "ollama")).get('[data-cy="hint-ollama"]').text()).toContain("could not read the version from the server");
  });

  it("tells a host-installed tool's owner how to report its version, and shows version and status for enabled alert channels", async () => {
    mocks.integrations.mockResolvedValue({
      min_severity: "high", cluster: "microk8s", scanners: { trivy: 7617 },
      channels: { mattermost: channel({ configured: true }), keep: channel({ configured: true }) },
    });
    mocks.tools.mockResolvedValue({ tools: [
      tool({ installed: null, installed_source: null, status: "unknown" }),
      tool({ id: "keep", name: "Keep", group: "alerting", installed: "0.50.0", installed_source: "detected", latest: "0.50.0", status: "current" }),
      tool({ id: "mattermost", name: "Mattermost", group: "alerting", installed: null, installed_source: null, latest: "v11.0.0", status: "unknown" }),
    ] });
    const w = await mountIt();
    expect((await detail(w, "trivy")).get('[data-cy="hint-trivy"]').text()).toContain("scripts/report-tool-versions.sh");
    expect(w.get('[data-cy="status-keep"]').text()).toBe("Up to date");
    expect(w.get('[data-cy="version-keep"]').text()).toContain("0.50.0");
    expect(w.get('[data-cy="status-mattermost"]').text()).toBe("Installed version not reported");
    expect((await detail(w, "trivy")).text()).toContain("7,617 open findings in microk8s");
  });

  it("offers Update only when an upgrade is due and none is already requested", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [
      tool(), tool({ id: "flux", name: "Flux", group: "gitops", installed: "v2.10.2", latest: "v2.10.2", status: "current" }),
      tool({ id: "cosign", name: "cosign", installed: "2.6.5", latest: "v3.1.4", status: "major_upgrade", upgrade_request: 7 }),
    ] });
    const w = await mountIt();
    expect((await detail(w, "trivy")).find('[data-cy="update-trivy"]').exists()).toBe(true);
    expect((await detail(w, "flux")).find('[data-cy="update-flux"]').exists()).toBe(false);
    const cosign = await detail(w, "cosign");
    expect(cosign.find('[data-cy="update-cosign"]').exists()).toBe(false);
    expect(cosign.get('[data-cy="requested-cosign"]').text()).toContain("#7");
  });

  it("requests an upgrade with a reason and does not run anything itself", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [tool()] });
    mocks.requestToolUpgrade.mockResolvedValue({ id: 9 });
    const w = await mountIt();
    await (await detail(w, "trivy")).get('[data-cy="update-trivy"]').trigger("click");
    await flushPromises();
    const dialog = document.body.querySelector('[data-cy="upgrade-dialog"]') as HTMLElement;
    expect(dialog.textContent).toContain("0.75.0");
    expect(dialog.textContent).toContain("Nothing is installed from this screen");
    const submit = () => dialog.querySelector('[data-cy="upgrade-submit"]') as HTMLButtonElement;
    expect(submit().classList.contains("disabled")).toBe(true); // a reason is required
    const input = dialog.querySelector('[data-cy="upgrade-reason"]') as HTMLInputElement;
    input.value = "fixes in 0.76"; input.dispatchEvent(new Event("input"));
    await flushPromises();
    expect(submit().classList.contains("disabled")).toBe(false);
    submit().click();
    await flushPromises();
    expect(mocks.requestToolUpgrade).toHaveBeenCalledWith("trivy", "fixes in 0.76");
  });

  it("checks for updates on demand", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [tool({ status: "current", installed: "v0.76.2" })] });
    mocks.checkTools.mockResolvedValue({ tools: [tool()] });
    const w = await mountIt();
    expect(w.get('[data-cy="status-trivy"]').text()).toBe("Up to date");
    await w.get('[data-cy="check-updates"]').trigger("click");
    await flushPromises();
    expect(mocks.checkTools).toHaveBeenCalled();
    expect(w.get('[data-cy="status-trivy"]').text()).toBe("Update available");
  });

  it("describes OWASP CVE Lite as what it is, not as a self-healing engine", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() }, scanners: {} });
    const w = await mountIt();
    const card = (await detail(w, "owasp-cve-lite"));
    expect(card.text()).toContain("changes no files");
    expect(card.text()).not.toMatch(/self-heal|KEV|EPSS/i);
    expect(card.text()).not.toContain("Active"); // no longer hard-coded: nothing has been ingested
  });

  it("lists upgrade requests and lets someone else decide them", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.governance.mockResolvedValue({ max_days: 90, items: [{
      id: 4, kind: "tool_upgrade", subject: "cosign", status: "pending", requested_by: "session:alice", requested_by_user: "alice", reason: "security fixes", decided_by: null, decision_reason: null,
      payload: { name: "cosign", from: "2.6.5", to: "v3.1.4", major: true, instructions: "Install cosign v3.1.4 from https://example.test" },
    }] });
    const w = await mountIt();
    const panel = (await requests(w));
    expect(panel.text()).toContain("cosign");
    expect(panel.text()).toContain("Install cosign v3.1.4");
    expect(panel.text()).toContain("does not run the upgrade");
    const approve = panel.findAll("button").find((b) => b.text() === "Approve")!;
    expect(approve.attributes("disabled")).toBeUndefined(); // the signed-in user is not alice
  });

  it("blocks deciding your own upgrade request unless self-approval is on", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const own = { id: 5, kind: "tool_upgrade", subject: "grype", status: "pending", requested_by: "session:admin", requested_by_user: "admin", reason: "fixes", decided_by: null, decision_reason: null,
      payload: { name: "grype", from: "0.1", to: "0.2", major: false, instructions: "Install grype" } };
    store.state.user._id = "admin";
    mocks.governance.mockResolvedValue({ max_days: 90, items: [own] });
    let w = await mountIt();
    let approve = (await requests(w)).findAll("button").find((b) => b.text() === "Approve")!;
    expect(approve.attributes("disabled")).toBeDefined();
    mocks.governance.mockResolvedValue({ max_days: 90, allow_self_approval: true, items: [own] });
    w = await mountIt();
    approve = (await requests(w)).findAll("button").find((b) => b.text() === "Approve")!;
    expect(approve.attributes("disabled")).toBeUndefined();
    expect((await requests(w)).text()).toContain("Self-approval is on");
  });

  it("reports the Chainloop OSS UI as running only when it answers, and says so when it does not", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null));
    let w = await mountIt();
    expect((await detail(w, "chainloop")).text()).toContain("Active");
    expect((await detail(w, "chainloop")).text()).toContain("answers at");
    f.mockRejectedValue(new TypeError("Failed to fetch"));
    w = await mountIt();
    const down = (await detail(w, "chainloop")).text();
    expect(down).toContain("Needs attention");
    expect(down).toContain("did not answer");
    expect(down).not.toContain("Available");
    f.mockRestore();
  });

  it("does not claim the cve.now feed is active, and names its real tools", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const w = await mountIt();
    const card = (await detail(w, "cve-now")).text();
    expect(card).toContain("Available");
    expect(card).not.toContain("Active");
    expect(card).toContain("search, execute");
    expect(card).not.toContain("get_vulnerability");
  });

  it("hides settled upgrade requests for a tool that is now current, and keeps pending ones", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [{ id: "mattermost", name: "Mattermost", status: "current", installed: "12.1.0", latest: "v12.1.0" }, { id: "ollama", name: "Ollama", status: "update", installed: "0.40.16", latest: "v0.40.19" }] });
    const req = (id: number, subject: string, status: string) => ({ id, kind: "tool_upgrade", subject, status, payload: { name: subject, from: "1", to: "2" }, reason: `reason-${id}`, requested_by: "x", created_at: "2026-11-15T00:00:00Z" });
    mocks.governance.mockResolvedValue({ max_days: 90, items: [req(198, "mattermost", "expired"), req(199, "ollama", "expired"), req(200, "mattermost", "pending")] });
    const w = await mountIt();
    const text = (await requests(w)).text();
    expect(text).toContain("reason-200");
    expect(text).toContain("reason-199");
    expect(text).not.toContain("reason-198");
  });

  it("lists Radar with its port-forward URL, active when it answers and needs attention when it does not", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null));
    let w = await mountIt();
    const card = (await detail(w, "radar"));
    expect(card.text()).toContain("Radar");
    expect(card.text()).toContain("Active");
    const link = card.get('[data-cy="open-radar"]');
    expect(link.attributes("href")).toBe(`${window.location.protocol}//${window.location.hostname}:9280`);
    expect(link.attributes("target")).toBe("_blank");
    f.mockRejectedValue(new TypeError("Failed to fetch"));
    w = await mountIt();
    const down = (await detail(w, "radar")).text();
    expect(down).toContain("Needs attention");
    expect(down).toContain("port-forward");
    f.mockRestore();
  });

  it("lists the Radar MCP card with the read-only endpoint, never the write-capable /mcp one", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null));
    const w = await mountIt();
    const text = (await detail(w, "radar-mcp")).text();
    expect(text).toContain("Radar MCP");
    expect(text).toContain("Active");
    expect(text).toContain("http://127.0.0.1:9280/mcp-readonly");
    expect(text).not.toMatch(/mcp add [^\n]*9280\/mcp(\s|$)/);
    f.mockRestore();
  });

  it("marks Flux active when its installed version is detected, and available otherwise", async () => {
    mocks.integrations.mockResolvedValue({ min_severity: "high", channels: { mattermost: channel(), keep: channel() } });
    mocks.tools.mockResolvedValue({ tools: [] });
    let w = await mountIt();
    expect((await detail(w, "flux")).text()).toContain("Available");
    mocks.tools.mockResolvedValue({ tools: [tool({ id: "flux", name: "Flux", group: "gitops", installed: "v2.10.1", installed_source: "detected", latest: "v2.10.1", status: "current" })] });
    w = await mountIt();
    expect((await detail(w, "flux")).text()).toContain("Active");
  });
});
