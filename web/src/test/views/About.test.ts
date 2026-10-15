import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";
import { Notify } from "quasar";

installQuasar({ plugins: { Notify } });

vi.mock("../../services/core", () => ({
  core: { about: vi.fn(), serverStatus: vi.fn(), status: vi.fn(), agents: vi.fn(), setUpdateFrequency: vi.fn(), checkUpdates: vi.fn() },
  classify: () => "other",
}));
(globalThis as any).__OPENUI_LANG_CORE_VERSION__ = "1.0.1";

import { core } from "../../services/core";
import About from "../../views/About.vue";

const m = core as unknown as Record<string, ReturnType<typeof vi.fn>>;
const rel = (version: string, over = {}) => ({ version, date: "2026-11-01", title: `release ${version}`, notes: [`note for ${version}`], ...over });
const about = (updateOver: object | null) => ({
  version: { version: "0.1.0", build: "7", commit_hash: "abcdef1234567890", branch: "main", build_date: "2026-10-15", go_version: "go1.25", os: "linux", arch: "amd64" },
  frequency_options: ["daily", "monthly"],
  update: updateOver && {
    state: "up_to_date", current: "0.1.0", latest: "0.1.0", minimum_supported: "0.1.0", newer: [], security: { required: false, cves: [], versions: [] },
    source: "embedded", feed_configured: false, verified: false, frequency: "daily", releases: [rel("0.1.0")], ...updateOver,
  },
});
const mountIt = async (role = "admin") => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ json: async () => ({ user: { role } }) }));
  const w = mount(About, { global: { plugins: [i18n, store], stubs: { RouterLink: { template: "<a><slot /></a>" } } } });
  await flushPromises();
  return w;
};

describe("About", () => {
  beforeEach(() => {
    Object.values(m).forEach((f) => f.mockReset());
    m.serverStatus.mockResolvedValue({ status: "ok", version: "0.1.0", indexes: 3, core: { configured: true, state: "ok" } });
    m.status.mockResolvedValue({ ollama: { reachable: true, models_ready: ["granite4.2:3b"], models_missing: [] } });
    m.agents.mockResolvedValue([{ name: "node-a", version: "0.1.0", node: "n1", pods: 12, lines_total: 1234, last_seen: new Date().toISOString() }]);
  });

  it("shows the version, an up-to-date state, the OpenUI version, release notes and connected agents", async () => {
    m.about.mockResolvedValue(about({}));
    const w = await mountIt();
    expect(w.get('[data-cy="about-version"]').text()).toContain("0.1.0");
    expect(w.get('[data-cy="update-state"]').text()).toBe("Up to date");
    expect(w.get('[data-cy="openui"]').text()).toContain("lang-core 1.0.1");
    expect(w.get('[data-cy="release-notes"]').text()).toContain("note for 0.1.0");
    expect(w.get('[data-cy="about-agents"]').text()).toContain("node-a");
    expect(w.get('[data-cy="no-feed"]').text()).toContain("ZINC_UPDATE_FEED_URL");
    expect(w.find('[data-cy="update-newer"]').exists()).toBe(false);
  });

  it("says an update is required and shows the release notes of what is missing", async () => {
    m.about.mockResolvedValue(about({ state: "update_required", latest: "0.2.0", minimum_supported: "0.2.0", newer: [rel("0.2.0", { notes: ["a fix", "a feature"] })], releases: [rel("0.2.0"), rel("0.1.0")] }));
    const w = await mountIt();
    expect(w.get('[data-cy="update-state"]').text()).toBe("Update required");
    expect(w.get('[data-cy="about-version"]').text()).toContain("Update to 0.2.0 or later");
    const newer = w.get('[data-cy="update-newer"]');
    expect(newer.text()).toContain("a fix");
    expect(newer.text()).toContain("a feature");
  });

  it("flags a security update with the CVEs it fixes", async () => {
    const sec = { severity: "high", cves: ["CVE-2026-12345"], summary: "Fixes a path traversal." };
    m.about.mockResolvedValue(about({ state: "security_update_required", latest: "0.1.1", newer: [rel("0.1.1", { security: sec })], security: { required: true, severity: "high", cves: sec.cves, versions: ["0.1.1"] }, releases: [rel("0.1.1", { security: sec }), rel("0.1.0")] }));
    const w = await mountIt();
    expect(w.get('[data-cy="update-state"]').text()).toBe("Security update required");
    expect(w.get('[data-cy="update-newer"]').text()).toContain("CVE-2026-12345");
  });

  it("lets only an administrator change the schedule, and offers only daily and monthly", async () => {
    m.about.mockResolvedValue(about({ feed_configured: true, source: "remote", verified: true }));
    m.setUpdateFrequency.mockResolvedValue(about({ frequency: "monthly", feed_configured: true }));
    const admin = await mountIt("admin");
    const radios = admin.get('[data-cy="update-settings"]').findAll('[role="radio"]');
    expect(radios.map((r) => r.text())).toEqual(["Daily", "Monthly"]);
    expect(radios[1].attributes("aria-disabled")).not.toBe("true");
    await radios[1].trigger("click");
    await flushPromises();
    expect(m.setUpdateFrequency).toHaveBeenCalledWith("monthly");

    const viewer = await mountIt("viewer");
    expect(viewer.get('[data-cy="update-settings"]').text()).toContain("Only an administrator can change this.");
    expect(viewer.get('[data-cy="update-settings"]').findAll('[role="radio"]')[0].attributes("aria-disabled")).toBe("true");
  });

  it("explains why the core service is unreachable instead of just saying it is", async () => {
    m.about.mockResolvedValue(about({}));
    m.serverStatus.mockResolvedValue({ status: "ok", version: "0.1.0", indexes: 1, core: { configured: false, state: "not_configured" } });
    let w = await mountIt();
    expect(w.get('[data-cy="core-state"]').text()).toBe("Not configured");
    expect(w.get('[data-cy="components"]').text()).toContain("ZINC_CORE_URL");
    m.serverStatus.mockResolvedValue({ status: "degraded", version: "0.1.0", indexes: 1, core: { configured: true, state: "down" } });
    w = await mountIt();
    expect(w.get('[data-cy="core-state"]').text()).toBe("Configured but not answering");
    expect(w.get('[data-cy="components"]').text()).toContain("kubesearch-core is running");
  });
});
