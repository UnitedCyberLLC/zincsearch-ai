import { flushPromises, mount, RouterLinkStub } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();

vi.mock("../../services/core", () => ({
  core: { status: vi.fn(), overview: vi.fn(), serverStatus: vi.fn(), approvals: vi.fn(), securityTrend: vi.fn(), securityOverview: vi.fn() },
  classify: () => "other",
}));

import { core } from "../../services/core";
import Overview from "../../views/Overview.vue";

const mocks = core as unknown as Record<string, ReturnType<typeof vi.fn>>;

const totals = { critical: 7, high: 40, medium: 0, low: 0, info: 0, fixable: 900, accepted: 0, total: 1277, cves: 296 };
const overview = {
  window: { hours: 6, start: "", end: "" }, alerts_open: {}, alerts_open_total: 0, pending_approvals: 0, oldest_pending: null,
  findings: { open_by_severity: {}, open_by_scanner: {}, signatures: { verified: 0, total: 0 }, fixable: 0, trivy: { clusters: [], totals, last_scan: null } },
  supply: { signed: 0, signed_total: 0, sbom_components: 0, last_scan: null },
  timeline: { buckets: [], series: {} }, namespaces: [], briefing: null, demo_data: false,
};
const band = (b: string, findings: number, overdue = 0) => ({ band: b, findings, cves: findings, overdue, fixable: findings });
const risk = {
  cluster: "microk8s", total: 1277, urgent: [], public_targets: [], images: [], enrichment: { last_fetched: null, cves_known: 0, in_kev: 0 },
  bands: [band("3d_forensic", 0), band("3d", 0), band("14d", 1, 1), band("60d", 669), band("upgrade", 607), band("unassessed", 0)],
};

const mountIt = async () => {
  const w = mount(Overview, { global: { plugins: [i18n, store], stubs: { "q-page": false, RouterLink: RouterLinkStub } } });
  await flushPromises();
  return w;
};

describe("Overview headline", () => {
  beforeEach(() => {
    Object.values(mocks).forEach((m) => m.mockReset());
    mocks.status.mockResolvedValue({ cluster_name: "microk8s", demo: false });
    mocks.overview.mockResolvedValue(overview);
    mocks.serverStatus.mockResolvedValue(null);
    mocks.approvals.mockResolvedValue([]);
    mocks.securityTrend.mockRejectedValue(new Error("none"));
    mocks.securityOverview.mockResolvedValue(risk);
  });

  it("counts what is due within 14 days under BOD 26-04, not critical and high CVEs", async () => {
    const w = await mountIt();
    const text = w.text();
    expect(text).toContain("Due within 14 days");
    expect(text).toContain("1 past due · 669 due in 60 days · 607 at next upgrade");
    expect(text).not.toContain("Critical · high CVEs");
    expect(text).not.toContain("findings fixable");
  });

  it("replaces the severity panel and the severity trend with the timelines and their history", async () => {
    const w = await mountIt();
    expect(w.find('[data-test="risk-tiers"]').exists()).toBe(true);
    expect(w.find('[data-test="risk-trend"]').exists()).toBe(true);
    expect(w.text()).not.toContain("Vulnerability trend");
    expect(w.text()).not.toContain("Vulnerabilities (Trivy)");
    expect(mocks.securityTrend).toHaveBeenCalledWith(30);
  });

  it("says the timelines are unavailable instead of showing zero when the risk overview fails", async () => {
    mocks.securityOverview.mockRejectedValue(new Error("down"));
    const w = await mountIt();
    expect(w.text()).toContain("risk timelines unavailable");
    expect(w.text()).not.toContain("0 past due");
  });

  it("keeps the not-scanned and not-assessed warnings next to the count, and is not neutral while they exist", async () => {
    mocks.overview.mockResolvedValue({ ...overview, findings: { ...overview.findings, trivy: { ...overview.findings.trivy, totals: { ...totals, unscanned: 3 } } } });
    mocks.securityOverview.mockResolvedValue({ ...risk, bands: [band("14d", 0), band("60d", 5), band("upgrade", 2), band("unassessed", 4)] });
    const w = await mountIt();
    expect(w.text()).toContain("4 not yet assessed");
    expect(w.text()).toContain("3 running images not scanned");
    mocks.securityOverview.mockRejectedValue(new Error("down"));
    const w2 = await mountIt();
    expect(w2.text()).toContain("risk timelines unavailable · 3 running images not scanned");
  });
});
