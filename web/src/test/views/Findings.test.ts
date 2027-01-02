import { Notify } from "quasar";
import { flushPromises, mount, RouterLinkStub } from "@vue/test-utils";
import { createRouter, createMemoryHistory } from "vue-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar({ plugins: { Notify } });

vi.mock("../../services/core", () => ({
  core: { status: vi.fn(), findingsSummary: vi.fn(), findings: vi.fn(), securityOverview: vi.fn(), setExposure: vi.fn() },
  classify: () => "other",
}));

import { core } from "../../services/core";
import Findings from "../../views/Findings.vue";

const mocks = core as unknown as Record<string, ReturnType<typeof vi.fn>>;
const f = (over = {}) => ({ id: 1, fingerprint: "fp1", scanner: "trivy", kind: "vulnerability", target: "registry/app:1", component: "libssl3", version: "3.0.1", vuln_id: "CVE-2026-1", severity: "high", fixed_version: "3.0.2", title: "t", status: "open", cluster: "microk8s", data: {}, last_seen: "2026-11-13T00:00:00Z", ...over });
const summary = { open_by_severity: {}, open_by_scanner: {}, signatures: { verified: 0, total: 0 }, fixable: 0, trivy: {
  clusters: [{ cluster: "microk8s", critical: 1, high: 2, medium: 3, low: 4, info: 0, fixable: 2, accepted: 1, total: 10 }, { cluster: "edge", critical: 0, high: 0, medium: 1, low: 0, info: 0, fixable: 0, accepted: 0, total: 1 }],
  totals: { critical: 1, high: 2, medium: 4, low: 4, info: 0, fixable: 2, accepted: 1, total: 11 }, last_scan: "2026-11-13T22:00:00+00:00" } };

const band = (b: string, findings: number, overdue = 0) => ({ band: b, findings, cves: findings, overdue, fixable: findings });
const overview = {
  cluster: "microk8s", total: 9,
  bands: [band("3d_forensic", 1, 1), band("3d", 0), band("14d", 2), band("60d", 1), band("upgrade", 5), band("unassessed", 0)],
  urgent: [{ id: 1, vuln_id: "CVE-2026-1", target: "registry/app:1", component: "libssl3", version: "3.0.1", fixed_version: "3.0.2",
    risk: { band: "3d_forensic", days: 3, forensic: true, due: "2026-12-05", overdue: true, exposed: true, kev: true, automatable: "yes", technical_impact: "total", assumed: [] } }],
  public_targets: ["registry/app:1"],
  images: [
    { target: "registry/app:1", findings: 5, exposure: "public", scope: "cluster", reason: "behind the ingress", set_by: "alice", set_at: "2027-01-01T20:00:00Z" },
    { target: "registry/db:2", findings: 4, exposure: "internal", scope: null, reason: "", set_by: null, set_at: null },
  ],
  enrichment: { last_fetched: "2027-01-01T20:00:00Z", cves_known: 9, in_kev: 1 },
};

const mountIt = async () => {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: "/findings", component: Findings }, { path: "/risk-acceptance", component: Findings }] });
  await router.push("/findings?cluster=microk8s");
  const w = mount(Findings, { global: { plugins: [i18n, store, router], stubs: { "q-page": false } } });
  await flushPromises();
  return w;
};

describe("Findings", () => {
  beforeEach(() => {
    Object.values(mocks).forEach((m) => m.mockReset());
    mocks.status.mockResolvedValue({ cluster_name: "microk8s" });
    mocks.findingsSummary.mockResolvedValue(summary);
    mocks.securityOverview.mockResolvedValue(overview);
    mocks.findings.mockImplementation(async (p: any) => ({
      total: p.scanner === "trivy" ? 1 : 0,
      items: p.scanner === "trivy" ? [f()] : p.scanner === "owasp-cve-lite" && p.status === "accepted" ? [f({ id: 2, scanner: "owasp-cve-lite", vuln_id: "CVE-2026-5", status: "accepted", data: { waiver_reason: "Dev-only", source: "docs" } })] : [],
    }));
  });

  it("counts only vulnerabilities in the Trivy tab and lists misconfigurations on their own tab", async () => {
    mocks.findings.mockImplementation(async (p: any) => {
      if (p.scanner !== "trivy") return { total: 0, items: [] };
      return p.kind === "misconfiguration"
        ? { total: 2, items: [f({ id: 7, kind: "misconfiguration", vuln_id: "AVD-KSV-0001", title: "Root file system is not read-only" })] }
        : { total: 3987, items: [f()] };
    });
    const w = await mountIt();
    expect(mocks.findings).toHaveBeenCalledWith(expect.objectContaining({ scanner: "trivy", kind: "vulnerability" }));
    expect(w.text()).toContain("Trivy (3987)");
    expect(w.text()).toContain("Misconfigurations (2)");
  });

  it("leads with remediation timelines, not severity counts, and lists what is due soonest", async () => {
    const w = await mountIt();
    expect(w.text()).toContain("Fix by risk, not by count");
    expect(w.find('[data-test="band-3d_forensic"]').text()).toContain("3 days + forensic triage");
    expect(w.find('[data-test="band-3d_forensic"]').text()).toContain("1 past due");
    expect(w.find('[data-test="band-unassessed"]').exists()).toBe(false); // nothing unassessed, so the card is hidden
    expect(w.find('[data-test="urgent"]').text()).toContain("public · in KEV · automatable · total control");
    expect(w.find('[data-test="coverage"]').text()).toContain("1 image(s) declared public");
  });

  it("shows each image's declared exposure and saves a change with a reason", async () => {
    mocks.setExposure.mockResolvedValue({});
    const w = await mountIt();
    expect(w.get('[data-test="image-registry/app:1"]').text()).toContain("Public");
    expect(w.get('[data-test="image-registry/app:1"]').text()).toContain("behind the ingress");
    expect(w.get('[data-test="image-registry/db:2"]').text()).toContain("Internal");
    await w.get('[data-test="toggle-registry/db:2"]').trigger("click");
    await flushPromises();
    const box = document.body.querySelector('[data-test="exposure-dialog"]') as HTMLElement;
    expect(box.textContent).toContain("Mark registry/db:2 public");
    const save = box.querySelector('[data-test="exposure-save"]') as HTMLButtonElement;
    expect(save.disabled || save.classList.contains("disabled")).toBe(true); // a reason is required
    const input = box.querySelector("textarea") as HTMLTextAreaElement;
    input.value = "published by the ingress";
    input.dispatchEvent(new Event("input"));
    await flushPromises();
    (box.querySelector('[data-test="exposure-save"]') as HTMLButtonElement).click();
    await flushPromises();
    expect(mocks.setExposure).toHaveBeenCalledWith("registry/db:2", "public", "published by the ingress", "microk8s");
    expect(mocks.securityOverview.mock.calls.length).toBeGreaterThan(1); // the timelines are reloaded
  });

  it("shows the Trivy results for the cluster chosen in the link", async () => {
    const w = await mountIt();
    expect(w.text()).toContain("Security");
    expect(w.text()).toContain("CVE-2026-1");
    expect(mocks.findings).toHaveBeenCalledWith(expect.objectContaining({ scanner: "trivy", cluster: "microk8s" }));
    // the cluster filter also narrows the risk tiers to that cluster
    expect(mocks.securityOverview).toHaveBeenCalledWith({ cluster: "microk8s" });
  });

  it("offers Trivy and OWASP CVE Lite as separate tabs, and shows waived OWASP findings as waived", async () => {
    const w = await mountIt();
    const tabs = w.findAll(".q-tab").map((t) => t.text());
    expect(tabs.some((t) => t.startsWith("Trivy"))).toBe(true);
    expect(tabs.some((t) => t.startsWith("OWASP CVE Lite"))).toBe(true);
    await w.findAll(".q-tab").find((t) => t.text().startsWith("OWASP"))!.trigger("click");
    await flushPromises();
    expect(w.text()).toContain("CVE-2026-5");
    expect(w.text()).toContain("Waived");
    expect(w.text()).toContain("Dev-only");
    expect(mocks.findings).toHaveBeenCalledWith(expect.objectContaining({ scanner: "owasp-cve-lite", status: "accepted" }));
  });

  it("says when the list is cut short instead of silently truncating", async () => {
    mocks.findings.mockImplementation(async (p: any) => ({ total: p.scanner === "trivy" ? 900 : 0, items: p.scanner === "trivy" ? [f()] : [] }));
    const w = await mountIt();
    expect(w.get('[data-test="truncated"]').text()).toContain("Showing the first 1 of 900");
  });
});
