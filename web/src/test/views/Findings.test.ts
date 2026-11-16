import { flushPromises, mount, RouterLinkStub } from "@vue/test-utils";
import { createRouter, createMemoryHistory } from "vue-router";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar();

vi.mock("../../services/core", () => ({
  core: { status: vi.fn(), findingsSummary: vi.fn(), findings: vi.fn() },
  classify: () => "other",
}));

import { core } from "../../services/core";
import Findings from "../../views/Findings.vue";

const mocks = core as unknown as Record<string, ReturnType<typeof vi.fn>>;
const f = (over = {}) => ({ id: 1, fingerprint: "fp1", scanner: "trivy", kind: "vulnerability", target: "registry/app:1", component: "libssl3", version: "3.0.1", vuln_id: "CVE-2026-1", severity: "high", fixed_version: "3.0.2", title: "t", status: "open", cluster: "microk8s", data: {}, last_seen: "2026-11-13T00:00:00Z", ...over });
const summary = { open_by_severity: {}, open_by_scanner: {}, signatures: { verified: 0, total: 0 }, fixable: 0, trivy: {
  clusters: [{ cluster: "microk8s", critical: 1, high: 2, medium: 3, low: 4, info: 0, fixable: 2, accepted: 1, total: 10 }, { cluster: "edge", critical: 0, high: 0, medium: 1, low: 0, info: 0, fixable: 0, accepted: 0, total: 1 }],
  totals: { critical: 1, high: 2, medium: 4, low: 4, info: 0, fixable: 2, accepted: 1, total: 11 }, last_scan: "2026-11-13T22:00:00+00:00" } };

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

  it("shows the Trivy results for the cluster chosen in the link, with the by-severity panel", async () => {
    const w = await mountIt();
    expect(w.text()).toContain("Vulnerabilities (Trivy)");
    expect(w.text()).toContain("CVE-2026-1");
    expect(mocks.findings).toHaveBeenCalledWith(expect.objectContaining({ scanner: "trivy", cluster: "microk8s" }));
    // the cluster filter also narrows the panel to that cluster
    expect(w.find('[data-test="cluster-microk8s"]').exists()).toBe(true);
    expect(w.find('[data-test="cluster-edge"]').exists()).toBe(false);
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
