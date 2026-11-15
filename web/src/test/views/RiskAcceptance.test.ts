import { flushPromises, mount, RouterLinkStub } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "../../locales";
import store from "../../store";
import { Notify, Dialog } from "quasar";
import { installQuasar } from "../helpers/install-quasar-plugin";

installQuasar({ plugins: { Notify, Dialog } });

vi.mock("../../services/core", () => ({
  core: {
    status: vi.fn(),
    governance: vi.fn(),
    findings: vi.fn(),
    requestRiskAcceptance: vi.fn(),
    requestBulkRiskAcceptance: vi.fn(),
    approveGovernance: vi.fn(),
    rejectGovernance: vi.fn(),
    revokeGovernance: vi.fn(),
  },
  classify: () => "other",
}));

import { core } from "../../services/core";
import RiskAcceptance from "../../views/RiskAcceptance.vue";

const mocks = core as unknown as Record<string, ReturnType<typeof vi.fn>>;

const finding = (over = {}) => ({ id: 1, fingerprint: "fp-aaaa1111", scanner: "trivy", kind: "vulnerability", target: "registry/app:1", component: "libssl3", version: "3.0.1", vuln_id: "CVE-2026-1", severity: "high", fixed_version: null, cluster: "microk8s", status: "open", data: {}, ...over });
const request = (over = {}) => ({
  id: 5, kind: "risk_acceptance", subject: "fp-bbbb2222", status: "pending", requested_by: "session:alice", requested_by_user: "alice", reason: "Not reachable from the network", decided_by: null, decision_reason: null,
  valid_until: null, created_at: "2026-11-13T10:00:00Z", payload: { days: 30, has_fix: false, fix_unusable_reason: null, finding: { severity: "critical", vuln_id: "CVE-2026-2", target: "registry/db:2", component: "pg", version: "17", cluster: "microk8s", fixed_version: null } }, ...over,
});

const load = (gov: unknown[], nonPatchable: unknown[] = [], waived: unknown[] = []) => {
  mocks.governance.mockResolvedValue({ items: gov, max_days: 90 });
  mocks.findings.mockImplementation(async (p: any) => ({ total: 0, items: p.scanner === "owasp-cve-lite" ? waived : nonPatchable }));
};

const mountIt = async () => {
  const w = mount(RiskAcceptance, { attachTo: document.body, global: { plugins: [i18n, store], stubs: { "q-page": false, "router-link": RouterLinkStub } } });
  await flushPromises();
  return w;
};

describe("Risk acceptance", () => {
  beforeEach(() => {
    Object.values(mocks).forEach((m) => m.mockReset());
    mocks.status.mockResolvedValue({ cluster_name: "microk8s" });
    store.state.user._id = "bob";
  });

  it("requests acceptance for every unpatchable finding in one step and shows a grouped request", async () => {
    load([request({ id: 8, subject: "group:microk8s:libssl3", payload: { days: 30, has_fix: false, fix_unusable_reason: null, fingerprints: ["a", "b"],
      group: { cluster: "microk8s", component: "libssl3", count: 2, images: ["i1", "i2"] }, finding: { severity: "high", vuln_id: "CVE-2026-9", target: "i1", component: "libssl3", version: "3", cluster: "microk8s", fixed_version: null } } })]);
    mocks.requestBulkRiskAcceptance.mockResolvedValue({ created: 197, findings: 3176, skipped_groups: 0, ids: [] });
    const w = await mountIt();
    expect(w.get('[data-test="group-8"]').text()).toContain("2 findings in libssl3 (microk8s) across 2 images");
    await w.get('[data-test="bulk-open"]').trigger("click");
    const dlg = () => document.body.querySelector('[data-test="bulk-submit"]') as HTMLButtonElement;
    expect(dlg().classList.contains("disabled")).toBe(true); // a reason is required
    const reason = document.body.querySelector('[data-test="bulk-reason"]') as HTMLTextAreaElement;
    reason.value = "No fixed release exists for these packages";
    reason.dispatchEvent(new Event("input"));
    await flushPromises();
    dlg().click();
    await flushPromises();
    expect(mocks.requestBulkRiskAcceptance).toHaveBeenCalledWith({ reason: "No fixed release exists for these packages", days: 30 });
    w.unmount();
    document.body.innerHTML = "";
  });

  it("shows a pending request with what is being accepted and for how long", async () => {
    load([request()]);
    const w = await mountIt();
    const card = w.get('[data-test="pending-5"]');
    expect(card.text()).toContain("CVE-2026-2");
    expect(card.text()).toContain("registry/db:2");
    expect(card.text()).toContain("Not reachable from the network");
    expect(card.text()).toContain("accepted for 30 days");
  });

  it("does not offer approve or reject to the person who made the request", async () => {
    load([request()]);
    store.state.user._id = "alice";
    const w = await mountIt();
    const card = w.get('[data-test="pending-5"]');
    const approve = card.findAll("button").find((b) => b.text() === "Approve")!;
    expect(approve.classes()).toContain("disabled");
    expect(card.text()).toContain("someone else must decide");
  });

  it("lets someone else approve, with a reason", async () => {
    load([request()]);
    mocks.approveGovernance.mockResolvedValue({});
    const w = await mountIt();
    await w.get('[data-test="pending-5"]').findAll("button").find((b) => b.text() === "Approve")!.trigger("click");
    await flushPromises();
    const dialog = document.body.querySelector(".q-dialog") as HTMLElement;
    const input = dialog.querySelector("input") as HTMLInputElement;
    input.value = "reviewed with the owner"; input.dispatchEvent(new Event("input"));
    await flushPromises();
    (Array.from(dialog.querySelectorAll("button")).find((b) => b.textContent?.includes("Approve")) as HTMLElement).click();
    await flushPromises();
    expect(mocks.approveGovernance).toHaveBeenCalledWith(5, "reviewed with the owner");
  });

  it("lists findings with no fix as candidates, but not ones that already have a request", async () => {
    load([request({ subject: "fp-covered", status: "approved", valid_until: "2026-12-01T00:00:00Z", decided_by: "session:bob" })], [finding(), finding({ id: 2, fingerprint: "fp-covered", vuln_id: "CVE-2026-9" })]);
    const w = await mountIt();
    expect(w.text()).toContain("Findings with no fix (1)");
    expect(w.text()).toContain("CVE-2026-1");
    expect(w.text()).not.toContain("CVE-2026-9");
    expect(mocks.findings).toHaveBeenCalledWith(expect.objectContaining({ scanner: "trivy", fixable: false }));
  });

  it("requests an acceptance for the capped number of days and needs a real reason", async () => {
    load([], [finding()]);
    mocks.requestRiskAcceptance.mockResolvedValue({});
    const w = await mountIt();
    await w.findAll("button").find((b) => b.text() === "Request acceptance")!.trigger("click");
    await flushPromises();
    const dialog = document.body.querySelector(".ks-risk__dialog") as HTMLElement;
    const submit = () => dialog.querySelector('[data-test="submit"]') as HTMLElement;
    const set = (sel: string, v: string) => { const i = dialog.querySelector(sel) as HTMLInputElement; i.value = v; i.dispatchEvent(new Event("input")); };
    expect(submit().classList.contains("disabled")).toBe(true);
    set('[data-test="reason"]', "too short");
    await flushPromises();
    expect(submit().classList.contains("disabled")).toBe(true);
    set('[data-test="reason"]', "No fixed release exists and it is not exposed");
    set('[data-test="days"]', "91"); // over the maximum
    await flushPromises();
    expect(submit().classList.contains("disabled")).toBe(true);
    set('[data-test="days"]', "60");
    await flushPromises();
    submit().click();
    await flushPromises();
    expect(mocks.requestRiskAcceptance).toHaveBeenCalledWith({ fingerprint: "fp-aaaa1111", reason: "No fixed release exists and it is not exposed", days: 60 });
  });

  it("shows active acceptances with their end date, and waivers written in the repository", async () => {
    load([request({ id: 8, subject: "fp-x", status: "approved", valid_until: "2027-01-05T00:00:00Z", decided_by: "session:bob", reason: "No fixed release" })], [],
      [finding({ id: 3, scanner: "owasp-cve-lite", vuln_id: "CVE-2026-7", status: "accepted", data: { waiver_reason: "Dev-only build tool", source: "docs-site" } })]);
    const w = await mountIt();
    expect(w.text()).toContain("Active acceptances (1)");
    expect(w.text()).toContain("2027-01-05");
    expect(w.findAll("button").some((b) => b.text() === "Revoke")).toBe(true);
    expect(w.text()).toContain("Waived in the repository (1)");
    expect(w.text()).toContain("Dev-only build tool");
  });
});
