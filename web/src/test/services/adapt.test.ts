import { describe, expect, it } from "vitest";
import { actionText, ageText, alertId, approvalId, evidenceFor, statusToApi, toAlert, toApproval, toFindings, toSboms, toSignatures } from "../../services/adapt";
import { classify } from "../../services/core";
import type { ApiAlert, ApiApproval, ApiFinding } from "../../services/core";

const alert = (over: Partial<ApiAlert> = {}): ApiAlert => ({
  id: 412, title: "Pod shop/checkout: OOMKilled", severity: "critical", status: "open", source: "k8sgpt", namespace: "shop", workload: "Deployment/checkout",
  summary: "memory", evidence: [{ key: "k8s-logs/abc123" }, { key: "k8s-logs/def456" }], threat: [{ framework: "ATLAS", id: "AML.T0051", name: "LLM Prompt Injection" }, { framework: "ATT&CK", id: "T1496", name: "Resource Hijacking" }],
  count: 14, first_seen: "2026-10-14T10:00:00Z", last_seen: "2026-10-14T11:00:00Z", ...over,
});

describe("alerts", () => {
  it("become the shape the Alerts screen renders", () => {
    const a = toAlert(alert());
    expect(a.id).toBe("ALT-0412");
    expect(a.apiId).toBe(412);
    expect(a.rule).toBe("Pod shop/checkout: OOMKilled");
    expect(a.source).toBe("K8sGPT");
    expect(a.status).toBe("new");
    expect(a.attack).toEqual(["T1496"]);
    expect(a.atlas).toEqual(["AML.T0051"]);
    expect(a.evidence.map((e) => e.key)).toEqual(["E1", "E2"]);
    expect(a.evidence[0]).toEqual({ key: "E1", index: "k8s-logs", query: "_id:abc123", events: 1 });
  });

  it("map statuses both ways", () => {
    expect(toAlert(alert({ status: "acknowledged" })).status).toBe("acknowledged");
    expect(toAlert(alert({ status: "resolved" })).status).toBe("closed");
    expect(toAlert(alert({ status: "suppressed" })).status).toBe("closed");
    expect(statusToApi("new")).toBe("open");
    expect(statusToApi("acknowledged")).toBe("acknowledged");
    expect(statusToApi("closed")).toBe("resolved");
  });

  it("cope with missing optional fields", () => {
    const a = toAlert(alert({ namespace: null, workload: null, summary: null, threat: [], evidence: [{}] }));
    expect(a.namespace).toBe("—");
    expect(a.workload).toBe("—");
    expect(a.summary).toBe("");
    expect(a.attack).toBeUndefined();
    expect(a.evidence).toEqual([]);
  });

  it("show a pending proposal from the detail response", () => {
    const a = toAlert(alert({ approvals: [{ id: 3, status: "rejected", level: 2, action: { type: "restart_pod", namespace: "shop", pod: "x" }, created_at: "" }, { id: 4, status: "pending", level: 2, action: { type: "scale_deployment", namespace: "shop", deployment: "cart", replicas: 3 }, created_at: "" }] }));
    expect(a.proposal).toBe("Scale deployment shop/cart to 3");
  });

  it("keep hostile text as plain strings for the template to escape", () => {
    const a = toAlert(alert({ title: "<img src=x onerror=alert(1)>", summary: "<script>x</script>" }));
    expect(a.rule).toBe("<img src=x onerror=alert(1)>");
    expect(typeof a.summary).toBe("string");
  });
});

describe("evidence keys", () => {
  it("split into index and document", () => {
    expect(evidenceFor("security-findings/xyz", 4)).toEqual({ key: "E5", index: "security-findings", query: "_id:xyz", events: 1 });
    expect(evidenceFor("nodash", 0).index).toBe("");
  });
});

const finding = (over: Partial<ApiFinding> = {}): ApiFinding => ({
  id: 1, scanner: "trivy", fingerprint: "fp-1", cluster: null, kind: "vulnerability", target: "img:1", component: "libssl3", version: "3.0.13", vuln_id: "CVE-2099-1", severity: "high", fixed_version: "3.0.15", title: "t", status: "open", data: {}, last_seen: "2026-10-14T10:00:00Z", ...over,
});

describe("findings", () => {
  it("merge the same vulnerability reported by two scanners", () => {
    const rows = toFindings([finding(), finding({ id: 2, scanner: "grype" }), finding({ id: 3, vuln_id: "CVE-2099-2" })]);
    expect(rows).toHaveLength(2);
    expect(rows[0].scanners).toEqual(["Trivy", "Grype"]);
    expect(rows[0].fixed).toBe("3.0.15");
  });

  it("show a dash where nothing is known", () => {
    const [r] = toFindings([finding({ fixed_version: null, component: null, version: null })]);
    expect([r.fixed, r.pkg, r.installed]).toEqual(["—", "—", "—"]);
  });

  it("leave out signatures and SBOM records", () => {
    expect(toFindings([finding({ kind: "sbom" }), finding({ kind: "signature", scanner: "cosign" })])).toEqual([]);
  });

  it("derive the signature table", () => {
    const rows = toSignatures([finding({ scanner: "cosign", kind: "signature", target: "registry/web:1.8.2@sha256:abc", data: { verified: false } }), finding({ scanner: "cosign", kind: "signature", target: "registry/web:1.8.1@sha256:def", data: { verified: true } }), finding()]);
    expect(rows).toEqual([
      { image: "registry/web:1.8.2", digest: "sha256:abc", verified: false, identity: "—", namespace: "—" },
      { image: "registry/web:1.8.1", digest: "sha256:def", verified: true, identity: "—", namespace: "—" },
    ]);
  });

  it("derive the SBOM table", () => {
    const [r] = toSboms([finding({ scanner: "cyclonedx", kind: "sbom", target: "img:1", data: { spec_version: "1.7", components: 412, with_license: 395 } })]);
    expect(r).toMatchObject({ image: "img:1", format: "CycloneDX 1.7", components: 412, licenses: 395 });
  });
});

const approval = (over: Partial<ApiApproval> = {}): ApiApproval => ({
  id: 31, alert_id: 412, level: 2, action: { type: "restart_pod", namespace: "shop", pod: "checkout-1" }, diff: "- a\n+ b", blast_radius: "1 pod", rationale: "crash loop", created_by: "agent:assistant",
  created_by_user: "alice", status: "pending", decided_by: null, decided_at: null, decision_reason: null, created_at: "2026-10-14T10:00:00Z", expires_at: "2026-10-15T10:00:00Z", ...over,
});

describe("approvals", () => {
  it("become the shape the Approvals screen renders", () => {
    const a = toApproval(approval());
    expect(a).toMatchObject({ id: "APR-0031", apiId: 31, action: "Restart pod shop/checkout-1", alert: "ALT-0412", level: "L2", scope: "1 pod", state: "pending", diff: "- a\n+ b", createdByUser: "alice", rationale: "crash loop" });
  });

  it("fold execution outcomes into approved and keep the detail", () => {
    expect(toApproval(approval({ status: "executed" })).state).toBe("approved");
    expect(toApproval(approval({ status: "failed" }))).toMatchObject({ state: "approved", detail: "failed" });
    expect(toApproval(approval({ status: "rejected", decided_by: "session:bob" })).decidedBy).toBe("session:bob");
    expect(toApproval(approval({ alert_id: null })).alert).toBe("");
  });
});

describe("small helpers", () => {
  it("format ids and actions", () => {
    expect(alertId(7)).toBe("ALT-0007");
    expect(approvalId(12345)).toBe("APR-12345");
    expect(actionText({ type: "scale_deployment", namespace: "a", deployment: "b", replicas: 2 })).toBe("Scale deployment a/b to 2");
    expect(actionText(null)).toBe("");
  });

  it("give a coarse age", () => {
    expect(ageText(10)).toBe("10 s");
    expect(ageText(600)).toBe("10 min");
    expect(ageText(3 * 3600)).toBe("3 h");
    expect(ageText(4 * 86400)).toBe("4 d");
  });

  it("classify failures by what the screen should say", () => {
    expect(classify({ response: { status: 503 } })).toBe("unavailable");
    expect(classify({ response: { status: 502 } })).toBe("unavailable");
    expect(classify({ message: "Network Error" })).toBe("unavailable");
    expect(classify({ response: { status: 403 } })).toBe("denied");
    expect(classify({ response: { status: 500 } })).toBe("other");
    expect(classify(undefined)).toBe("other");
  });
});
