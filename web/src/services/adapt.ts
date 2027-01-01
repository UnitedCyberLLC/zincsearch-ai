import type { Alert, Approval, Finding, Severity } from "../types/ks";
import type { ApiAction, ApiAlert, ApiApproval, ApiFinding } from "./core";

export const pad = (n: number, width = 4) => String(n).padStart(width, "0");
export const alertId = (id: number) => `ALT-${pad(id)}`;
export const approvalId = (id: number) => `APR-${pad(id)}`;
export const apiNumber = (label: string): number => Number(label.replace(/^\D+/, "")) || 0;

const SOURCE_LABEL: Record<string, string> = {
  k8sgpt: "k8sgpt (retired)",
  radar: "Radar",
  agent: "Agent",
  cosign: "cosign",
  trivy: "Trivy",
  grype: "Grype",
  cyclonedx: "CycloneDX",
};
export const sourceLabel = (s: string) => SOURCE_LABEL[s] || s;

const STATUS_FROM_API: Record<ApiAlert["status"], Alert["status"]> = {
  open: "new",
  acknowledged: "acknowledged",
  resolved: "closed",
  suppressed: "closed",
};
export const statusToApi = (s: Alert["status"]): ApiAlert["status"] =>
  s === "new" ? "open" : s === "closed" ? "resolved" : "acknowledged";

export const actionText = (a: ApiAction | undefined | null): string => {
  if (!a) return "";
  if (a.type === "restart_pod") return `Restart pod ${a.namespace}/${a.pod}`;
  if (a.type === "scale_deployment") return `Scale deployment ${a.namespace}/${a.deployment} to ${a.replicas}`;
  return "";
};

// "k8s-logs/abc123" -> the index and a query that finds exactly that document.
export const evidenceFor = (key: string, i: number) => {
  const slash = key.indexOf("/");
  const index = slash > 0 ? key.slice(0, slash) : "";
  const doc = slash > 0 ? key.slice(slash + 1) : key;
  return { key: `E${i + 1}`, index, query: `_id:${doc}`, events: 1 };
};

export function toAlert(a: ApiAlert): Alert {
  const threats = a.threat || [];
  const attack = threats.filter((t) => t.framework === "ATT&CK").map((t) => t.id);
  const atlas = threats.filter((t) => t.framework === "ATLAS").map((t) => t.id);
  const pending = (a.approvals || []).find((x) => x.status === "pending");
  return {
    id: alertId(a.id),
    apiId: a.id,
    rule: a.title,
    severity: a.severity as Severity,
    namespace: a.namespace || "—",
    workload: a.workload || "—",
    source: sourceLabel(a.source) as Alert["source"],
    count: a.count,
    firstSeen: a.first_seen,
    lastSeen: a.last_seen,
    status: STATUS_FROM_API[a.status] || "new",
    attack: attack.length ? attack : undefined,
    atlas: atlas.length ? atlas : undefined,
    summary: a.summary || "",
    evidence: (a.evidence || []).filter((e) => e.key).map((e, i) => evidenceFor(e.key as string, i)),
    proposal: pending ? actionText(pending.action) : undefined,
  };
}

// The same vulnerability reported by Trivy and Grype becomes one row listing both scanners.
export function toFindings(items: ApiFinding[]): Finding[] {
  const rows = new Map<string, Finding>();
  for (const f of items) {
    if (f.kind !== "vulnerability" && f.kind !== "misconfiguration") continue;
    const id = f.vuln_id || f.title || String(f.id);
    const key = [id, f.target, f.component, f.version].join("\u0000");
    const label = sourceLabel(f.scanner);
    const have = rows.get(key);
    if (have) {
      if (!have.scanners.includes(label)) have.scanners.push(label);
      continue;
    }
    rows.set(key, {
      id,
      image: f.target,
      pkg: f.component || "—",
      installed: f.version || "—",
      fixed: f.fixed_version || "—",
      severity: f.severity as Severity,
      scanners: [label],
      namespace: "—",
    });
  }
  return [...rows.values()];
}

const digestOf = (target: string) => {
  const at = target.indexOf("@");
  return at > 0 ? target.slice(at + 1) : "—";
};

export function toSignatures(items: ApiFinding[]) {
  return items
    .filter((f) => f.scanner === "cosign")
    .map((f) => ({
      image: f.target.split("@")[0],
      digest: digestOf(f.target),
      verified: f.data?.verified === true,
      identity: "—",
      namespace: "—",
    }));
}

export function toSboms(items: ApiFinding[]) {
  return items
    .filter((f) => f.kind === "sbom")
    .map((f) => ({
      image: f.target,
      format: `CycloneDX ${f.data?.spec_version ?? ""}`.trim(),
      components: Number(f.data?.components ?? 0),
      licenses: Number(f.data?.with_license ?? 0),
      generated: f.last_seen,
    }));
}

const STATE_FROM_API: Record<ApiApproval["status"], Approval["state"]> = {
  pending: "pending",
  approved: "approved",
  executed: "approved",
  rejected: "rejected",
  expired: "expired",
  failed: "approved",
};

export function toApproval(a: ApiApproval): Approval {
  return {
    id: approvalId(a.id),
    apiId: a.id,
    action: actionText(a.action),
    alert: a.alert_id ? alertId(a.alert_id) : "",
    level: `L${a.level}` as Approval["level"],
    scope: a.blast_radius,
    reversible: true, // restart_pod and scale_deployment are the only actions, and both can be undone
    requested: a.created_at,
    state: STATE_FROM_API[a.status] || "pending",
    decidedBy: a.decided_by || undefined,
    decidedAt: a.decided_at || undefined,
    diff: a.diff,
    createdByUser: a.created_by_user,
    rationale: a.rationale,
    detail: a.status === "failed" || a.status === "executed" ? a.status : undefined,
  };
}

// "2 min", "3 h", "4 d": a coarse age for a delta line.
export const ageText = (seconds: number): string => {
  if (seconds < 90) return `${Math.max(1, Math.round(seconds))} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h`;
  return `${Math.round(seconds / 86400)} d`;
};
