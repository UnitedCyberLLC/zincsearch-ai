// View-model types shared by the screens. The adapters in services/adapt.ts build them from API data.

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Evidence {
  key: string;
  index: string;
  query: string;
  events: number;
}

export interface Alert {
  id: string; // "ALT-0412"
  apiId: number;
  rule: string;
  severity: Severity;
  namespace: string;
  workload: string;
  source: string;
  count: number;
  firstSeen: string;
  lastSeen: string;
  status: "new" | "acknowledged" | "escalated" | "closed";
  attack?: string[];
  atlas?: string[];
  summary: string;
  evidence: Evidence[];
  proposal?: string;
}

export interface Finding {
  id: string;
  image: string;
  pkg: string;
  installed: string;
  fixed: string;
  severity: Severity;
  scanners: string[];
  namespace: string;
}

export interface Approval {
  id: string; // "APR-0031"
  apiId: number;
  action: string;
  alert: string;
  level: "L2" | "L3";
  scope: string;
  reversible: boolean;
  requested: string;
  state: "pending" | "approved" | "rejected" | "expired";
  decidedBy?: string;
  decidedAt?: string;
  diff: string;
  createdByUser: string | null;
  rationale: string;
  detail?: string;
}

export const timeOf = (iso: string) => (iso ? new Date(iso).toISOString().slice(11, 16) : "—");
