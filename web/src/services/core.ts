import http from "./http";

// Thin typed wrappers over the core API (/api/v1, proxied and authenticated by the server).
// The shapes mirror what the Python service returns; adapt.ts turns them into what the screens render.

export interface ApiAlert {
  id: number;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  status: "open" | "acknowledged" | "resolved" | "suppressed";
  source: string;
  namespace: string | null;
  workload: string | null;
  summary: string | null;
  evidence: { key?: string }[];
  threat: { framework: string; id: string; name: string }[];
  count: number;
  first_seen: string;
  last_seen: string;
  fingerprint?: string;
  approvals?: { id: number; status: string; level: number; action: ApiAction; created_at: string }[];
}

export type ApiAction =
  | { type: "restart_pod"; namespace: string; pod: string }
  | { type: "scale_deployment"; namespace: string; deployment: string; replicas: number };

export interface ApiFinding {
  id: number;
  scanner: "trivy" | "grype" | "cyclonedx" | "cosign" | "k8sgpt" | "radar" | "owasp-cve-lite" | "drift";
  fingerprint: string;
  cluster: string | null;
  kind: string;
  target: string;
  component: string | null;
  version: string | null;
  vuln_id: string | null;
  severity: ApiAlert["severity"];
  fixed_version: string | null;
  title: string | null;
  status: string;
  data: Record<string, unknown>;
  last_seen: string;
  first_seen?: string;
  risk?: ApiRisk; // vulnerabilities only: the CISA BOD 26-04 Table 1 verdict
}

// CISA BOD 26-04 Table 1: exposure, KEV, automation and technical impact decide the remediation timeline.
export type RiskBand = "3d_forensic" | "3d" | "14d" | "60d" | "upgrade" | "unassessed";
export interface ApiRisk {
  band: RiskBand;
  days: number | null;
  forensic: boolean;
  due: string | null;
  overdue: boolean;
  exposed: boolean;
  kev: boolean | null;
  automatable: "yes" | "no" | null;
  technical_impact: "partial" | "total" | null;
  assumed: string[];
}
export interface ApiImageExposure {
  target: string;
  findings: number;
  exposure: "public" | "internal";
  scope: "cluster" | "all" | null;
  reason: string;
  set_by: string | null;
  set_at: string | null;
}

export interface ApiSecurityOverview {
  cluster: string;
  total: number;
  bands: { band: RiskBand; findings: number; cves: number; overdue: number; fixable: number }[];
  urgent: { id: number; vuln_id: string | null; target: string; component: string | null; version: string | null; fixed_version: string | null; risk: ApiRisk }[];
  public_targets: string[];
  images: ApiImageExposure[];
  enrichment: { last_fetched: string | null; cves_known: number; in_kev: number };
}

export interface ApiApproval {
  id: number;
  alert_id: number | null;
  level: number;
  action: ApiAction;
  diff: string;
  blast_radius: string;
  rationale: string;
  created_by: string;
  created_by_user: string | null;
  status: "pending" | "approved" | "rejected" | "expired" | "executed" | "failed";
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  created_at: string;
  expires_at: string;
}

export interface ApiOverview {
  window: { hours: number; start: string; end: string };
  alerts_open: Record<string, number>;
  alerts_open_total: number;
  pending_approvals: number;
  oldest_pending: string | null;
  findings: {
    open_by_severity: Record<string, number>;
    open_by_scanner: Record<string, number>;
    signatures: { verified: number; total: number };
    fixable: number;
    trivy: ApiTrivySummary;
  };
  supply: { signed: number; signed_total: number; sbom_components: number; last_scan: string | null };
  timeline: { buckets: string[]; series: Record<string, number[]> };
  namespaces: { name: string; alerts_open: number; alerts_in_window: number }[];
  briefing: null | {
    generated_at: string;
    model: string;
    window_start: string;
    window_end: string;
    severity?: string;
    sentences: { text: string; alert_id: number | null; key: string; kind?: "security" | "radar" | "logs" }[];
  };
  demo_data: boolean;
}

export interface ApiTrivyCluster {
  cluster: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  /** Critical and high findings that have a fixed version: the ones to act on first. */
  fixable: number;
  /** Distinct critical and high CVEs (the same CVE in 30 images is 30 findings but one CVE), how many of them have a fix, and the images they affect. */
  cves?: number;
  fixable_cves?: number;
  /** Findings (critical and high) with a fix that waits on an upstream release or on application packages; checked again after 30 days. */
  deferred?: number;
  deferred_cves?: number;
  images?: number;
  /** When this cluster's newest Trivy report arrived. */
  last_scan?: string | null;
  /** Findings covered by an approved risk acceptance (or waived in the repo). Not in the severity counts. */
  accepted: number;
  total: number;
  /** Totals only: running images with no Trivy findings on record. */
  unscanned?: number;
}

export interface ApiTrivySummary {
  clusters: ApiTrivyCluster[];
  totals: Omit<ApiTrivyCluster, "cluster">;
  last_scan: string | null;
}

export type GovernanceKind = "risk_acceptance" | "tool_upgrade";
export type GovernanceStatus = "pending" | "approved" | "rejected" | "expired" | "revoked";

export interface ApiGovernanceRequest {
  id: number;
  kind: GovernanceKind;
  subject: string;
  payload: Record<string, any>;
  reason: string;
  requested_by: string;
  requested_by_user: string | null;
  status: GovernanceStatus;
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  request_expires_at: string;
  valid_until: string | null;
  created_at: string;
}

export type ToolStatus = "current" | "update" | "major_upgrade" | "unknown" | "no_upstream";

export interface ApiTool {
  id: string;
  name: string;
  group: "scanner" | "collection" | "tooling" | "alerting" | "gitops";
  installed: string | null;
  installed_source: "report" | "reported" | "detected" | null;
  latest: string | null;
  latest_url: string | null;
  latest_published: string | null;
  checked_at: string | null;
  check_error: string | null;
  status: ToolStatus;
  /** Id of a pending upgrade request, when one exists. */
  upgrade_request: number | null;
}

export interface ApiCoreStatus {
  autonomy: string;
  l3_execute: boolean;
  cluster_reachable: boolean;
  demo_data: boolean;
  alerts: number;
  findings: number;
  ollama: { reachable: boolean; models_ready: string[]; models_missing: string[] };
  ask_models?: string[];
  ask_default?: string;
}

export interface ApiServerStatus {
  status: "ok" | "degraded" | "critical";
  reasons: string[];
  version: string;
  uptime_seconds: number;
  indexes: number;
  ingest: {
    state: "never" | "ok" | "stale";
    age_seconds?: number;
    accepted_since_start: number;
    /** Accepted writes per bucket, oldest first, counted from the server start. */
    series?: number[];
    series_bucket_seconds?: number;
  };
  core: { configured: boolean; state: string };
}

export interface ApiToken {
  id: string;
  name: string;
  user_id: string;
  scope: "read" | "approve" | "ingest";
  created_at: string;
  expires_at: string;
  last_used_at?: string;
}

export interface ChannelStats {
  configured: boolean;
  host?: string | null;
  sent: number;
  pending: number;
  failed: number;
  last_sent_at: string | null;
  last_error: string | null;
}

export interface ApiVulnTrendPoint { date: string; critical: number; high: number; medium: number; low: number; info: number; total: number }
export interface ApiVulnTrend {
  cluster: string;
  days: number;
  points: ApiVulnTrendPoint[];
  current: Record<"critical" | "high" | "medium" | "low" | "total", number>;
  change: Record<"critical" | "high" | "medium" | "low" | "total", number>;
}
export interface ApiSecurityTrendPoint { date: string; soon: number; d60: number; upgrade: number; unassessed: number; overdue: number }
export interface ApiSecurityTrend {
  cluster: string;
  days: number;
  points: ApiSecurityTrendPoint[];
  current: Record<"soon" | "d60" | "upgrade" | "unassessed" | "overdue", number>;
  change: Record<"soon" | "d60" | "upgrade" | "unassessed" | "overdue", number>;
}
export interface ApiUpdateNote { current: string; latest: string; risk: "high" | "medium" | "low"; summary: string; risk_summary: string; url: string; checked: string }
export interface ApiInventoryImage {
  target: string; cluster: string; critical: number | null; high: number | null; medium: number | null; low: number | null;
  fixable: number | null; accepted: number | null; packages: number | null; last_scan: string | null; signed: boolean | null; sbom: boolean;
  repository: string; tag: string | null; os: string | null; namespaces: string[]; resources: string[]; components: string[];
  note: ApiUpdateNote | null;
}
export interface ApiInventory { items: ApiInventoryImage[]; totals: { images: number; clusters: number; signed: number; with_sbom: number } }

export interface ApiIntegrations {
  min_severity: string;
  rate_per_minute?: number;
  channels: Record<"mattermost" | "keep" | "slack" | "webhook" | "pagerduty" | "email", ChannelStats>;
  scanners?: Record<string, number>;
  /** The cluster the scanner counts are scoped to. */
  cluster?: string;
}

export type ChannelKind = keyof ApiIntegrations["channels"];

export interface ApiNotification {
  id: number;
  alert_id: number | null;
  channel: "mattermost" | "keep";
  event: string;
  status: "pending" | "sent" | "failed";
  attempts: number;
  last_error: string | null;
  created_at: string;
  sent_at: string | null;
}

export interface ApiModelUse { kind: string; model: string; calls: number; ok: number; invalid: number; errors: number; timeouts?: number; fallbacks?: number; p50_ms: number; p95_ms: number; redactions: number; last_at: string }
export interface ApiMcpTool { server: string; tool: string; calls: number; ok: number; rejected: number; errors: number; p50_ms: number; callers: number; last_at: string }
export interface ApiAgentWrite { actor: string; action: string; n: number; last_at: string }
export interface ApiRecentEvent { at: string; source: "model" | "mcp" | "audit"; what: string; actor: string; outcome: string; latency_ms: number | null }
export interface ApiAgentObservability {
  hours: number;
  summary: { model_calls: number; model_ok: number; mcp_calls: number; mcp_ok: number; mcp_tools_used: number; agents_online: number; agents_stale?: number; radar_open?: number };
  models: ApiModelUse[];
  tools: ApiMcpTool[];
  writes: ApiAgentWrite[];
  agents: { name: string; kind: string; version: string | null; node: string | null; pods: number; lines_total: number; errors_total: number; last_seen: string }[];
  recent: ApiRecentEvent[];
  radar?: { open_by_severity: Record<string, number>; last_seen: string | null };
}

export interface ApiAgent {
  name: string;
  kind: string;
  version: string | null;
  node: string | null;
  cluster: string | null;
  pods: number;
  lines_total: number;
  errors_total: number;
  started_at: string;
  last_seen: string;
}

export type UpdateState = "up_to_date" | "update_available" | "update_required" | "security_update_required" | "unknown_version";

export interface ReleaseInfo {
  version: string;
  date: string;
  title: string;
  notes: string[];
  security?: { severity: string; cves: string[]; summary?: string };
}

export interface ApiAbout {
  version: { version: string; build: string; commit_hash: string; branch: string; build_date: string; go_version: string; os: string; arch: string };
  frequency_options: ("daily" | "monthly")[];
  update?: {
    state: UpdateState;
    current: string;
    latest: string;
    minimum_supported: string;
    newer: ReleaseInfo[];
    security: { required: boolean; severity?: string; cves: string[]; versions: string[]; summary?: string };
    source: "embedded" | "remote";
    feed_configured: boolean;
    verified: boolean;
    checked_at?: string;
    next_check_at?: string;
    error?: string;
    frequency: "daily" | "monthly";
    releases: ReleaseInfo[];
  };
}

export interface Answer {
  answer: { text: string; evidence: string[]; runbooks: string[]; steps?: string[]; commands?: string[] };
  model: string;
  proposals: number[];
  notes?: string[];
  distro?: string | null;
  sources?: { slug: string; url: string; title: string; license: string | null; distro: string }[];
  logs?: { key: string; ts: string; ns: string; pod: string; level: string; msg: string }[];
}

export type Distro = "auto" | "kubernetes" | "microk8s" | "kind" | "minikube" | "docker-desktop" | "k3s";
export interface ChatTurn {
  role: "user" | "assistant";
  text: string;
}

const get = async <T>(path: string, params?: Record<string, unknown>): Promise<T> =>
  (await http().get(path, { params })).data as T;
const post = async <T>(path: string, body?: unknown): Promise<T> =>
  (await http().post(path, body)).data as T;
const put = async <T>(path: string, body?: unknown): Promise<T> =>
  (await http().put(path, body)).data as T;

export interface AlertSummaryReply {
  stats: { total: number; by_severity: Record<string, number>; new_24h: number; namespaces: number };
  summary: {
    headline: string;
    severity: ApiAlert["severity"];
    overview: string;
    issues: { alert_id: number; statement: string; runbooks: string[] }[];
    next_steps: string[];
    commands: string[];
  } | null;
  alerts_shown: number;
  model: string | null;
  error: string | null;
}

export const core = {
  serverStatus: () => get<ApiServerStatus>("/api/status"),
  about: () => get<ApiAbout>("/api/about"),
  setUpdateFrequency: async (frequency: "daily" | "monthly") => (await http().put("/api/about/updates", { frequency })).data as ApiAbout,
  checkUpdates: () => post<ApiAbout>("/api/about/updates/check"),
  status: () => get<ApiCoreStatus>("/api/v1/status"),
  overview: (hours: number) => get<ApiOverview>("/api/v1/overview", { hours }),
  alerts: (params: Record<string, unknown> = {}) =>
    get<{ total: number; items: ApiAlert[] }>("/api/v1/alerts", { limit: 200, ...params }),
  alert: (id: number) => get<ApiAlert>(`/api/v1/alerts/${id}`),
  alertSummary: () => post<AlertSummaryReply>("/api/v1/alerts/summary"),
  setAlertStatus: (id: number, status: ApiAlert["status"]) => post<ApiAlert>(`/api/v1/alerts/${id}/status`, { status }),
  findings: (params: Record<string, unknown> = {}) =>
    get<{ total: number; items: ApiFinding[] }>("/api/v1/findings", { limit: 500, ...params }),
  securityOverview: (params: Record<string, unknown> = {}) => get<ApiSecurityOverview>("/api/v1/security/overview", params),
  setExposure: (target: string, exposure: "public" | "internal", reason: string, cluster?: string) =>
    put<{ target: string; cluster: string; exposure: string }>("/api/v1/security/exposure", { target, exposure, reason, cluster }),
  securityTrend: (days = 30, params: Record<string, unknown> = {}) => get<ApiSecurityTrend>("/api/v1/security/trend", { days, ...params }),
  vulnTrend: (days = 30) => get<ApiVulnTrend>("/api/v1/findings/trend", { days }),
  inventory: () => get<ApiInventory>("/api/v1/inventory"),
  retireImage: (body: { target: string; reason: string; cluster?: string }) => post<{ target: string; retired: number }>("/api/v1/inventory/retire", body),
  findingsSummary: () => get<ApiOverview["findings"]>("/api/v1/findings/summary"),
  governance: (params: Record<string, unknown> = {}) => get<{ items: ApiGovernanceRequest[]; max_days: number; allow_self_approval?: boolean }>("/api/v1/governance", { limit: 200, ...params }),
  requestBulkRiskAcceptance: (body: { reason: string; days: number; cluster?: string; components?: string[]; fix_unusable_reason?: string }) =>
    post<{ created: number; findings: number; skipped_groups: number; ids: number[] }>("/api/v1/risk-acceptances/bulk", body),
  requestRiskAcceptance: (body: { fingerprint: string; reason: string; days: number; fix_unusable_reason?: string }) =>
    post<ApiGovernanceRequest>("/api/v1/risk-acceptances", body),
  approveGovernance: (id: number, reason: string) => post<ApiGovernanceRequest>(`/api/v1/governance/${id}/approve`, { reason }),
  rejectGovernance: (id: number, reason: string) => post<ApiGovernanceRequest>(`/api/v1/governance/${id}/reject`, { reason }),
  revokeGovernance: (id: number, reason: string) => post<ApiGovernanceRequest>(`/api/v1/governance/${id}/revoke`, { reason }),
  tools: () => get<{ tools: ApiTool[] }>("/api/v1/tools"),
  checkTools: () => post<{ tools: ApiTool[] }>("/api/v1/tools/check"),
  requestToolUpgrade: (tool: string, reason: string) => post<ApiGovernanceRequest>(`/api/v1/tools/${encodeURIComponent(tool)}/upgrade-request`, { reason }),
  approvals: (params: Record<string, unknown> = {}) => get<ApiApproval[]>("/api/v1/approvals", { limit: 200, ...params }),
  approve: (id: number, reason: string) => post<ApiApproval>(`/api/v1/approvals/${id}/approve`, { reason }),
  reject: (id: number, reason: string) => post<ApiApproval>(`/api/v1/approvals/${id}/reject`, { reason }),
  ask: (question: string, history: ChatTurn[] = [], distro: Distro = "auto", model?: string) =>
    post<Answer>("/api/v1/ask", { question, history, distro, ...(model ? { model } : {}) }),
  integrations: () => get<ApiIntegrations>("/api/v1/integrations"),
  testIntegration: (kind: ChannelKind) => post<{ sent: boolean }>(`/api/v1/integrations/${kind}/test`),
  notifications: () => get<ApiNotification[]>("/api/v1/notifications", { limit: 20 }),
  agents: () => get<ApiAgent[]>("/api/v1/agents"),
  agentObservability: (hours: number) => get<ApiAgentObservability>("/api/v1/observability/agents", { hours }),
  tokens: () => get<ApiToken[]>("/api/tokens"),
  createToken: (name: string, scope: string, ttlHours: number) =>
    post<{ token: string; info: ApiToken }>("/api/tokens", { name, scope, ttl_hours: ttlHours }),
  revokeToken: async (id: string) => (await http().delete(`/api/tokens/${id}`)).data,
};

// Why a call failed, in terms the screens act on.
export type LoadError = "unavailable" | "denied" | "other";
export const classify = (e: any): LoadError => {
  const s = e?.response?.status;
  if (s === 502 || s === 503 || (!s && e?.message === "Network Error")) return "unavailable";
  if (s === 403) return "denied";
  return "other";
};
