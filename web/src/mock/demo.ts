// Synthetic demo data for the views whose backend APIs don't exist yet
// (alerts, AI briefing, supply-chain findings, approvals). Every screen that
// renders this data shows a "Synthetic data" label. Replace with API calls as
// the agent and findings services land (see DECISIONS.md ADR-004/006/011).

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITIES: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

export interface Evidence {
  key: string;
  index: string;
  query: string;
  events: number;
}

export interface Alert {
  id: string;
  rule: string;
  severity: Severity;
  namespace: string;
  workload: string;
  source: "Falco" | "Kubernetes" | "Trivy" | "Grype" | "cosign" | "K8sGPT" | "Agent";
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

export const cluster = {
  name: "homelab-01",
  distro: "MicroK8s 1.34",
  nodes: 1,
  namespaces: 14,
  pods: 63,
  model: "qwen3:4b",
};

export const alerts: Alert[] = [
  {
    id: "ALT-0412",
    rule: "Container OOMKilled repeatedly",
    severity: "critical",
    namespace: "shop",
    workload: "deploy/checkout-api",
    source: "Kubernetes",
    count: 14,
    firstSeen: "2026-10-13T19:42:07Z",
    lastSeen: "2026-10-13T20:58:31Z",
    status: "new",
    summary:
      "checkout-api has been OOMKilled 14 times since 19:42. p95 working-set memory is 301 MiB against a 256 MiB limit, and the restarts began two minutes after the 19:40 rollout of image 2.4.0.",
    evidence: [
      { key: "E1", index: "k8s-events", query: 'reason:OOMKilled AND involvedObject.name:checkout-api*', events: 14 },
      { key: "E2", index: "k8s-logs", query: 'kubernetes.namespace_name:shop AND log:"rollout"', events: 3 },
    ],
    proposal: "Raise memory limit for deploy/checkout-api from 256 MiB to 384 MiB",
  },
  {
    id: "ALT-0411",
    rule: "Terminal shell in container",
    severity: "critical",
    namespace: "ai",
    workload: "pod/ollama-0",
    source: "Falco",
    count: 1,
    firstSeen: "2026-10-13T20:51:12Z",
    lastSeen: "2026-10-13T20:51:12Z",
    status: "new",
    attack: ["T1609"],
    summary:
      "An interactive /bin/sh was spawned in ollama-0 at 20:51 by a kubectl exec session. No CI job or runbook step matches the session.",
    evidence: [
      { key: "E1", index: "security-falco", query: 'rule:"Terminal shell in container" AND k8s.pod.name:ollama-0', events: 1 },
      { key: "E2", index: "k8s-audit", query: 'verb:create AND objectRef.subresource:exec', events: 1 },
    ],
    proposal: "Restart pod/ollama-0 from the last signed image digest",
  },
  {
    id: "ALT-0409",
    rule: "Unsigned image admitted",
    severity: "high",
    namespace: "web",
    workload: "deploy/web",
    source: "cosign",
    count: 2,
    firstSeen: "2026-10-13T20:03:44Z",
    lastSeen: "2026-10-13T20:03:46Z",
    status: "acknowledged",
    summary:
      "web:1.8.2 was admitted even though cosign verification failed: no signature matched the keyless identity policy. The previous tag 1.8.1 is signed.",
    evidence: [
      { key: "E1", index: "security-supplychain", query: 'tool:cosign AND result:fail AND image:*web\\:1.8.2', events: 2 },
    ],
  },
  {
    id: "ALT-0407",
    rule: "High-severity vulnerabilities in running image",
    severity: "high",
    namespace: "logging",
    workload: "ds/fluent-bit",
    source: "Trivy",
    count: 2,
    firstSeen: "2026-10-13T18:20:00Z",
    lastSeen: "2026-10-13T20:20:00Z",
    status: "new",
    summary:
      "fluent-bit 3.2.0 carries 2 high-severity findings that Trivy and Grype both report. Both are fixed in 3.2.4.",
    evidence: [
      { key: "E1", index: "security-supplychain", query: 'image:*fluent-bit\\:3.2.0 AND severity:HIGH', events: 4 },
    ],
  },
  {
    id: "ALT-0406",
    rule: "Readiness probe failing",
    severity: "medium",
    namespace: "data",
    workload: "sts/postgres",
    source: "K8sGPT",
    count: 6,
    firstSeen: "2026-10-13T17:55:10Z",
    lastSeen: "2026-10-13T18:31:02Z",
    status: "closed",
    summary:
      "postgres readiness failed 6 times during the 17:55 vacuum window and recovered without intervention.",
    evidence: [
      { key: "E1", index: "k8s-events", query: 'reason:Unhealthy AND involvedObject.name:postgres-0', events: 6 },
    ],
  },
  {
    id: "ALT-0405",
    rule: "Prompt-injection pattern in log line",
    severity: "low",
    namespace: "ai",
    workload: "deploy/log-summarizer",
    source: "Agent",
    count: 3,
    firstSeen: "2026-10-13T17:08:19Z",
    lastSeen: "2026-10-13T17:09:02Z",
    status: "closed",
    atlas: ["AML.T0051"],
    summary:
      "Three log lines contained instructions aimed at the summarizer. They were redacted before the model call; no tool was invoked.",
    evidence: [
      { key: "E1", index: "ai-telemetry", query: 'ai.guard.verdict:redacted AND ai.guard.rule:prompt_injection', events: 3 },
    ],
  },
  {
    id: "ALT-0403",
    rule: "Image pulled from unapproved registry",
    severity: "medium",
    namespace: "monitoring",
    workload: "deploy/node-exporter",
    source: "Kubernetes",
    count: 1,
    firstSeen: "2026-10-13T16:12:40Z",
    lastSeen: "2026-10-13T16:12:40Z",
    status: "acknowledged",
    summary: "node-exporter was pulled from docker.io instead of the mirrored registry.",
    evidence: [
      { key: "E1", index: "k8s-events", query: 'reason:Pulled AND message:*docker.io*', events: 1 },
    ],
  },
];

export const briefing = {
  generatedAt: "2026-10-13T21:04:00Z",
  window: "15:00–21:00",
  events: 38412,
  sentences: [
    { text: "checkout-api has been OOMKilled 14 times since 19:42; memory use exceeds its 256 MiB limit.", alert: "ALT-0412", key: "E1" },
    { text: "An interactive shell was opened in ollama-0 at 20:51 with no matching deploy job.", alert: "ALT-0411", key: "E1" },
    { text: "web:1.8.2 was admitted unsigned; the previous tag is signed.", alert: "ALT-0409", key: "E1" },
    { text: "Everything else in the window is within its usual range.", alert: "", key: "Baseline", query: "NOT kubernetes.namespace_name:(shop OR ai OR web) AND level:(error OR warn)" },
  ],
};

// Alerts per 30-minute bucket by severity, 15:00–21:00.
export const histogram = {
  buckets: ["15:00", "15:30", "16:00", "16:30", "17:00", "17:30", "18:00", "18:30", "19:00", "19:30", "20:00", "20:30"],
  series: {
    critical: [0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 5, 4],
    high: [0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 1],
    medium: [0, 0, 1, 0, 0, 4, 2, 0, 0, 0, 0, 0],
    low: [0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0],
    info: [4, 3, 5, 4, 6, 5, 4, 5, 4, 6, 5, 4],
  } as Record<Severity, number[]>,
};

export const kpis = [
  { id: "alerts", label: "Open alerts", value: "5", delta: "+3 since 19:30", trend: [1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 5, 5], tone: "critical" },
  { id: "events", label: "Events / s", value: "1,284", delta: "normal range", trend: [1180, 1210, 1190, 1240, 1220, 1260, 1230, 1250, 1270, 1810, 1420, 1284], tone: "info" },
  { id: "approvals", label: "Awaiting approval", value: "2", delta: "oldest 13 min", trend: [0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2], tone: "action" },
  { id: "signed", label: "Signed images", value: "58 / 63", delta: "1 newly unsigned", trend: [59, 59, 59, 59, 59, 59, 59, 59, 59, 59, 58, 58], tone: "high" },
  { id: "vulns", label: "Critical · high CVEs", value: "2 · 11", delta: "Trivy + Grype", trend: [13, 13, 13, 13, 13, 13, 11, 11, 13, 13, 13, 13], tone: "info" },
];

export const namespaces = [
  { name: "shop", alerts: 14, events: 9120, pods: 7, change: "+812%" },
  { name: "ai", alerts: 4, events: 3410, pods: 3, change: "+4%" },
  { name: "web", alerts: 2, events: 6020, pods: 12, change: "−2%" },
  { name: "logging", alerts: 2, events: 4980, pods: 4, change: "+1%" },
  { name: "data", alerts: 6, events: 2210, pods: 5, change: "−6%" },
];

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

export const findings: Finding[] = [
  { id: "CVE-2026-0001 (synthetic)", image: "fluent/fluent-bit:3.2.0", pkg: "libssl3", installed: "3.0.13", fixed: "3.0.15", severity: "high", scanners: ["Trivy", "Grype"], namespace: "logging" },
  { id: "CVE-2026-0002 (synthetic)", image: "fluent/fluent-bit:3.2.0", pkg: "libyaml", installed: "0.2.5", fixed: "0.2.6", severity: "high", scanners: ["Trivy", "Grype"], namespace: "logging" },
  { id: "CVE-2026-0003 (synthetic)", image: "acme/web:1.8.2", pkg: "express", installed: "4.19.1", fixed: "4.21.2", severity: "critical", scanners: ["Grype"], namespace: "web" },
  { id: "CVE-2026-0004 (synthetic)", image: "acme/checkout-api:2.4.0", pkg: "golang.org/x/net", installed: "0.30.0", fixed: "0.33.0", severity: "critical", scanners: ["Trivy", "Grype"], namespace: "shop" },
  { id: "CVE-2026-0005 (synthetic)", image: "ollama/ollama:0.12.3", pkg: "zlib", installed: "1.3", fixed: "1.3.1", severity: "medium", scanners: ["Trivy"], namespace: "ai" },
  { id: "CVE-2026-0006 (synthetic)", image: "postgres:18", pkg: "krb5", installed: "1.21.2", fixed: "—", severity: "low", scanners: ["Grype"], namespace: "data" },
];

export const signatures = [
  { image: "acme/web:1.8.2", digest: "sha256:4f1c…9a2e", verified: false, identity: "—", namespace: "web" },
  { image: "acme/web:1.8.1", digest: "sha256:77ab…01cd", verified: true, identity: "ci@acme.dev", namespace: "web" },
  { image: "acme/checkout-api:2.4.0", digest: "sha256:c03e…5b17", verified: true, identity: "ci@acme.dev", namespace: "shop" },
  { image: "ollama/ollama:0.12.3", digest: "sha256:a9d0…7e44", verified: true, identity: "release@ollama", namespace: "ai" },
  { image: "fluent/fluent-bit:3.2.0", digest: "sha256:1be2…c8f0", verified: true, identity: "fluent-bit release", namespace: "logging" },
];

export const sbom = [
  { image: "acme/checkout-api:2.4.0", format: "CycloneDX 1.6", components: 412, licenses: 18, generated: "2026-10-13T19:38:00Z" },
  { image: "acme/web:1.8.2", format: "CycloneDX 1.6", components: 1288, licenses: 31, generated: "2026-10-13T19:59:00Z" },
  { image: "fluent/fluent-bit:3.2.0", format: "CycloneDX 1.6", components: 196, licenses: 12, generated: "2026-10-12T02:00:00Z" },
  { image: "ollama/ollama:0.12.3", format: "CycloneDX 1.6", components: 534, licenses: 22, generated: "2026-10-12T02:00:00Z" },
];

export interface Approval {
  id: string;
  action: string;
  alert: string;
  level: "L3";
  scope: string;
  reversible: boolean;
  requested: string;
  state: "pending" | "approved" | "rejected" | "expired";
  decidedBy?: string;
  decidedAt?: string;
  diff: string;
}

export const approvals: Approval[] = [
  {
    id: "APR-0031",
    action: "Raise memory limit for deploy/checkout-api to 384 MiB",
    alert: "ALT-0412",
    level: "L3",
    scope: "1 deployment · namespace shop",
    reversible: true,
    requested: "2026-10-13T20:51:40Z",
    state: "pending",
    diff: "resources.limits.memory: 256Mi → 384Mi\nresources.requests.memory: 192Mi → 256Mi",
  },
  {
    id: "APR-0030",
    action: "Restart pod/ollama-0 from signed digest sha256:a9d0…7e44",
    alert: "ALT-0411",
    level: "L3",
    scope: "1 pod · namespace ai",
    reversible: true,
    requested: "2026-10-13T20:53:02Z",
    state: "pending",
    diff: "delete pod ollama-0 (StatefulSet recreates)\nimage pinned: ollama/ollama@sha256:a9d0…7e44",
  },
  {
    id: "APR-0029",
    action: "Scale deploy/web to 0 replicas",
    alert: "ALT-0409",
    level: "L3",
    scope: "1 deployment · namespace web",
    reversible: true,
    requested: "2026-10-13T20:05:10Z",
    state: "rejected",
    decidedBy: "admin",
    decidedAt: "2026-10-13T20:14:22Z",
    diff: "replicas: 3 → 0",
  },
  {
    id: "APR-0027",
    action: "Roll back deploy/postgres readiness probe timeout",
    alert: "ALT-0406",
    level: "L3",
    scope: "1 statefulset · namespace data",
    reversible: true,
    requested: "2026-10-13T18:02:00Z",
    state: "expired",
    diff: "readinessProbe.timeoutSeconds: 1 → 5",
  },
];

export const timeOf = (iso: string) =>
  new Date(iso).toISOString().slice(11, 16);
