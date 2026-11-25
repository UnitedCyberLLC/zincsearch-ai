# Flux monitoring plan

Four of the nine signals can be monitored now with what the cluster already has. Three need a new component or an API server change and go on the backlog. Two are already done or partly done.

Flux holds a cluster-admin binding (`cluster-reconciler-flux-system`, CIS 5.1.1), so the monitoring question is whether Flux applies only what we signed, and whether anything changes Flux. Speed and queue depth matter less.

**Audience:** the platform owner and whoever runs the cluster. **Purpose:** decide what to build now and what to schedule. **Non-goals:** a full Flux hardening plan; the CIS work is BL-001 in `BACKLOG.md`.

## Summary

| # | Signal | Status | Where it lands |
|---|---|---|---|
| 1 | Signature verification failures | Quick win | Loki log alert, plus a log panel on the dashboard |
| 2 | Unplanned change of the pinned digest or applied revision | Backlog | BL-002 and BL-003 |
| 3 | Suspended reconciliation | Backlog | BL-002 |
| 4 | Failing or stalled objects | Quick win (per controller); per object on the backlog | Prometheus alerts; BL-002 for per-object |
| 5 | API 403 and 5xx from the controllers | Quick win | Prometheus alerts |
| 6 | Controller identity and integrity | Quick win (controllers up); restarts and image change on the backlog | Prometheus alert; BL-002 |
| 7 | Changes to Flux RBAC and `flux-system` objects | Backlog | BL-003 |
| 8 | Registry health and writes | Quick win (log-based) | Loki log alert |
| 9 | Duration, queues, workers, resources | Done | `Flux Controllers` dashboard, ADR-047 |

## What exists today

Each line was checked on 2026-11-25.

- Prometheus scrapes both controllers (job `flux`, ADR-047). The metrics `controller_runtime_reconcile_errors_total`, `controller_runtime_terminal_reconcile_errors_total`, `rest_client_requests_total` and `up` carry the `service` label.
- `dockprom-ai/prometheus/alert.rules` has 47 rules in groups such as `availability` and `platform_health`; none mention Flux.
- Flux pod logs reach Loki through Alloy with `namespace="flux-system"` (both `manager` and `registry` containers). A query returned the registry's `manifest unknown` 404 and a kustomize-controller request failure from the Calico upgrade.
- The API server has no audit flags: `/var/snap/microk8s/current/args/kube-apiserver` contains no `--audit-*` argument. CIS 3.2.1 and 3.2.2 are open for the same reason.
- The cluster has no kube-state-metrics. Flux v2.10 no longer exports `gotk_reconcile_condition` or `gotk_suspend_status`, so per-object readiness needs kube-state-metrics with the Flux custom-resource-state config.

## Quick wins

Each is reversible and needs no new component.

### Q1: Prometheus alerts for signals 4, 5 and 6

Add a `flux` group to `alert.rules`:

| Alert | Expression idea | For |
|---|---|---|
| `FluxControllerDown` | `up{job="flux"} == 0` | 2m |
| `FluxTerminalError` | `increase(controller_runtime_terminal_reconcile_errors_total{job="flux"}[10m]) > 0` | 0m |
| `FluxReconcileErrors` | `sum by (controller)(increase(controller_runtime_reconcile_errors_total{job="flux"}[10m])) > 3` | 10m |
| `FluxApiForbidden` | `sum by (service)(rate(rest_client_requests_total{job="flux",code="403"}[5m])) > 0` | 5m |
| `FluxApiServerErrors` | `sum by (service)(rate(rest_client_requests_total{job="flux",code=~"5..|429"}[5m])) > 0.05` | 10m |

**Test before enabling:** `promtool check rules` and a `promtool test rules` file with synthetic series for each alert (fires and does not fire). **Rollback:** remove the group and reload Prometheus.

### Q2: Verification failures from logs (signal 1)

A signature failure is a log line and a Kubernetes event, not a metric. Add a Loki query for `{namespace="flux-system", container="manager"} |~ "(?i)verif|signature|cosign"` at error level, as a dashboard log panel and a Grafana-managed alert.

**Test:** in a throwaway namespace, create an `OCIRepository` that points at an artifact signed with a different key, confirm the log line and the alert, then delete the namespace. The exact log wording is not yet confirmed, so the rule's regex is set from that test. **Rollback:** delete the alert and the namespace.

### Q3: Registry signal from logs (signal 8)

`manifest-registry` stores its data in an `emptyDir`, so a restart empties it and the next fetch fails (seen on 2026-11-25: `manifest unknown`, HTTP 404). Alert on registry error lines and on the registry container starting (a "listening" line after a quiet period). This is a partial answer to push monitoring; unexpected pushes need the audit log or registry metrics.

**Test:** restart the registry in a maintenance window and confirm the alert, then run `scripts/flux_publish.sh`.

### Q4: Controller image check (signal 6, partial)

Compare the running controller images with the expected ones (`ghcr.io/fluxcd/source-controller:v1.10.2` and `kustomize-controller:v1.10.2`) in `scripts/drift_check.py` or a small check next to it, and report a mismatch as drift. This covers a swapped controller image without kube-state-metrics, but only when someone runs it.

## Backlog

### BL-002: kube-state-metrics with the Flux custom-resource-state config (signals 2, 3, 4, 6)

It restores per-object Ready, Suspended and applied-revision metrics (`gotk_resource_info`) and adds pod restarts and image digests. New workload with read access across the cluster: needs an image scan, an inventory entry in `ai-bom/inventory.yaml`, a Pod Security `baseline` compliant spec and an ADR. Effort: about one day. Risk: low to the cluster, medium for the review.

### BL-003: API server audit policy and log shipping (signals 2 and 7)

A minimal audit policy at `Metadata` level for `flux-system` writes, RBAC objects and Secrets (no request bodies), written to a file Alloy ships to Loki. It also closes CIS 3.2.1 and 3.2.2. It changes the API server arguments and restarts it (`snap restart microk8s.daemon-kubelite`): about a minute of API disruption on the single node, plus disk growth that needs a rotation limit. Do it in a maintenance window with the args file backed up.

### BL-004: Registry persistence and metrics (signal 8)

Move the registry off an `emptyDir` or enable its Prometheus endpoint to get push counts. Low priority; Q3 covers the visible failure.

## Order

1. Q1, then Q2 (the highest security value for the least change).
2. Q3 and Q4.
3. BL-002, then BL-003 (the audit policy needs a window).
4. BL-004 only if Q3 proves insufficient.

## Open decisions

- Where Q1 and Q2 alerts go: the existing Alertmanager route or Mattermost (owner decides).
- Whether `kube-state-metrics` is acceptable as a new cluster component (owner decides before BL-002).
