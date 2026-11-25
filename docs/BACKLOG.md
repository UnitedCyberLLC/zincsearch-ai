# Backlog

Work that is agreed but not scheduled. Each item says what is known, what is untested and how to undo it.

## BL-001: Correct the CIS misconfiguration findings on MicroK8s

| | |
|---|---|
| **Status** | Step 1 done 2026-11-25 (ADR-054); steps 2 to 4 not started |
| **Added** | 2026-11-25 |
| **Owner** | Platform owner |
| **Source** | Fresh Trivy `k8s-cis-1.23` scan (`cis.json`); the dashboard still shows the older 2026-11-15 rows |

### Why

The Overview counts 8 high CIS findings under `cis:cluster`. They have no fix version, but most can be fixed by changing cluster configuration, so the no-fix risk-acceptance policy does not apply to them. A review against CKS found one more, 4.2.2, rated critical, which the dashboard does not show yet.

### Findings and proposed order

| Step | Control | Change | Risk | Tested |
|---|---|---|---|---|
| 1 | 5.2.x (admission) | Label `cert-manager`, `default`, `flux-system`, `radar` and `zincsearch` with `pod-security.kubernetes.io/enforce=baseline` and `warn=restricted`. | Low | Server-side dry-run on 2026-11-25: no existing pod violates `baseline` in these namespaces. |
| 2 | 5.2.6, 5.2.7, 5.2.8, 5.7.2, 5.7.3 | Per workload (`keep-*`, `mattermost*`, `mlflow-server`, `rag-system`, `zincsearch`, `coredns`, `ollama-rag`): set `allowPrivilegeEscalation: false`, seccomp `RuntimeDefault`, drop capabilities (NET_RAW). | Low to medium | Not tested. One workload per rollout, check readiness and logs. |
| 3 | 4.2.2 (critical) | Add `--authorization-mode=Webhook` to `/var/snap/microk8s/current/args/kubelet`, restart `snap restart microk8s.daemon-kubelite`. The kubelet has no authorization mode, so it defaults to AlwaysAllow. | Medium: about one minute of API disruption on the single node; `kubectl logs` and `exec` fail if apiserver-to-kubelet authorization is wrong. | Not testable without changing the node. Do it in a maintenance window. |
| 4 | 5.1.2, 5.1.3 | Narrow the `radar` ClusterRole; leave upstream and built-in roles. | Medium | Not tested. |

### Not to change

These need the privilege and are recorded as a documented exception for the owner to decide, not as a risk acceptance for a missing patch:

- 5.2.2, 5.2.5 and 5.2.12: `calico-node`, `csi-node-driver`, `tigera-operator`, the ROCm daemonsets, NFD, fluent-bit and hostpath-provisioner (CNI, GPU, logging, storage).
- 5.2.13: Traefik HostPort.
- 5.1.1: `cluster-admin`, `microk8s-admin` and Flux's `cluster-reconciler-flux-system` binding.
- `restricted` enforcement would break 11 namespaces (dry-run 2026-11-25), so it waits for step 2.

### Before starting

1. Back up the object or file each step changes (`kubectl get … -o yaml`, the kubelet args file).
2. Write an ADR and update `ai-bom/inventory.yaml` if an image changes.
3. Roll back step 1 with `kubectl label ns <name> pod-security.kubernetes.io/enforce-`.

### Related, not part of this item

- 5 `trivy-secret` rows stay open on the old Keep digests (`e6a1a75e…`, `5cb81b2e…`). `scripts/retire-stale-images.sh` retires vulnerability rows only. Resolving them needs the retire endpoint extended or an owner decision. The same detections exist on the current Keep digests and need someone to read them.

## Flux monitoring (plan: `FLUX_MONITORING_PLAN.md`)

The plan owns the detail; these entries only schedule it.

| ID | Item | Status | Needs |
|---|---|---|---|
| BL-002 | kube-state-metrics with the Flux custom-resource-state config | Backlog | Owner approval of a new cluster component; image scan, inventory entry, ADR |
| BL-003 | API server audit policy and log shipping to Loki (also closes CIS 3.2.1 and 3.2.2) | Backlog | A maintenance window; API server restart; backed-up args file |
| BL-004 | Registry persistence or metrics | Backlog, low priority | Only if the log-based registry alert proves insufficient |

Quick wins Q1 to Q4 in the plan are not backlog items: they are ready to build.

## BL-005: Narrow the Keep service account's cluster role

| | |
|---|---|
| **Status** | Done 2026-11-25 (ADR-054) |
| **Added** | 2026-11-25 |
| **Owner** | Platform owner |
| **Source** | `kubectl auth can-i --as=system:serviceaccount:keep:keep` on 2026-11-25 |

`keep-cluster-role` (Helm chart) is bound cluster-wide to `keep/keep`. It grants `create`, `update`, `patch` and `delete` on pods, `pods/exec`, `pods/eviction`, deployments, statefulsets and daemonsets, and the `secret-manager-role` grants Secrets access in `keep`. Keep runs images with open Python and Node findings, so a compromise reaches the whole cluster. This is related to CIS 5.1.1 and 5.1.2 in BL-001.

Proposed change: remove the `keep-cluster-rolebinding` and rely on `keep-kubernetes-readonly` (already applied, get and list only). **Risk:** Keep workflows that restart or delete workloads stop working; none are provisioned today. **Test:** apply in the `keep` namespace first with `kubectl auth can-i` checks, then confirm the providers still list pods. **Rollback:** re-create the binding from `~/backups/keep-integrations-2026-11-25/` (the role itself is unchanged).
