# ServiceAccount bound to cluster-admin

A security analyzer (k8sgpt `Security/ServiceAccount`, or Trivy's Kubernetes checks) reports that a ServiceAccount has `cluster-admin` through a ClusterRoleBinding. Any pod using that account can read every Secret and change anything in the cluster.

## Diagnose
1. `kubectl get clusterrolebinding -o wide | grep cluster-admin` and `kubectl describe clusterrolebinding <name>`: which subjects does it grant?
2. `kubectl auth can-i --list --as=system:serviceaccount:<ns>:<name>` shows what the account can do.
3. Which pods use it? `kubectl get pods -A -o jsonpath='{range .items[?(@.spec.serviceAccountName=="<name>")]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'`.
4. Does the workload really need cluster-wide rights? Many do not need any API access at all.

## Likely causes
- A quick fix during setup that was never removed.
- An installer or Helm chart that grants broad rights by default.
- The default ServiceAccount of a namespace was bound by mistake.

## Fix
- If the workload does not call the Kubernetes API, set `automountServiceAccountToken: false` and remove the binding.
- Otherwise create a Role with only the verbs and resources it needs, bind it in that namespace, and delete the cluster-admin binding.
- Never bind rights to the `default` ServiceAccount; use a dedicated account per workload.
- Re-run the analyzer to confirm the finding disappears.

## Escalate
If a pod running with these rights is internet-facing or runs untrusted code, treat it as a possible compromise: rotate secrets it could read.
