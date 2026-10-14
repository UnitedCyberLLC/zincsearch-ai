# Service has no endpoints

Requests to a Service fail with connection refused or time out. `kubectl get endpoints <service>` shows `<none>`.

## Diagnose
1. `kubectl -n <ns> get svc <service> -o yaml`: note `spec.selector` and the target port.
2. `kubectl -n <ns> get pods --show-labels`: does any pod carry exactly those labels? A selector that matches nothing gives an empty endpoint list.
3. `kubectl -n <ns> get pods`: matching pods that are not `Ready` are excluded from endpoints (see the readiness runbook).
4. `kubectl -n <ns> get endpointslices -l kubernetes.io/service-name=<service>`.

## Likely causes
- The selector and the pod labels differ (a typo, or labels changed in a new release).
- All matching pods are failing their readiness probe.
- The Service `targetPort` does not match the port the container listens on.
- The Deployment has zero replicas or its pods are Pending.

## Fix
- Make the selector match the pod template labels (labels in `spec.selector.matchLabels` and `spec.template.metadata.labels` must agree, and the Service selector must be a subset).
- Fix readiness, or the replica count.
- Correct `targetPort`, then check `kubectl get endpoints` again.

## Escalate
If endpoints exist but traffic still fails, look at NetworkPolicies and kube-proxy or CNI health.
