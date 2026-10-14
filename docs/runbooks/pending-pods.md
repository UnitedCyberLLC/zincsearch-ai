# Pod stuck in Pending (unschedulable)

The pod exists but is never placed on a node. Events show `FailedScheduling`, for example `0/1 nodes are available: 1 Insufficient memory`.

## Diagnose
1. `kubectl -n <ns> describe pod <pod>`: read the `FailedScheduling` message; it lists why each node was rejected.
2. `kubectl describe node <node>`: compare `Allocatable` with `Allocated resources`.
3. `kubectl get pvc -n <ns>`: a pod waiting on an unbound PersistentVolumeClaim stays Pending (`waiting for a volume to be created`).

## Likely causes
- `Insufficient cpu` or `Insufficient memory`: the pod's requests are larger than what is free on any node. On a single-node cluster this is the common case.
- Node taints with no matching toleration; node selectors or affinity that match no node.
- An unbound PVC: no default StorageClass, or the storage addon is not enabled (MicroK8s: `microk8s enable hostpath-storage`).
- A ResourceQuota or LimitRange in the namespace rejecting the pod.
- The node is `NotReady` or cordoned.

## Fix
- Lower the pod's resource requests to real usage, or free capacity by scaling something else down.
- Add the toleration or fix the selector; check `kubectl get nodes --show-labels`.
- Enable or fix the storage class and let the PVC bind.
- `kubectl uncordon <node>` if it was cordoned.

## Escalate
On a single node with all capacity used, this needs more hardware or a smaller footprint, not a configuration change.
