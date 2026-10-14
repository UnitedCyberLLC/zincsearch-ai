# Node NotReady

`kubectl get nodes` shows `NotReady`. Pods on the node stop being managed; after the eviction timeout they are rescheduled elsewhere (on a single-node cluster, everything is down).

## Diagnose
1. `kubectl describe node <node>`: read `Conditions` (`Ready`, `MemoryPressure`, `DiskPressure`, `PIDPressure`, `NetworkUnavailable`) and the Events.
2. On the node: `systemctl status kubelet` (MicroK8s: `microk8s status`, `journalctl -u snap.microk8s.daemon-kubelite -n 200`).
3. `df -h` and `free -m` on the node: a full disk or no free memory is the usual cause.
4. `dmesg | tail` for OOM kills and filesystem errors.

## Likely causes
- `DiskPressure`: images, container logs or the metadata store filled the disk.
- `MemoryPressure`: pods without limits exhausted node memory.
- The kubelet or the container runtime stopped or cannot reach the API server.
- Certificate expiry or a clock jump; a network change (the node's IP changed).

## Fix
- Free disk: `crictl rmi --prune`, rotate or truncate large logs, expand the volume.
- Restart the kubelet (MicroK8s: `sudo snap restart microk8s`).
- Set memory limits on workloads so one pod cannot starve the node.
- If the node's IP changed on MicroK8s, refresh certificates: `sudo microk8s refresh-certs --cert server.crt`.

## Escalate
A node that flaps between Ready and NotReady points to hardware, network or storage faults below Kubernetes.
