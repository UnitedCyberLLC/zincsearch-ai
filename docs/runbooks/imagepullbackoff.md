# ImagePullBackOff and ErrImagePull

The kubelet cannot pull the container image. The pod stays in `ErrImagePull` or `ImagePullBackOff`.

## Diagnose
1. `kubectl -n <ns> describe pod <pod>`: the Events show the exact error: `manifest unknown`, `not found`, `unauthorized`, `denied`, `no such host`, or a timeout.
2. Check the image reference for typos, a missing tag, or a digest that no longer exists: `kubectl -n <ns> get pod <pod> -o jsonpath='{.spec.containers[*].image}'`.
3. Try the pull from the node: `crictl pull <image>` (MicroK8s: `microk8s ctr images pull <image>`).

## Likely causes
- The tag or digest does not exist (a typo, or the build did not finish pushing).
- A private registry without credentials: the pod has no `imagePullSecrets`, or the secret is in another namespace or has expired.
- Registry rate limits (anonymous Docker Hub pulls) or an outage.
- DNS or egress problems from the node: a NetworkPolicy or firewall blocking the registry.
- The image was deleted by a retention policy.

## Fix
- Correct the image reference and redeploy.
- Create the pull secret in the pod's namespace and reference it: `kubectl -n <ns> create secret docker-registry regcred --docker-server=<host> --docker-username=<user> --docker-password=<token>`, then add `imagePullSecrets` to the pod spec or its ServiceAccount.
- Pin images by digest and mirror critical images into a registry you control.

## Escalate
If other nodes pull the image fine, suspect that node's DNS, clock, disk space or container runtime.
