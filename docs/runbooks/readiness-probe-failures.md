# Readiness probe failures and pods that never become Ready

The pod is Running but `READY` shows `0/1`, so the Service sends it no traffic. Events show `Readiness probe failed`.

## Diagnose
1. `kubectl -n <ns> describe pod <pod>`: the probe type, path, port, and the failure message (`connection refused`, `HTTP probe failed with statuscode: 503`, timeout).
2. `kubectl -n <ns> logs <pod>`: does the application say it is listening, and on which port?
3. `kubectl -n <ns> exec <pod> -- wget -qO- localhost:<port><path>` (or `curl`): does the endpoint answer from inside the container?
4. `kubectl -n <ns> get endpoints <service>`: an empty list confirms no pod is Ready.

## Likely causes
- The probe path or port does not match what the application serves.
- The application is slow to start and the probe begins too early (`initialDelaySeconds` too small, no `startupProbe`).
- The readiness endpoint depends on a downstream service that is down, so every pod flaps together.
- `timeoutSeconds` of 1 is too short under load.

## Fix
- Correct the path and port; test them from inside the pod first.
- Add a `startupProbe` for slow starts. Keep readiness cheap and local; do not check remote dependencies in a liveness probe.
- Raise `timeoutSeconds` and `failureThreshold` modestly; do not simply remove the probe.

## Escalate
If all replicas fail at once after a dependency outage, fix the dependency; the probes are doing their job.
