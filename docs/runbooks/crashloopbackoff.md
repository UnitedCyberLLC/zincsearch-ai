# CrashLoopBackOff

A container starts, exits, and Kubernetes keeps restarting it with a growing delay (10s, 20s, 40s, up to 5 minutes). The pod shows `CrashLoopBackOff` and a rising restart count.

## Diagnose
1. `kubectl -n <ns> describe pod <pod>`: read `Last State`, `Reason`, `Exit Code` and the Events at the bottom.
2. `kubectl -n <ns> logs <pod> -c <container> --previous`: the logs of the run that crashed, not the one just started.
3. Compare the exit code: `1` application error, `2` shell or usage error, `126` command not executable, `127` command not found, `137` killed by SIGKILL (usually OOM, see the OOMKilled runbook), `139` segmentation fault, `143` SIGTERM.

## Likely causes
- The application fails on startup: bad configuration, a missing environment variable, an unreachable database or dependency.
- A wrong `command` or `args` in the pod spec, or a missing binary in the image (exit 127 or 126).
- A liveness probe that kills a slow-starting container. Check `Liveness probe failed` events.
- A mounted ConfigMap or Secret that is missing or has the wrong key.
- Insufficient memory (exit 137) or file permissions with `readOnlyRootFilesystem` or a non-root user.

## Fix
- Correct the configuration, then `kubectl -n <ns> rollout restart deployment/<name>`.
- For slow starts, add a `startupProbe` or raise `initialDelaySeconds` instead of loosening the liveness probe.
- Roll back a bad release: `kubectl -n <ns> rollout undo deployment/<name>`.

## Escalate
If the previous logs are empty and the exit code is 137 or 139, the problem is below the application: check node memory pressure and the container runtime.
