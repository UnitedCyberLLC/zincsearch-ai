# OOMKilled (exit code 137)

The container used more memory than its limit and the kernel killed it. `kubectl describe pod` shows `Last State: Terminated, Reason: OOMKilled, Exit Code: 137`.

## Diagnose
1. `kubectl -n <ns> describe pod <pod>`: confirm `Reason: OOMKilled` and note the memory limit.
2. `kubectl -n <ns> top pod <pod> --containers`: current usage against the limit (needs metrics-server).
3. Look at memory over time in your metrics. A steady climb until the kill is a leak; a spike at a specific moment is a workload or batch size problem.
4. `kubectl describe node <node>` and look for `MemoryPressure`: if the node itself is short of memory, pods are evicted (`Evicted`), which is different from an OOM kill of one container.

## Likely causes
- The limit is simply too low for the workload.
- A memory leak, an unbounded cache or queue, or a request that loads a whole large file or result set.
- JVM or Node heap settings larger than the container limit (set `-XX:MaxRAMPercentage` or `--max-old-space-size` below the limit).
- Many concurrent requests after a traffic spike.

## Fix
- Raise `resources.limits.memory` (and set `requests` close to real usage), then redeploy.
- Cap the application's own memory: heap size, cache size, worker count.
- For a leak, restart as a stopgap (`kubectl -n <ns> rollout restart deployment/<name>`) while the leak is fixed.
- Do not set the limit equal to a node's capacity; leave room for other pods.

## Escalate
Repeated kills on different pods of one deployment right after a release point to a code regression: roll back first.
