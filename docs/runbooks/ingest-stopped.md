# Log ingest has stopped (data dropout)

KubeSearch AI shows a critical status because no log or scanner data has been accepted for longer than `ZINC_INGEST_STALE_AFTER` (15 minutes by default). Searches work but show nothing new.

## Diagnose
1. Is the collector running? `kubectl -n <ns> get pods -l app=fluent-bit` and `kubectl logs <fluent-bit-pod>`. Look for `connection refused`, `401`, `403`, `429` or `retry` messages.
2. Authentication: a 401 or 403 from the server means the ingest credential changed, expired or lacks the `ingest` scope. API tokens have an expiry date: check `GET /api/tokens`.
3. Is the server reachable from the collector? Check the Service, a NetworkPolicy, and `ZINC_SERVER_ADDRESS`.
4. Disk: a full data volume makes the server reject writes. Check `df -h` on the volume and the server logs.
5. Is the source quiet? A namespace with no activity is normal; compare with the Kubernetes API and other namespaces.

## Likely causes
- An expired or revoked ingest token.
- The collector crashed or was OOM killed, or its buffer is full and dropping records.
- Network policy or DNS change between the collector and the server.
- The server's data volume is full or the pod restarted and is still loading indexes.

## Fix
- Create a new `ingest` scoped token, update the collector's Secret, and restart the DaemonSet.
- Restore the network path; free or expand the volume; restart the collector.
- After recovery the status returns to normal on the next accepted write. Records dropped during the gap are not recovered unless the collector kept them in its buffer.

## Escalate
If the collector is healthy and credentials are valid but writes are still rejected, capture the server log and open an incident: the log store itself is unhealthy.
