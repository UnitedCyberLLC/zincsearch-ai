# Kubernetes manifests

These manifests have been checked against a live MicroK8s API server with a client-side dry run. They have **not** been
applied to a cluster as a whole in this repository's testing, except that the Fluent Bit configuration was run against a
live KubeSearch server (see below). Read each file before applying it.

No secret is stored in git. Create these first:

```bash
kubectl create namespace logging

# the first admin of the server; pick your own password
kubectl -n default create secret generic kubesearch-admin \
  --from-literal=user=admin --from-literal=password="$(openssl rand -base64 24)"

# an API token with the ingest scope only, for Fluent Bit (create it in the console under API tokens,
# or: curl -u admin:... -d '{"name":"fluent-bit","scope":"ingest","ttl_hours":8760}' https://HOST/api/tokens)
kubectl -n logging create secret generic kubesearch-ingest --from-literal=token='ksat_...'
```

| File | What |
|---|---|
| `kube-deployment.yaml` | the KubeSearch server (StatefulSet, one replica). Build the image from the repository `Dockerfile`; `latest` upstream images do not contain this fork |
| `ingest-fluent-bit.yaml`, `fluent-bit-daemonset.yaml` | Fluent Bit shipping container logs with an ingest-only token, image pinned by digest, 64 Mi limit, read-only RBAC |
| `kubesearch-services.yaml` | the core service, agent, MCP server and PostgreSQL 18 + pgvector, with default-deny network policies |

The Fluent Bit output was exercised for real: Fluent Bit v5.1.4 tailing a file and posting to `/api/<index>/_multi` with
`Authorization: Bearer <ingest token>` produced searchable documents with `@timestamp`. Logs land in the single index
`k8s-logs` (the HTTP output cannot template the index name per day), so retention is a periodic delete-by-query.
