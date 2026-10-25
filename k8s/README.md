# Kubernetes manifests

These manifests were applied as a set to a single-node MicroK8s cluster (Calico) with `scripts/deploy-microk8s.sh up`, which is the
easiest way to use them: it builds and imports the images, creates the Secrets below, applies the files in the right order and sets
the cluster name and the Ollama address. Applying the files by hand works too, but read each one first and mind the order.

No secret is stored in git. Create these first. The server and the services run in the `zincsearch` namespace, and a Secret can only be
read from the namespace of the pod that uses it, so `kubesearch-admin`, `kubesearch-postgres` and `kubesearch-core` go there, not in `default`:

```bash
kubectl create namespace zincsearch
kubectl create namespace logging

# the first admin of the server; pick your own password
kubectl -n zincsearch create secret generic kubesearch-admin \
  --from-literal=user=admin --from-literal=password="$(openssl rand -hex 16)"

# the database password, and the core service's settings. The two tokens cannot exist yet: the server mints them
# once it runs. Put placeholders now and replace them in step 3.
kubectl -n zincsearch create secret generic kubesearch-postgres --from-literal=password="$DBPW"
kubectl -n zincsearch create secret generic kubesearch-core \
  --from-literal=database-url="postgresql://postgres:$DBPW@kubesearch-postgres.zincsearch.svc.cluster.local:5432/kubesearch" \
  --from-literal=shared-secret="$(openssl rand -hex 24)" \
  --from-literal=zinc-read-token=pending --from-literal=zinc-ingest-token=pending
```

Order:

1. `kubectl apply -f kube-deployment.yaml`, then wait for `zincsearch-0`.
2. Create tokens in the console (API tokens) or with `curl -u admin:... -d '{"name":"core-read","scope":"read","ttl_hours":8760}' .../api/tokens`: one `read` and one `ingest` for the core service, and a second `ingest` token for Fluent Bit.
3. Store them: patch `zinc-read-token` and `zinc-ingest-token` in `kubesearch-core`, and create `kubesearch-ingest` in `logging` with `--from-literal=token=ksat_...`.
4. `kubectl apply -f kubesearch-services.yaml`, then set `KUBESEARCH_CLUSTER_NAME` and `KUBESEARCH_OLLAMA_URL` in the `kubesearch-config` ConfigMap. **Re-applying this file resets both to the placeholders in it**, so patch them again afterwards and restart the three Deployments.
5. `kubectl apply -f ingest-fluent-bit.yaml -f fluent-bit-daemonset.yaml`.

Alert channels are off until you create the optional `kubesearch-integrations` Secret (`scripts/deploy-microk8s.sh integrations` does it from `KUBESEARCH_*` variables). Images are not pulled from a registry: import them into containerd (the script does) or push them to one and change the `image:` lines.

| File | What |
|---|---|
| `kube-deployment.yaml` | the KubeSearch server (StatefulSet, one replica). Build the image from the repository `Dockerfile`; `latest` upstream images do not contain this fork |
| `ingest-fluent-bit.yaml`, `fluent-bit-daemonset.yaml` | Fluent Bit shipping container logs with an ingest-only token, image pinned by digest, 64 Mi limit, read-only RBAC |
| `kubesearch-services.yaml` | the core service, agent, MCP server and PostgreSQL 18 + pgvector, with default-deny network policies |

The Fluent Bit output was exercised for real: Fluent Bit v5.1.4 tailing a file and posting to `/api/<index>/_multi` with
`Authorization: Bearer <ingest token>` produced searchable documents with `@timestamp`. Logs land in the single index
`k8s-logs` (the HTTP output cannot template the index name per day), so retention is a periodic delete-by-query.
