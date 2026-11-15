#!/usr/bin/env bash
# Expose the in-cluster MCP server on 127.0.0.1:4091 for local AI tools. Reconnects if the connection drops.
# Run it in its own terminal or under nohup. It listens on the loopback address only.
set -u
while true; do
  kubectl -n "${KUBESEARCH_NAMESPACE:-zincsearch}" port-forward --address 127.0.0.1 svc/kubesearch-mcp 4091:8091 >/dev/null 2>&1
  sleep 3
done
