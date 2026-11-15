#!/usr/bin/env bash
# Register the KubeSearch MCP server with the AI tools on this machine (user-level config).
#
#   scripts/connect-ai-tools.sh            apply (backs up each file it edits to <file>.bak-kubesearch)
#   scripts/connect-ai-tools.sh --check    print what would change, touch nothing
#
# No token is written anywhere. Every tool reads it from $KUBESEARCH_MCP_TOKEN at start-up, so export a READ-scope
# token (console -> Tokens) in the shell or profile that launches the tool. With a read token the server offers
# search_logs, list_alerts, get_incident, list_findings and retrieve_runbooks; propose_remediation needs approve scope
# and will be refused. The server is in the cluster: `scripts/mcp-forward.sh` exposes it on 127.0.0.1:4091.
set -euo pipefail

URL="${KUBESEARCH_MCP_URL:-http://127.0.0.1:4091/mcp}"
NAME=kubesearch
CHECK=0; [ "${1:-}" = "--check" ] && CHECK=1
say() { printf '%-12s %s\n' "$1" "$2"; }
backup() { [ -f "$1" ] && [ ! -f "$1.bak-kubesearch" ] && cp -p "$1" "$1.bak-kubesearch" || true; }

# JSON clients: merge one entry, keep everything else. $1 file, $2 top-level key, $3 entry JSON
merge_json() {
  local file="$1" key="$2" entry="$3"
  if [ "$CHECK" = 1 ]; then say "$(basename "$file")" "would set $key.$NAME"; return; fi
  mkdir -p "$(dirname "$file")"; [ -f "$file" ] || echo '{}' > "$file"; backup "$file"
  python3 - "$file" "$key" "$NAME" "$entry" <<'PY'
import json, sys
path, key, name, entry = sys.argv[1:5]
d = json.load(open(path))
d.setdefault(key, {})[name] = json.loads(entry)
json.dump(d, open(path, "w"), indent=2); open(path, "a").write("\n")
PY
}

# Claude Code ("${VAR}" is expanded in headers)
if command -v claude >/dev/null; then
  if [ "$CHECK" = 1 ]; then say claude "would run: claude mcp add-json --scope user $NAME"
  else
    claude mcp remove --scope user "$NAME" >/dev/null 2>&1 || true
    claude mcp add-json --scope user "$NAME" "{\"type\":\"http\",\"url\":\"$URL\",\"headers\":{\"Authorization\":\"Bearer \${KUBESEARCH_MCP_TOKEN}\"}}" >/dev/null && say claude "ok"
  fi
fi

# Cursor ("${env:VAR}")
merge_json "$HOME/.cursor/mcp.json" mcpServers "{\"url\":\"$URL\",\"headers\":{\"Authorization\":\"Bearer \${env:KUBESEARCH_MCP_TOKEN}\"}}" && [ "$CHECK" = 1 ] || say cursor ok

# GitHub Copilot CLI ("${VAR}" in headers)
merge_json "$HOME/.copilot/mcp-config.json" mcpServers "{\"type\":\"http\",\"url\":\"$URL\",\"headers\":{\"Authorization\":\"Bearer \${KUBESEARCH_MCP_TOKEN}\"},\"tools\":[\"*\"]}" && [ "$CHECK" = 1 ] || say copilot ok

# VS Code (Copilot Chat): prompts for the token once and keeps it in VS Code's secret store, not in the file
merge_json "$HOME/.config/Code/User/mcp.json" servers "{\"type\":\"http\",\"url\":\"$URL\",\"headers\":{\"Authorization\":\"Bearer \${input:kubesearch-token}\"}}" && [ "$CHECK" = 1 ] || {
  [ "$CHECK" = 1 ] || python3 - "$HOME/.config/Code/User/mcp.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
inputs = [i for i in d.get("inputs", []) if i.get("id") != "kubesearch-token"]
inputs.append({"type": "promptString", "id": "kubesearch-token", "description": "KubeSearch read-scope API token", "password": True})
d["inputs"] = inputs; json.dump(d, open(p, "w"), indent=2); open(p, "a").write("\n")
PY
  say vscode ok; }

# Codex (reads the token from the named environment variable)
if command -v codex >/dev/null; then
  if [ "$CHECK" = 1 ]; then say codex "would run: codex mcp add $NAME --url $URL --bearer-token-env-var KUBESEARCH_MCP_TOKEN"
  else backup "$HOME/.codex/config.toml"; codex mcp remove "$NAME" >/dev/null 2>&1 || true
       codex mcp add "$NAME" --url "$URL" --bearer-token-env-var KUBESEARCH_MCP_TOKEN >/dev/null && say codex ok; fi
fi

# opencode ("{env:VAR}")
OC="$HOME/.config/opencode/opencode.jsonc"
if [ -f "$OC" ] || [ -f "$HOME/.config/opencode/opencode.json" ]; then
  [ -f "$OC" ] || OC="$HOME/.config/opencode/opencode.json"
  merge_json "$OC" mcp "{\"type\":\"remote\",\"url\":\"$URL\",\"enabled\":true,\"headers\":{\"Authorization\":\"Bearer {env:KUBESEARCH_MCP_TOKEN}\"}}" && [ "$CHECK" = 1 ] || say opencode ok
fi

# Antigravity CLI (agy)
if command -v agy >/dev/null; then
  if [ "$CHECK" = 1 ]; then say agy "would run: agy mcp add --type http -H 'Authorization: Bearer \${KUBESEARCH_MCP_TOKEN}' $NAME $URL"
  else agy mcp add --type http -H 'Authorization: Bearer ${KUBESEARCH_MCP_TOKEN}' "$NAME" "$URL" >/dev/null && say agy ok; fi
fi
echo "Set KUBESEARCH_MCP_TOKEN (read scope) before starting each tool. Nothing was written with a token in it."
