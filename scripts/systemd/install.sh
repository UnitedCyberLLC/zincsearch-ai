#!/usr/bin/env bash
# Install the drift, Radar and risk-enrichment timers and console forward for the current user.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.config/systemd/user"
mkdir -p "$dest"
install -m 644 "$here/kubesearch-drift.service" "$here/kubesearch-drift.timer" "$here/kubesearch-radar.service" "$here/kubesearch-radar.timer" "$here/kubesearch-risk.service" "$here/kubesearch-risk.timer" "$here/kubesearch-console-forward.service" "$dest/"
systemctl --user daemon-reload
systemctl --user enable --now kubesearch-drift.timer kubesearch-radar.timer kubesearch-risk.timer kubesearch-console-forward.service
systemctl --user list-timers kubesearch-drift.timer kubesearch-radar.timer kubesearch-risk.timer --no-pager
