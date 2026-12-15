#!/usr/bin/env bash
# Install the signing timer for the current user. Remove it with:
#   systemctl --user disable --now kubesearch-sign-images.timer
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.config/systemd/user"
mkdir -p "$dest"
install -m 644 "$here/kubesearch-sign-images.service" "$here/kubesearch-sign-images.timer" "$here/kubesearch-drift.service" "$here/kubesearch-drift.timer" "$here/kubesearch-console-forward.service" "$dest/"
systemctl --user daemon-reload
systemctl --user enable --now kubesearch-sign-images.timer kubesearch-drift.timer kubesearch-console-forward.service
systemctl --user list-timers kubesearch-sign-images.timer kubesearch-drift.timer --no-pager
