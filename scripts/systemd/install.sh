#!/usr/bin/env bash
# Install the signing timer for the current user. Remove it with:
#   systemctl --user disable --now kubesearch-sign-images.timer
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.config/systemd/user"
mkdir -p "$dest"
install -m 644 "$here/kubesearch-sign-images.service" "$here/kubesearch-sign-images.timer" "$dest/"
systemctl --user daemon-reload
systemctl --user enable --now kubesearch-sign-images.timer
systemctl --user list-timers kubesearch-sign-images.timer --no-pager
