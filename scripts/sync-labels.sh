#!/usr/bin/env sh
# Create or update the labels in .github/labels.yml on the GitHub repository of the current checkout.
# Requires an authenticated GitHub CLI (`gh auth login`). It only creates and edits labels.
set -eu
cd "$(git rev-parse --show-toplevel)"
repo="${1:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
name="" color="" desc=""
flush() {
  [ -n "$name" ] && gh label create "$name" --repo "$repo" --color "$color" --description "$desc" --force
  name="" color="" desc=""
}
while IFS= read -r line; do
  case "$line" in
    "- name: "*) flush; name="${line#- name: }" ;;
    "  color: "*) color="$(printf '%s' "${line#  color: }" | tr -d '"')" ;;
    "  description: "*) desc="${line#  description: }" ;;
  esac
done < .github/labels.yml
flush
echo "labels synced on $repo"
