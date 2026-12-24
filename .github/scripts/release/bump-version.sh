#!/usr/bin/env bash
set -euo pipefail

manifest=.claude-plugin/marketplace.json
updated="$(jq --indent 2 --arg version "${VERSION#v}" \
  '(.plugins[] | select(.name == "axeptio-consent")).version = $version' "$manifest")"
printf '%s\n' "$updated" > "$manifest"
git add "$manifest"
