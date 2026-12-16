#!/bin/bash
set -euo pipefail
[[ ${APPLE_TEAM_ID:-} =~ ^[A-Z0-9]{10}$ ]] || { echo 'Invalid signing team configuration' >&2; exit 1; }
printf 'identifier "agent-access" and anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "%s"\n' "$APPLE_TEAM_ID" |
  /usr/bin/codesign --verify --strict --check-notarization -R - "$1"
