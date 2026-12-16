#!/bin/bash
set -euo pipefail
curl -fsSL -o "$RUNNER_TEMP/x.zip" https://github.com/yonaskolb/XcodeGen/releases/download/2.49.1/xcodegen.zip
echo "85a9fc411a8d0c1679093b9cd56f6cc4d6b360758eb8a0819cc730e10730f63b  $RUNNER_TEMP/x.zip" | shasum -a 256 -c -
unzip -q "$RUNNER_TEMP/x.zip" -d "$RUNNER_TEMP/x"
# The installer copies share into the prefix only if the prefix already exists.
mkdir -p "$RUNNER_TEMP/tools"
PREFIX="$RUNNER_TEMP/tools" "$RUNNER_TEMP/x/xcodegen/install.sh"
"$RUNNER_TEMP/tools/bin/xcodegen" generate --spec apple/project.yml --project apple
