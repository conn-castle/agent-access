#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

echo "==> Checking Apple static invariants"

# 1. iOS Info.plist must declare a non-empty NSLocalNetworkUsageDescription.
IOS_INFO_PLIST="apple/Sources/iOS/Info.plist"
if [[ ! -f "$IOS_INFO_PLIST" ]]; then
  echo "ERROR: Missing $IOS_INFO_PLIST" >&2
  exit 1
fi
plutil -lint "$IOS_INFO_PLIST" >/dev/null
if ! grep -q "<key>NSLocalNetworkUsageDescription</key>" "$IOS_INFO_PLIST"; then
  echo "ERROR: $IOS_INFO_PLIST must contain <key>NSLocalNetworkUsageDescription</key>" >&2
  exit 1
fi
python3 - "$IOS_INFO_PLIST" <<'PY'
import plistlib
import sys

plist_path = sys.argv[1]
with open(plist_path, "rb") as f:
    data = plistlib.load(f)

val = data.get("NSLocalNetworkUsageDescription")
if not isinstance(val, str) or not val.strip():
    sys.stderr.write(f"ERROR: {plist_path} NSLocalNetworkUsageDescription must be a non-empty string\n")
    sys.exit(1)
PY

# 2. No AppKit NSPanel preferredContentSize constraint-loop hazards (sizingOptions = [] is allowed).
if grep -rnE --exclude-dir=.build --exclude-dir=.swiftpm "preferredContentSize|sizingOptions.*\.preferredContentSize" apple/Sources apple/Packages; then
  echo "ERROR: Forbidden preferredContentSize or sizingOptions.*.preferredContentSize found in apple/Sources or apple/Packages" >&2
  exit 1
fi

# 3. Never embed WKWebView / WebKit; iOS must use SFSafariViewController.
if grep -rnE --exclude-dir=.build --exclude-dir=.swiftpm "WKWebView|import WebKit" apple/Sources apple/Packages; then
  echo "ERROR: Forbidden WKWebView or WebKit import found in apple/Sources or apple/Packages" >&2
  exit 1
fi
if ! grep -rnq "SFSafariViewController" apple/Sources/iOS; then
  echo "ERROR: SFSafariViewController must be used in apple/Sources/iOS/" >&2
  exit 1
fi

# 4. Native macOS + iOS targets only; never Mac Catalyst.
if ! grep -q "platform: macOS" apple/project.yml || ! grep -q "platform: iOS" apple/project.yml; then
  echo "ERROR: apple/project.yml must define native platform: macOS and platform: iOS targets" >&2
  exit 1
fi
if grep -qiE "SUPPORTS_MACCATALYST|macCatalyst" apple/project.yml; then
  echo "ERROR: Forbidden Mac Catalyst configuration found in apple/project.yml" >&2
  exit 1
fi

# 5. Entitlements plists must lint cleanly and declare all required capabilities.
MAC_ENTITLEMENTS="apple/Config/AgentAccessMac.entitlements"
IOS_ENTITLEMENTS="apple/Config/AgentAccessiOS.entitlements"
for ent_file in "$MAC_ENTITLEMENTS" "$IOS_ENTITLEMENTS"; do
  if [[ ! -f "$ent_file" ]]; then
    echo "ERROR: Missing $ent_file" >&2
    exit 1
  fi
  plutil -lint "$ent_file" >/dev/null
done

python3 - "$MAC_ENTITLEMENTS" \
  com.apple.security.app-sandbox \
  com.apple.security.network.client \
  com.apple.security.network.server \
  com.apple.developer.applesignin \
  com.apple.developer.aps-environment \
  com.apple.developer.usernotifications.time-sensitive \
  keychain-access-groups <<'PY'
import plistlib
import sys

plist_path = sys.argv[1]
required_keys = sys.argv[2:]
with open(plist_path, "rb") as f:
    data = plistlib.load(f)
if not isinstance(data, dict):
    sys.stderr.write(f"ERROR: {plist_path} must be a plist dictionary\n")
    sys.exit(1)
missing = [k for k in required_keys if k not in data]
if missing:
    sys.stderr.write(f"ERROR: {plist_path} missing required keys: {', '.join(missing)}\n")
    sys.exit(1)
PY

python3 - "$IOS_ENTITLEMENTS" \
  com.apple.developer.applesignin \
  aps-environment \
  com.apple.developer.usernotifications.time-sensitive \
  keychain-access-groups <<'PY'
import plistlib
import sys

plist_path = sys.argv[1]
required_keys = sys.argv[2:]
with open(plist_path, "rb") as f:
    data = plistlib.load(f)
if not isinstance(data, dict):
    sys.stderr.write(f"ERROR: {plist_path} must be a plist dictionary\n")
    sys.exit(1)
missing = [k for k in required_keys if k not in data]
if missing:
    sys.stderr.write(f"ERROR: {plist_path} missing required keys: {', '.join(missing)}\n")
    sys.exit(1)
PY

# 6. No SwiftPM .build/ directories under package roots (must use shared user caches).
for build_dir in "apple/Packages/AgentAccessCore/.build" "protocol/.build"; do
  if [[ -d "$build_dir" ]]; then
    echo "ERROR: Forbidden .build directory found at $build_dir" >&2
    exit 1
  fi
done

# CI runs the packages and Mac app together, with the iOS simulator on a second runner.
platform=${APPLE_PLATFORM:-all}
case "$platform" in
  headless | mac | ios | all) ;;
  *) echo "Unknown APPLE_PLATFORM: $platform" >&2; exit 2 ;;
esac

echo "==> Generating Xcode project via XcodeGen"
xcodegen generate --spec apple/project.yml --project apple

DERIVED_DATA="${HOME}/Library/Caches/agent-access-derived-data"

xcode_check() {
  xcodebuild "$1" \
    -project apple/AgentAccess.xcodeproj \
    -scheme "$2" \
    -destination "$3" \
    -derivedDataPath "$DERIVED_DATA" \
    CODE_SIGNING_ALLOWED=NO
}

if [[ "$platform" != ios ]]; then
  echo "==> Running Swift package tests: protocol"
  swift test --package-path protocol --scratch-path "${HOME}/Library/Caches/agent-access-swift-protocol"

  echo "==> Running Swift package tests: AgentAccessCore"
  swift test --package-path apple/Packages/AgentAccessCore --scratch-path "${HOME}/Library/Caches/agent-access-swift-core" --skip AgentAccessCrossStackTests

  if [[ "$platform" == headless ]]; then
    echo "==> Compiling apps and tests without running them (unsigned)"
    xcode_check build-for-testing AgentAccessMac 'platform=macOS'
    xcode_check build-for-testing AgentAccessiOS 'generic/platform=iOS Simulator'
    xcode_check build-for-testing AgentAccessCaptureUITests 'generic/platform=iOS Simulator'
    echo "==> Headless checks passed. Run app tests on an isolated Mac."
    exit 0
  fi

  echo "==> Running macOS app tests (unsigned)"
  xcode_check test AgentAccessMac 'platform=macOS'
  if [[ "$platform" == mac ]]; then exit 0; fi
fi

SIM_ID="$(python3 - <<'PY'
import json
import subprocess

raw = subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "-j"])
data = json.loads(raw)
devices_by_runtime = data.get("devices", {})

candidates = []
for runtime, devices in devices_by_runtime.items():
    if "iOS" not in runtime:
        continue
    for dev in devices:
        if not dev.get("isAvailable", False):
            continue
        name = dev.get("name", "")
        dtype = dev.get("deviceTypeIdentifier", "")
        if "iPhone" in name or "iPhone" in dtype:
            candidates.append(dev)

booted = [d for d in candidates if d.get("state") == "Booted"]
chosen = booted[0] if booted else (candidates[0] if candidates else None)
if chosen:
    print(chosen["udid"])
PY
)"

if [[ -n "$SIM_ID" ]]; then
  echo "==> Running iOS app tests on simulator $SIM_ID (unsigned)"
  xcode_check test AgentAccessiOS "platform=iOS Simulator,id=${SIM_ID}"
else
  echo "==> No available iPhone Simulator found; running generic iOS Simulator build (unsigned)"
  xcode_check build AgentAccessiOS 'generic/platform=iOS Simulator'
fi

echo "==> Apple checks passed"
