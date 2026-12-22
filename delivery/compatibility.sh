#!/bin/bash
set -euo pipefail
mkdir -p .agent-layer/cache
tmp=$(mktemp -d "$PWD/.agent-layer/cache/boundary.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

latest=${RELEASED_TAG:-}
candidate=${CANDIDATE_TAG:-v0.2.0}
if [[ -n "$latest" ]]; then
  [[ "$latest" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
fi
[[ "$candidate" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1

archive() {
  local source=$1 dir=$2
  mkdir "$tmp/$dir"
  git archive "$source" go.mod go.sum cli relay internal protocol apple/Packages | tar -x -C "$tmp/$dir"
}

build() {
  local dir=$1 version=$2 src=$3
  (cd "$src" &&
    go build -ldflags "-X github.com/conn-castle/agent-access/cli.Version=${version#v}" -o "$tmp/$dir/host" ./cli/cmd/agent-access &&
    go build -o "$tmp/$dir/server" ./relay/cmd/agent-access-relay)
  [[ $("$tmp/$dir/host" version) == "${version#v}" ]]
}

exercise() {
  local client=$1 server=$2 reader=$3 test=$4
  local tree="$tmp/$reader" report
  if [[ "$reader" == new ]]; then tree=.; fi
  report=$(mktemp -d "$tmp/results.XXXXXX")
  echo "CLI $client / relay $server / reader $reader / $test"
  AGENT_ACCESS_E2E_CLI="$tmp/$client/host" AGENT_ACCESS_E2E_RELAY="$tmp/$server/server" \
    swift test --package-path "$tree/apple/Packages/AgentAccessCore" \
      --scratch-path "$HOME/Library/Caches/agent-access-boundary-$reader" \
      --filter "$test" --xunit-output "$report/tests.xml" </dev/null
  python3 - "$report" "$test" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
cases = [case for f in Path(sys.argv[1]).glob("*.xml") for case in ET.parse(f).iter("testcase")]
if len(cases) != 1 or cases[0].get("name") != sys.argv[2] + "()" or any(
        cases[0].find(k) is not None for k in ("skipped", "failure", "error")):
    raise SystemExit("Expected one passing Swift Testing result for " + sys.argv[2])
PY
}

receipt() {
  local tag
  tag=$(git tag --sort=-version:refname --list "delivery/$1/*" | sed -n '1p')
  if [[ -n "$tag" ]]; then
    [[ "$tag" =~ ^delivery/(relay|public/IOS|public/MAC_OS)/[0-9]+$ ]] || exit 1
    git rev-parse "refs/tags/$tag^{commit}"
  fi
}

mkdir "$tmp/new"
build new "$candidate" .

idle=idleSessionSurvivesBidirectionalKeepaliveAndDelayedStdin
deny=denyReasonReachesCLIEndToEndEncrypted
retry=failedCommandPreservesTerminalOutputAndRetrySucceeds

export LATEST_CLI_VERSION=${latest:+${latest#v}}
export MIN_CLI_VERSION=0.2.0

# Always exercise the serverless wire contract across current CLI, local relay, and Swift reader.
exercise new new new "$idle"
exercise new new new "$deny"
exercise new new new "$retry"

# If a deployed serverless relay receipt exists, exercise current clients against it.
relay=${RELAY_SHA:-$(receipt relay)}
has_deployed_relay=0
if [[ -n "$relay" ]]; then
  [[ "$relay" =~ ^[a-f0-9]{40}$ ]] || exit 1
  if git cat-file -e "${relay}:relay/gateway.go" 2>/dev/null; then
    archive "$relay" deployed
    (cd "$tmp/deployed" && go build -o "$tmp/deployed/server" ./relay/cmd/agent-access-relay)
    has_deployed_relay=1
    exercise new deployed new "$deny"
  fi
fi

# If RELEASED_TAG is a serverless CLI release, exercise it against current and deployed relays.
has_released_cli=0
if [[ -n "$latest" ]] && git cat-file -e "refs/tags/$latest:cli/reorder.go" 2>/dev/null; then
  archive "refs/tags/$latest" released
  build released "$latest" "$tmp/released"
  has_released_cli=1
  exercise released new new "$deny"
  if [[ "$has_deployed_relay" == 1 ]]; then
    exercise released deployed new "$deny"
  fi
fi

# Exercise published serverless Apple readers when receipts exist.
tree="" built=""
for platform in IOS MAC_OS; do
  reader=$(receipt "public/$platform")
  if [[ -z "$reader" ]]; then
    if [[ "$has_released_cli" == 0 && -z ${REQUIRE_READERS:-} ]]; then continue; fi
    echo "Missing public reader receipt for $platform" >&2
    exit 1
  fi
  if [[ -n ${REQUIRE_READERS:-} ]]; then
    [[ "$reader" == "$(jq -er --arg p "$platform" '.[$p]' <<<"$READERS")" ]]
  fi
  if ! git cat-file -e "${reader}:apple/Packages/AgentAccessCore/Sources/AgentAccessKit/SessionReorderBuffer.swift" 2>/dev/null; then
    if [[ -n ${REQUIRE_READERS:-} ]]; then
      echo "Published reader for $platform predates the serverless protocol" >&2
      exit 1
    fi
    continue
  fi
  # Platforms published from one commit share its extracted source and Swift build.
  if [[ "$reader" != "$built" ]]; then
    tree=$platform built=$reader
    archive "$reader" "$tree"
  fi
  echo "Published $platform reader $reader uses the $tree source tree"
  exercise new new "$tree" "$deny"
  exercise new new "$tree" "$idle"
  if [[ "$has_released_cli" == 1 ]]; then exercise released new "$tree" "$deny"; fi
  if [[ "$has_deployed_relay" == 1 ]]; then exercise new deployed "$tree" "$deny"; fi
done
