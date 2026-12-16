#!/bin/bash
set -euo pipefail
mkdir -p .agent-layer/cache
tmp=$(mktemp -d "$PWD/.agent-layer/cache/boundary.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
[[ $(git rev-parse 'refs/tags/v0.1.4^{commit}') == f232318a470e93f0ca74a31254ae6844718cf059 ]]
latest=${RELEASED_TAG:-v0.1.4}
candidate=${CANDIDATE_TAG:-$latest}
if [[ "$candidate" == v0.1.4 ]]; then candidate=v0.2.0; fi
for tag in "$candidate" "$latest"; do
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
done

archive() {
  local source=$1 dir=$2
  mkdir "$tmp/$dir"
  git archive "$source" go.mod go.sum cli relay internal protocol apple/Packages | tar -x -C "$tmp/$dir"
}
build() {
  local dir=$1 version=$2
  (cd "$3" && go build -ldflags "-X github.com/conn-castle/agent-access/cli.Version=${version#v}" -o "$tmp/$dir/host" ./cli/cmd/agent-access &&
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
archive refs/tags/v0.1.4 old
build old v0.1.4 "$tmp/old"
mkdir "$tmp/new"
build new "$candidate" .
export UPGRADED_CLI="$tmp/new/host"
idle=idleSessionSurvivesBidirectionalKeepaliveAndDelayedStdin
deny=denyReasonReachesCLIEndToEndEncrypted
export LATEST_CLI_VERSION=${latest#v} MIN_CLI_VERSION=0.1.4
for server in old new; do
  RELEASED_CLI=1 exercise old "$server" new releasedRequestSurvivesReaderUpgrade
  exercise old "$server" new "$idle"
done

relay=${RELAY_SHA:-$(receipt relay)}
if [[ -n "$relay" ]]; then
  [[ "$relay" =~ ^[a-f0-9]{40}$ ]] || exit 1
  archive "$relay" deployed
  (cd "$tmp/deployed" && go build -o server ./relay/cmd/agent-access-relay)
fi
export MIN_CLI_VERSION=0.2.0
if [[ "$latest" != v0.1.4 ]]; then
  : "${relay:?Missing deployed relay receipt}"
  archive "refs/tags/$latest" released
  build released "$latest" "$tmp/released"
  exercise released new new "$deny"
  exercise released deployed new "$deny"
fi
for platform in IOS MAC_OS; do
  reader=$(receipt "public/$platform")
  if [[ -z "$reader" ]]; then
    if [[ "$latest" == v0.1.4 && -z ${REQUIRE_READERS:-} ]]; then continue; fi
    echo "Missing public reader receipt for $platform" >&2
    exit 1
  fi
  if [[ -n ${REQUIRE_READERS:-} ]]; then
    [[ "$reader" == "$(jq -er --arg p "$platform" '.[$p]' <<<"$READERS")" ]]
  fi
  archive "$reader" "$platform"
  exercise new new "$platform" "$deny"
  exercise new new "$platform" "$idle"
  if [[ "$latest" != v0.1.4 ]]; then exercise released new "$platform" "$deny"; fi
  if [[ -n ${RELAY_SHA:-} ]]; then exercise new deployed "$platform" "$deny"; fi
done
