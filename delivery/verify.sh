#!/usr/bin/env bash
# Read-only production audit on a signed, upgraded Mac. Never part of make check.
set -euo pipefail
: "${MAC_APP:?Set MAC_APP to the installed native app bundle}"
: "${APPLE_TEAM_ID:?Set the signing team in the environment}"
tag=$(gh api 'repos/{owner}/{repo}/releases/latest' --jq .tag_name)
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
ref() { gh api "repos/{owner}/{repo}/git/ref/tags/$1" --jq .object.sha; }
deployed() {
  gh api "repos/{owner}/{repo}/git/matching-refs/tags/delivery/$1/" |
    jq -er 'max_by(.ref | split("/")[-1] | tonumber).object.sha'
}
source_sha=$(ref "$tag")
[[ "$source_sha" =~ ^[a-f0-9]{40}$ && "$source_sha" == "$(ref "delivery/formula/$tag")" ]]
gh api repos/conn-castle/homebrew-tap/contents/Formula/agent-access.rb -H 'Accept: application/vnd.github.raw+json' |
  grep -F "/releases/download/$tag/" >/dev/null
link="$(brew --prefix)/bin/agent-access"
[[ -L "$link" ]]
delivery/signature.sh "$link"
mac_id=com.conncastle.agentaccess
printf 'anchor apple generic and identifier "%s" and entitlement ["com.apple.developer.team-identifier"] = "%s" and entitlement ["keychain-access-groups"] = "%s"\n' \
  "$mac_id" "$APPLE_TEAM_ID" "$APPLE_TEAM_ID.$mac_id" |
  codesign --verify --strict -R - "$MAC_APP"
spctl --assess --type execute "$MAC_APP"
"$link" version | cmp - <(printf '%s\n' "${tag#v}")
[[ $(plutil -extract CFBundleIdentifier raw "$MAC_APP/Contents/Info.plist") == "$mac_id" ]]
relay=https://relay.agent-access.dev
curl -fsS "$relay/healthz" | grep -qx ok
curl -fsS "$relay/v1/cli/version" | jq -e --arg v "${tag#v}" --arg sha "$(deployed relay)" \
  'def parts: split(".") | map(tonumber);
   .latest==$v and (.min | parts) >= [0,2,0] and (.min | parts) <= ($v | parts)
   and .sealed and .revision==$sha'
[[ $(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Agent-Access-CLI-Version: 0.1.4' "$relay/v1/requests") == 426 ]]
site=https://agent-access.dev
[[ $(curl -fsS "$site/revision.txt") == "$(deployed web-store)" ]]
curl -fsSL "$site/" | grep -F 'brew install conn-castle/tap/agent-access' >/dev/null
curl -fsSL "$site/docs/" | grep -F 'brew install conn-castle/tap/agent-access' >/dev/null
echo "$tag verified. Check approvals and an actual request on each device separately."
