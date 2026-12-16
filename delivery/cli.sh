#!/bin/bash
set -euo pipefail
url=https://relay.agent-access.dev
case "$1" in
  prepare)
    python3 delivery/plan.py guard
    curl -fsS "$url/healthz" | grep -qx ok
    curl -fsS "$url/v1/cli/version" | jq -e --arg sha "$RELAY_SHA" \
      '.revision==$sha and .sealed==true' >/dev/null
    if git show-ref --verify --quiet "refs/tags/$TAG"; then
      gh release view "$TAG" --json isPrerelease,isDraft | jq -e '.isPrerelease and (.isDraft|not)'
      echo 'resume=true' >> "$GITHUB_OUTPUT"
    else
      git tag "$TAG" "$GITHUB_SHA"
    fi
    ;;
  stage)
    python3 delivery/plan.py guard
    : "${APPLE_TEAM_ID:?Missing signing team}"
    if [[ -d dist ]]; then
      gh release create "$TAG" --target "$GITHUB_SHA" --prerelease --latest=false \
        --title "$TAG" --notes "Source $GITHUB_SHA. Wait for Latest before upgrading." dist/*.tar.gz dist/checksums.txt
    fi
    [[ $(gh api "repos/{owner}/{repo}/git/ref/tags/$TAG" --jq .object.sha) == "$GITHUB_SHA" ]]
    gh release download "$TAG" --dir "$RUNNER_TEMP/assets"
    gh release download "$PREVIOUS" --pattern '*_darwin_arm64.tar.gz' --dir "$RUNNER_TEMP/prior"
    cd "$RUNNER_TEMP/assets"
    for artifact in checksums.txt ./*.tar.gz; do
      gh attestation verify "$artifact" --repo "$GITHUB_REPOSITORY" --source-digest "$GITHUB_SHA" \
        --source-ref refs/heads/main --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml"
    done
    for dir in prior assets; do
      (cd "$RUNNER_TEMP/$dir" && tar -xzf ./*_darwin_arm64.tar.gz agent-access)
    done
    for arch in darwin_arm64 linux_amd64 linux_arm64; do
      file="agent-access_${TAG#v}_$arch.tar.gz"
      shasum -a 256 "$file" | grep -Fx -f - checksums.txt >/dev/null
      if [[ -d "$GITHUB_WORKSPACE/dist" ]]; then cmp "$file" "$GITHUB_WORKSPACE/dist/$file"; fi
    done
    for binary in ../prior/agent-access ./agent-access; do
      "$GITHUB_WORKSPACE/delivery/signature.sh" "$binary"
    done
    printf '%s\n' "${TAG#v}" > "$RUNNER_TEMP/version"
    ./agent-access version | cmp - "$RUNNER_TEMP/version"
    ;;
  wait)
    tap=conn-castle/homebrew-tap
    # The tap owns test-bot and the merge. A retry may find main already updated.
    if [[ -n "$PR" ]]; then
      [[ "$PR" =~ ^[0-9]+$ && "$HEAD_SHA" =~ ^[a-f0-9]{40}$ ]]
      for _ in {1..60}; do
        result=$(gh api "repos/$tap/pulls/$PR")
        jq -e --arg sha "$HEAD_SHA" '.head.sha==$sha and .base.ref=="main"' <<<"$result" >/dev/null
        if jq -e '.merged == true' <<<"$result" >/dev/null; then break; fi
        jq -e '.state=="open"' <<<"$result" >/dev/null || { echo 'Tap PR closed without merging' >&2; exit 1; }
        sleep 15
      done
      jq -e '.merged == true' <<<"$result" >/dev/null || { echo 'Timed out waiting for tap test-bot and merge' >&2; exit 1; }
    else
      gh api "repos/$tap/pulls?base=main&state=closed&head=conn-castle:bump-agent-access-$TAG" |
        jq -e 'any(.[]; .merged_at != null)' >/dev/null
    fi
    gh api "repos/$tap/contents/Formula/agent-access.rb?ref=main" -H "Accept: application/vnd.github.raw+json" |
      cmp - "$RUNNER_TEMP/expected.rb"
    ;;
  verify)
    brew tap conn-castle/tap
    cmp "$(brew --repository conn-castle/tap)/Formula/agent-access.rb" "$RUNNER_TEMP/expected.rb"
    export HOMEBREW_NO_AUTO_UPDATE=1
    brew trust --formula conn-castle/tap/agent-access
    brew install --formula conn-castle/tap/agent-access
    brew test conn-castle/tap/agent-access
    link="$(brew --prefix)/bin/agent-access"
    [[ -L "$link" ]]
    cmp "$link" "$RUNNER_TEMP/assets/agent-access"
    "$link" version | cmp - "$RUNNER_TEMP/version"
    ;;
  latest)
    gh release edit "$TAG" --prerelease=false --latest --notes "Source $GITHUB_SHA"
    [[ $(gh api 'repos/{owner}/{repo}/releases/latest' --jq .tag_name) == "$TAG" ]]
    for _ in {1..40}; do
      if curl -fsS "$url/v1/cli/version" | jq -e --arg v "${TAG#v}" '.latest==$v' >/dev/null; then exit 0; fi
      sleep 10
    done
    echo 'Relay did not advertise the verified Formula' >&2
    exit 1
    ;;
  *) exit 2 ;;
esac
