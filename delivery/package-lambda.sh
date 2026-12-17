#!/bin/bash
# Build a deterministic ARM64 Linux AWS Lambda deployment zip (containing a
# single `bootstrap` binary) from a Git ref and print its 64-char hex SHA-256.
#
# Can be sourced by delivery/relay.sh (exposing `package_lambda`) or executed
# directly for first-deploy bootstrap:
#   ./delivery/package-lambda.sh [git-ref] [output-zip]

package_lambda() {
  local ref=$1
  local zip_path=$2
  local work_dir
  work_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/lambda-build.XXXXXX")
  mkdir -p "$work_dir/src" "$(dirname "$zip_path")"

  git archive "$ref" go.mod go.sum internal protocol relay | tar -x -C "$work_dir/src"
  (
    cd "$work_dir/src" &&
      CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
        go build -trimpath -buildvcs=false -tags lambda.norpc \
        -o "$work_dir/bootstrap" ./relay/cmd/agent-access-lambda
  )

  local sha256
  sha256=$(python3 -B - "$work_dir/bootstrap" "$zip_path" <<'PY'
import hashlib
import sys
import zipfile

src, dst = sys.argv[1], sys.argv[2]
with open(src, "rb") as f:
    data = f.read()
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    info = zipfile.ZipInfo("bootstrap", date_time=(2020, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100755 << 16
    zf.writestr(info, data)
with open(dst, "rb") as f:
    print(hashlib.sha256(f.read()).hexdigest())
PY
  )
  rm -rf "$work_dir"
  [[ "$sha256" =~ ^[a-f0-9]{64}$ ]] || { echo 'Invalid Lambda artifact SHA-256' >&2; return 1; }
  printf '%s\n' "$sha256"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  umask 077
  ref=${1:-HEAD}
  out=${2:-bin/relay-lambda.zip}
  sha=$(git rev-parse "${ref}^{commit}")
  digest=$(package_lambda "$sha" "$out")
  echo "ZIP_PATH=$out"
  echo "RELEASE_REVISION=$sha"
  echo "RELAY_ARTIFACT_SHA256=$digest"
  echo "RELAY_ARTIFACT_KEY=releases/${sha}-${digest}.zip"
fi
