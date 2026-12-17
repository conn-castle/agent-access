#!/bin/bash
set -euo pipefail
umask 077
[[ "$GITHUB_REF" == refs/heads/main && "$GITHUB_REPOSITORY" == conn-castle/agent-access ]]
[[ "$AWS_REGION" == us-east-1 && "$AWS_DEFAULT_REGION" == us-east-1 ]] ||
  { echo 'Expected relay credentials in us-east-1' >&2; exit 1; }
export AWS_DEFAULT_OUTPUT=json
caller=$(aws sts get-caller-identity)
account=$(jq -er .Account <<<"$caller")
role=$(jq -er --arg account "$account" '.Arn | select(startswith("arn:aws:sts::"+$account+":assumed-role/")) |
  split("/")[1]' <<<"$caller") || { echo 'Expected an assumed relay role' >&2; exit 1; }
subject="repo:conn-castle@${GITHUB_REPOSITORY_OWNER_ID}/agent-access@${GITHUB_REPOSITORY_ID}:environment:relay"
# A name-only or wildcard trust must not be accepted even if STS allowed it.
aws iam get-role --role-name "$role" |
  jq -e --arg sub "$subject" --arg account "$account" '
    select(.Role.Arn!=null and .Role.Arn==env.DEPLOY_ROLE) |
    .Role.AssumeRolePolicyDocument.Statement | map(select(.Effect=="Allow")) |
    length==1 and .[0].Action=="sts:AssumeRoleWithWebIdentity"
    and .[0].Principal=={Federated:("arn:aws:iam::"+$account+":oidc-provider/token.actions.githubusercontent.com")}
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:ref"]=="refs/heads/main"
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:workflow"]=="Delivery"
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]==$sub
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"]=="sts.amazonaws.com"
  ' >/dev/null || { echo 'Require configured deploy role and exact immutable repository and relay environment OIDC trust' >&2; exit 1; }

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=delivery/package-lambda.sh
source "$script_dir/package-lambda.sh"

hex_to_base64() {
  python3 -B - "$1" <<'PY'
import base64
import sys

raw = bytes.fromhex(sys.argv[1])
if len(raw) != 32:
    raise SystemExit("expected 32-byte sha256 hex digest")
print(base64.b64encode(raw).decode("ascii"))
PY
}

stack() {
  aws cloudformation describe-stacks --stack-name AgentAccessStack |
    jq -ecS '.Stacks[0] | select(.StackStatus=="CREATE_COMPLETE" or .StackStatus=="UPDATE_COMPLETE") |
      .Outputs | map({key:.OutputKey, value:.OutputValue}) | from_entries'
}
outputs=$(stack)
table=$(jq -er .DynamoTableName <<<"$outputs")
fn=$(jq -er .RelayFunctionName <<<"$outputs")
artifact_bucket=$(jq -er .RelayArtifactBucketName <<<"$outputs")
blob_bucket=$(jq -er .RelayBlobBucketName <<<"$outputs")

live_alias_version() {
  aws lambda get-alias --function-name "$fn" --name live |
    jq -er '.FunctionVersion | strings | select(test("^[0-9]+$"))'
}

wait_lambda_updated() {
  local status attempt cfg
  for attempt in {1..60}; do
    cfg=$(aws lambda get-function-configuration --function-name "$fn")
    status=$(jq -er '.LastUpdateStatus // "Successful"' <<<"$cfg")
    case "$status" in
      Successful)
        printf '%s\n' "$cfg"
        return 0
        ;;
      Failed) echo 'Lambda update failed' >&2; return 1 ;;
      InProgress)
        if ((attempt == 60)); then echo 'Timed out waiting for Lambda update' >&2; return 1; fi
        sleep 5
        ;;
      *) echo "Unexpected Lambda update status: $status" >&2; return 1 ;;
    esac
  done
}

previous_version=$(live_alias_version)
url=https://api.agent-access.dev
current=$(curl -fsS "$url/v1/cli/version")
jq -e '.sealed==true' <<<"$current" >/dev/null || { echo 'Expected sealed relay' >&2; exit 1; }
revision=$(jq -r '.revision // ""' <<<"$current")
live_min=$(jq -r '.min // ""' <<<"$current")
required=$MIN_CLI_VERSION
bootstrap_relay=${BOOTSTRAP_RELAY:-}
if [[ -n "$bootstrap_relay" && ! "$bootstrap_relay" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'Invalid BOOTSTRAP_RELAY revision' >&2
  exit 1
fi
if [[ -z "$revision" ]]; then
  if [[ -n "$PREVIOUS_RELAY$bootstrap_relay$required" ]]; then
    echo 'Missing live revision outside initial bootstrap' >&2
    exit 1
  fi
else
  allowed_bootstrap=""
  if [[ -z "$PREVIOUS_RELAY" && -n "$bootstrap_relay" ]]; then
    allowed_bootstrap=$bootstrap_relay
  fi
  if [[ "$revision" != "$PREVIOUS_RELAY" && "$revision" != "$GITHUB_SHA" &&
        "$revision" != "${ROLLBACK_RELAY:-}" && "$revision" != "$allowed_bootstrap" ]]; then
    echo 'Unrecognized live relay. Reconcile before proceeding.' >&2
    exit 1
  fi
fi

# Verify the exact live alias version agrees with CloudFormation outputs and HTTPS.
live_cfg=$(aws lambda get-function-configuration --function-name "$fn" --qualifier "$previous_version")
live_env=$(jq -ec --arg ver "$previous_version" --arg table "$table" --arg blob "$blob_bucket" \
         --arg rev "$revision" --arg min "$live_min" '
    if .State != "Active" then error("Expected an Active Lambda version")
    elif .Version != $ver or .Runtime != "provided.al2023" or .Handler != "bootstrap" or .Architectures != ["arm64"]
      then error("Unexpected relay Lambda configuration")
    elif (.Environment.Variables.RELAY_DYNAMODB_TABLE // "") != $table
      then error("Relay table differs from stack")
    elif (.Environment.Variables.RELAY_BLOB_BUCKET // "") != $blob
      then error("Relay blob bucket differs from stack")
    elif (.Environment.Variables.RELEASE_REVISION // "") != $rev or
         (.Environment.Variables.MIN_CLI_VERSION // "") != $min
      then error("Live Lambda and HTTPS release disagree")
    else (.Environment.Variables // {}) end' <<<"$live_cfg")

live_code_sha256=$(jq -er '.CodeSha256 | strings' <<<"$live_cfg")
artifact_key=$(jq -r '.RELAY_ARTIFACT_KEY // ""' <<<"$live_env")
artifact_sha256=$(jq -r '.RELAY_ARTIFACT_SHA256 // ""' <<<"$live_env")
if [[ -n "$revision" ]]; then
  [[ "$artifact_key" =~ ^releases/[A-Za-z0-9._/-]+\.zip$ && "$artifact_key" != *..* ]] ||
    { echo 'Expected a pinned Lambda artifact key on live version' >&2; exit 1; }
  [[ "$artifact_sha256" =~ ^[a-f0-9]{64}$ ]] ||
    { echo 'Expected a pinned Lambda artifact SHA-256 on live version' >&2; exit 1; }
  live_expected_code_sha256=$(hex_to_base64 "$artifact_sha256")
  [[ "$live_code_sha256" == "$live_expected_code_sha256" ]] ||
    { echo 'Live Lambda CodeSha256 does not match pinned RELAY_ARTIFACT_SHA256' >&2; exit 1; }
fi

# Never undo a stricter operational floor on a routine code deployment.
MIN_CLI_VERSION=$(PYTHONPATH=delivery python3 -B - "$live_min" "$required" <<'PY'
import sys
from plan import minimum
print(minimum(*sys.argv[1:]))
PY
)
export MIN_CLI_VERSION

expected_version=$previous_version
if [[ "$revision" != "$GITHUB_SHA" || "$live_min" != "$MIN_CLI_VERSION" ]]; then
  if [[ "$revision" != "$GITHUB_SHA" ]]; then
    zip_path="$RUNNER_TEMP/relay-lambda.zip"
    artifact_sha256=$(package_lambda "$GITHUB_SHA" "$zip_path")
    expected_code_sha256=$(hex_to_base64 "$artifact_sha256")
    artifact_key="releases/${GITHUB_SHA}-${artifact_sha256}.zip"
    aws s3 cp "$zip_path" "s3://${artifact_bucket}/${artifact_key}" >/dev/null
    aws lambda update-function-code --function-name "$fn" --s3-bucket "$artifact_bucket" --s3-key "$artifact_key" >/dev/null
    latest_cfg=$(wait_lambda_updated)
    latest_code_sha256=$(jq -er '.CodeSha256 | strings' <<<"$latest_cfg")
    [[ "$latest_code_sha256" == "$expected_code_sha256" ]] ||
      { echo 'Deployed Lambda code digest does not match uploaded artifact SHA-256' >&2; exit 1; }
  else
    # Floor-only activation on the same SHA: verify $LATEST still has the exact
    # pinned artifact digest (restoring from RelayArtifactBucket if an interrupted
    # update or rollback left stale code in $LATEST).
    expected_code_sha256=$(hex_to_base64 "$artifact_sha256")
    latest_cfg=$(wait_lambda_updated)
    latest_code_sha256=$(jq -er '.CodeSha256 | strings' <<<"$latest_cfg")
    if [[ "$latest_code_sha256" != "$expected_code_sha256" ]]; then
      aws lambda update-function-code --function-name "$fn" --s3-bucket "$artifact_bucket" --s3-key "$artifact_key" >/dev/null
      latest_cfg=$(wait_lambda_updated)
      latest_code_sha256=$(jq -er '.CodeSha256 | strings' <<<"$latest_cfg")
      [[ "$latest_code_sha256" == "$expected_code_sha256" ]] ||
        { echo 'Deployed Lambda code digest does not match pinned artifact SHA-256' >&2; exit 1; }
    fi
  fi

  version_desc="delivery rev:${GITHUB_SHA} min:${MIN_CLI_VERSION} sha256:${artifact_sha256}"
  env_file="$RUNNER_TEMP/lambda-env.json"
  jq -c --arg rev "$GITHUB_SHA" --arg min "$MIN_CLI_VERSION" \
        --arg key "$artifact_key" --arg sha "$artifact_sha256" \
    '{Variables: (. + {
      RELEASE_REVISION: $rev,
      MIN_CLI_VERSION: $min,
      RELAY_ARTIFACT_KEY: $key,
      RELAY_ARTIFACT_SHA256: $sha
    })}' <<<"$live_env" > "$env_file"
  aws lambda update-function-configuration --function-name "$fn" \
    --description "$version_desc" --environment "file://$env_file" >/dev/null
  wait_lambda_updated >/dev/null

  [[ "$(stack)" == "$outputs" && "$(live_alias_version)" == "$previous_version" ]] ||
    { echo 'Stack or alias changed during delivery' >&2; exit 1; }

  pub_json=$(aws lambda publish-version --function-name "$fn" \
    --code-sha256 "$expected_code_sha256" \
    --description "$version_desc")
  pub_code_sha256=$(jq -er '.CodeSha256 | strings' <<<"$pub_json")
  [[ "$pub_code_sha256" == "$expected_code_sha256" ]] ||
    { echo 'Published Lambda version CodeSha256 does not match pinned artifact SHA-256' >&2; exit 1; }
  expected_version=$(jq -er '.Version | strings | select(test("^[0-9]+$"))' <<<"$pub_json")
  [[ "$expected_version" != "$previous_version" ]] ||
    { echo 'Expected a new published Lambda version' >&2; exit 1; }

  aws lambda update-alias --function-name "$fn" --name live --function-version "$expected_version" >/dev/null
fi

[[ "$(stack)" == "$outputs" && "$(live_alias_version)" == "$expected_version" ]] ||
  { echo 'Stack changed or Lambda alias did not retain the requested version' >&2; exit 1; }
curl -fsS "$url/healthz" | grep -qx ok
curl -fsS "$url/v1/cli/version" | jq -e --arg sha "$GITHUB_SHA" --arg min "$MIN_CLI_VERSION" \
  '.revision==$sha and (.min // "")==$min and .sealed==true'
if [[ -n "$required" ]]; then
  [[ $(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Agent-Access-CLI-Version: 0.1.4' "$url/v1/requests") == 426 ]]
fi
