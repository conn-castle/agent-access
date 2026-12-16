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

stack() {
  aws cloudformation describe-stacks --stack-name AgentAccessStack |
    jq -ecS '.Stacks[0] | select(.StackStatus=="CREATE_COMPLETE" or .StackStatus=="UPDATE_COMPLETE") |
      .Outputs | map({key:.OutputKey, value:.OutputValue}) | from_entries'
}
outputs=$(stack)
table=$(jq -er .DynamoTableName <<<"$outputs")
cluster=$(jq -er .EcsClusterName <<<"$outputs")
service=$(jq -er .EcsServiceName <<<"$outputs")

stable_task() {
  aws ecs describe-services --cluster "$cluster" --services "$service" |
    jq -er --arg target "${1:-}" '
      select((.failures|length)==0 and (.services|length)==1) | .services[0] |
      select(.status=="ACTIVE" and .desiredCount==1 and .deploymentConfiguration.minimumHealthyPercent==0 and
        .deploymentConfiguration.maximumPercent==100 and .deploymentConfiguration.deploymentCircuitBreaker.rollback==true
        and .deploymentConfiguration.deploymentCircuitBreaker.enable==true) |
      if any(.deployments[]; .taskDefinition==$target and .rolloutState=="FAILED") then error("Relay rollout failed")
      elif .runningCount==1 and (.deployments|length)==1 and .deployments[0].rolloutState=="COMPLETED"
        and .deployments[0].status=="PRIMARY" and .deployments[0].taskDefinition==.taskDefinition
        then .taskDefinition | strings
      elif $target!="" then "pending"
      else empty end' ||
    { echo 'Expected one stable relay task with rollback enabled' >&2; return 1; }
}
previous=$(stable_task)
url=https://relay.agent-access.dev
current=$(curl -fsS "$url/v1/cli/version")
revision=$(jq -r '.revision // ""' <<<"$current")
live_min=$(jq -r '.min // ""' <<<"$current")
required=$MIN_CLI_VERSION
if [[ -z "$revision" ]]; then
  if [[ -n "$PREVIOUS_RELAY$required" ]] || ! jq -e '.=={"latest":"0.1.4"}' <<<"$current" >/dev/null; then
    echo 'Missing live revision outside the first bridge' >&2
    exit 1
  fi
else
  jq -e '.sealed==true' <<<"$current" >/dev/null || { echo 'Expected sealed relay' >&2; exit 1; }
  if [[ "$revision" != "$PREVIOUS_RELAY" && "$revision" != "$GITHUB_SHA" && "$revision" != "${ROLLBACK_RELAY:-}" ]]; then
    echo 'Unrecognized live relay. Reconcile before proceeding.' >&2
    exit 1
  fi
fi

# Clone the exact running definition, never the latest (possibly abandoned) registration.
registry="$account.dkr.ecr.$AWS_REGION.amazonaws.com"
repository="$registry/agent-access-relay"
task=$(aws ecs describe-task-definition --task-definition "$previous" |
  jq -ec --arg arn "$previous" --arg table "$table" --arg rev "$revision" --arg min "$live_min" '
    def values_for($name): [.containerDefinitions[0].environment[] | select(.name==$name).value];
    .taskDefinition |
    if .status!="ACTIVE" then error("Expected an ACTIVE task definition")
    elif .taskDefinitionArn!=$arn or .runtimePlatform.cpuArchitecture!="ARM64" or
      (.containerDefinitions|length)!=1 or .containerDefinitions[0].name!="RelayContainer"
      then error("Unexpected relay task definition")
    elif values_for("RELAY_DYNAMODB_TABLE")!=[$table] then error("Relay table differs from stack")
    elif values_for("RELEASE_REVISION")!=(if $rev=="" then [] else [$rev] end) or
      values_for("MIN_CLI_VERSION")!=(if $rev=="" then [] else [$min] end)
      then error("Live task and HTTPS release disagree")
    else . end |
    # RegisterTaskDefinition input fields only. Preserve optional settings when present.
    {family,taskRoleArn,executionRoleArn,networkMode,containerDefinitions,volumes,placementConstraints,
     requiresCompatibilities,cpu,memory,pidMode,ipcMode,proxyConfiguration,inferenceAccelerators,
     ephemeralStorage,runtimePlatform,enableFaultInjection} | with_entries(select(.value!=null))')
image=$(jq -er '.containerDefinitions[0].image' <<<"$task")
if [[ -n "$revision" && ( "${image%@*}" != "$repository" || ! "${image##*@}" =~ ^sha256:[a-f0-9]{64}$ ) ]]; then
  echo 'Expected a pinned relay image in the delivery repository' >&2
  exit 1
fi

# Never undo a stricter operational floor on a routine code deployment.
MIN_CLI_VERSION=$(PYTHONPATH=delivery python3 -B - "$live_min" "$required" <<'PY'
import sys
from plan import minimum
print(minimum(*sys.argv[1:]))
PY
)
export MIN_CLI_VERSION
expected=$previous
if [[ "$revision" != "$GITHUB_SHA" || "$live_min" != "$MIN_CLI_VERSION" ]]; then
  # Floor-only activation on the same SHA must reuse the bridge image.
  if [[ "$revision" != "$GITHUB_SHA" ]]; then
    aws ecr get-login-password | docker login --username AWS --password-stdin "$registry"
    metadata="$RUNNER_TEMP/relay-image.json"
    git archive "$GITHUB_SHA" go.mod go.sum internal protocol relay |
      docker buildx build --platform linux/arm64 -f relay/Dockerfile --push --metadata-file "$metadata" \
        -t "$repository:$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_JOB" -
    digest=$(jq -er '.["containerimage.digest"] | strings | select(test("^sha256:[a-f0-9]{64}$"))' "$metadata")
    image="$repository@$digest"
  fi
  definition="$RUNNER_TEMP/relay-task.json"
  jq -c --arg image "$image" '
    .containerDefinitions[0] |= (.image=$image |
      .environment |= (map(select(.name!="RELEASE_REVISION" and .name!="MIN_CLI_VERSION")) +
        [{name:"RELEASE_REVISION",value:env.GITHUB_SHA},{name:"MIN_CLI_VERSION",value:env.MIN_CLI_VERSION}]))' <<<"$task" > "$definition"
  expected=$(aws ecs register-task-definition --cli-input-json "file://$definition" |
    jq -er '.taskDefinition.taskDefinitionArn | strings')
  [[ "${expected%:*}" == "${previous%:*}" && "${expected##*:}" =~ ^[0-9]+$ && "$expected" != "$previous" ]] ||
    { echo 'Expected a new revision of the same relay task family' >&2; exit 1; }

  # AWS CLI JSON pagination sums Count across all pages. Reject partial results.
  quiet=0
  for _ in {1..60}; do
    count=$(aws dynamodb scan --table-name "$table" --consistent-read --select COUNT \
      --filter-expression 'gsi1_pk = :active' --expression-attribute-values '{":active":{"S":"REQ_STATE#NONTERMINAL"}}' |
      jq -er 'if .LastEvaluatedKey!=null or .NextToken!=null then error("Incomplete relay scan")
              else .Count | numbers end')
    if [[ "$count" == 0 ]]; then quiet=$((quiet+1)); else quiet=0; fi
    if ((quiet >= 2)); then break; fi
    sleep 10
  done
  ((quiet >= 2)) || { echo 'Active requests did not drain. No restart. Retry Delivery later.' >&2; exit 1; }
  [[ "$(stack)" == "$outputs" && "$(stable_task)" == "$previous" ]] ||
    { echo 'Stack or service changed during delivery' >&2; exit 1; }
  aws ecs update-service --cluster "$cluster" --service "$service" --task-definition "$expected" >/dev/null
  # Task counts can settle before ALB health checks complete. Allow briefly stale reads
  # of the old revision after UpdateService, but never accept it as a successful rollout.
  for attempt in {1..60}; do
    observed=$(stable_task "$expected")
    [[ "$observed" == "$expected" ]] && break
    if [[ "$observed" != pending && ( "$observed" != "$previous" || $attempt -gt 3 ) ]]; then break; fi
    if ((attempt == 60)); then echo 'Timed out waiting for relay rollout' >&2; exit 1; fi
    sleep 10
  done
else
  observed=$(stable_task)
fi
[[ "$(stack)" == "$outputs" && "$observed" == "$expected" ]] ||
  { echo 'Stack changed or ECS did not retain the requested task revision' >&2; exit 1; }
curl -fsS "$url/healthz" | grep -qx ok
curl -fsS "$url/v1/cli/version" | jq -e --arg sha "$GITHUB_SHA" --arg min "$MIN_CLI_VERSION" \
  '.revision==$sha and (.min // "")==$min and .sealed==true'
if [[ -n "$required" ]]; then
  [[ $(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Agent-Access-CLI-Version: 0.1.4' "$url/v1/requests") == 426 ]]
fi
