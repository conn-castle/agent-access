#!/bin/bash
set -euo pipefail
[[ "$GITHUB_REF" == refs/heads/main && "$GITHUB_REPOSITORY" == conn-castle/agent-access ]]
cd infra
export CDK_DEFAULT_REGION=us-east-1
[[ "$AWS_REGION" == "$CDK_DEFAULT_REGION" && "$AWS_DEFAULT_REGION" == "$CDK_DEFAULT_REGION" ]] ||
  { echo 'Expected relay credentials in us-east-1' >&2; exit 1; }
export CDK_DEFAULT_ACCOUNT
caller=$(aws sts get-caller-identity)
CDK_DEFAULT_ACCOUNT=$(jq -er .Account <<<"$caller")
role=$(jq -er '.Arn | select(startswith("arn:aws:sts::"+env.CDK_DEFAULT_ACCOUNT+":assumed-role/")) |
  split("/")[1]' <<<"$caller") || { echo 'Expected an assumed relay role' >&2; exit 1; }
subject="repo:conn-castle@${GITHUB_REPOSITORY_OWNER_ID}/agent-access@${GITHUB_REPOSITORY_ID}:environment:relay"
# A name-only or wildcard trust must not be accepted even if STS allowed it.
aws iam get-role --role-name "$role" |
  jq -e --arg sub "$subject" --arg account "$CDK_DEFAULT_ACCOUNT" '
    select(.Role.Arn!=null and .Role.Arn==env.DEPLOY_ROLE) |
    .Role.AssumeRolePolicyDocument.Statement | map(select(.Effect=="Allow")) |
    length==1 and .[0].Principal.Federated==("arn:aws:iam::"+$account+":oidc-provider/token.actions.githubusercontent.com")
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]==$sub
    and .[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"]=="sts.amazonaws.com"
  ' >/dev/null || { echo 'Require configured deploy role and exact immutable repository and relay environment OIDC trust' >&2; exit 1; }

stack() {
  aws cloudformation describe-stacks --stack-name AgentAccessStack |
    jq -e '.Stacks[0].Outputs | map({key:.OutputKey, value:.OutputValue}) | from_entries'
}
table=$(stack | jq -er .DynamoTableName)
url=https://relay.agent-access.dev
current=$(curl -fsS "$url/v1/cli/version")
revision=$(jq -r '.revision // ""' <<<"$current")
if [[ "$revision" != "$PREVIOUS_RELAY" && "$revision" != "$GITHUB_SHA" ]]; then
  if [[ -z "${ROLLBACK_RELAY:-}" || "$revision" != "$ROLLBACK_RELAY" ]] ||
     ! jq -e '.sealed==true' <<<"$current" >/dev/null; then
    echo 'Unrecognized or incompatible live relay. Reconcile before proceeding.' >&2
    exit 1
  fi
  echo 'Rolling forward from the preceding verified relay deployment'
fi
required=$MIN_CLI_VERSION
live_min=$(jq -r '.min // ""' <<<"$current")
# Never undo a stricter operational floor on a routine code deployment.
MIN_CLI_VERSION=$(PYTHONPATH=../delivery python3 -B - "$live_min" "$MIN_CLI_VERSION" <<'PY'
import sys
from plan import minimum
print(minimum(*sys.argv[1:]))
PY
)
export MIN_CLI_VERSION
if [[ "$revision" != "$GITHUB_SHA" || "$live_min" != "$MIN_CLI_VERSION" ]]; then
  # Production embeds the ACM ARN, with no certificate parameter to reuse.
  listeners=$(aws cloudformation list-stack-resources --stack-name AgentAccessStack |
    jq -ec '[.StackResourceSummaries[] | select(.ResourceType=="AWS::ElasticLoadBalancingV2::Listener") |
      .PhysicalResourceId] | select(length==2 and (unique|length)==2 and
      all(.[]; startswith("arn:aws:elasticloadbalancing:us-east-1:"+env.CDK_DEFAULT_ACCOUNT+":listener/app/"))) |
      {ListenerArns:.}') || { echo 'Expected two stack-owned ALB listeners' >&2; exit 1; }
  https=$(aws elbv2 describe-listeners --cli-input-json "$listeners" |
    jq -ec --argjson owned "$listeners" '.Listeners | select((map(.ListenerArn)|sort)==($owned.ListenerArns|sort)
      and any(.[]; .Port==80 and .Protocol=="HTTP")) | .[] |
      select(.Port==443 and .Protocol=="HTTPS" and (.Certificates|length)==1)') ||
    { echo 'Expected HTTP 80 and HTTPS 443 with one default certificate' >&2; exit 1; }
  # ELB can list the default twice when also enabled for SNI.
  ACM_CERTIFICATE_ARN=$(aws elbv2 describe-listener-certificates --listener-arn "$(jq -er .ListenerArn <<<"$https")" |
    jq -er --argjson listener "$https" '.Certificates |
      select((map(.CertificateArn)|unique)==[$listener.Certificates[0].CertificateArn]) |
      .[] | select(.IsDefault==true) | .CertificateArn') || { echo 'Ambiguous HTTPS certificate' >&2; exit 1; }
  [[ "$ACM_CERTIFICATE_ARN" =~ ^arn:aws:acm:us-east-1:$CDK_DEFAULT_ACCOUNT:certificate/[a-f0-9-]{36}$ ]] ||
    { echo 'Expected an ACM certificate in the relay account and region' >&2; exit 1; }
  export ACM_CERTIFICATE_ARN
  change="delivery-$GITHUB_RUN_ID-$GITHUB_JOB"
  npx --no-install cdk deploy AgentAccessStack --require-approval never --method prepare-change-set --change-set-name "$change"
  aws cloudformation describe-change-set --stack-name AgentAccessStack --change-set-name "$change" |
    jq -e '.ExecutionStatus=="AVAILABLE" and all(.Changes[].ResourceChange;
        .ResourceType!="AWS::DynamoDB::Table" or (.Action=="Modify" and .Replacement=="False"))' >/dev/null
  # Small single-account table. Read counts only and avoid GSI propagation lag.
  quiet=0
  for _ in {1..60}; do
    count=$(aws dynamodb scan --table-name "$table" --consistent-read --select COUNT \
      --filter-expression 'gsi1_pk = :active' --expression-attribute-values '{":active":{"S":"REQ_STATE#NONTERMINAL"}}' |
      jq -er '.Count | numbers')
    if [[ "$count" == 0 ]]; then quiet=$((quiet+1)); else quiet=0; fi
    if ((quiet >= 2)); then break; fi
    sleep 10
  done
  ((quiet >= 2)) || { echo 'Active requests did not drain. No restart. Retry Delivery later.' >&2; exit 1; }
  aws cloudformation execute-change-set --stack-name AgentAccessStack --change-set-name "$change"
  aws cloudformation wait stack-update-complete --stack-name AgentAccessStack
fi
outputs=$(stack)
[[ $(jq -er .DynamoTableName <<<"$outputs") == "$table" ]]
cluster=$(jq -er .EcsClusterName <<<"$outputs")
service=$(jq -er .EcsServiceName <<<"$outputs")
aws ecs wait services-stable --cluster "$cluster" --services "$service"
aws ecs describe-services --cluster "$cluster" --services "$service" |
  jq -e '.services | length==1 and .[0].runningCount==1 and .[0].deployments[0].rolloutState=="COMPLETED"' >/dev/null
curl -fsS "$url/healthz" | grep -qx ok
curl -fsS "$url/v1/cli/version" | jq -e --arg sha "$GITHUB_SHA" --arg min "$MIN_CLI_VERSION" \
  '.revision==$sha and (.min // "")==$min and .sealed==true'
if [[ -n "$required" ]]; then
  [[ $(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Agent-Access-CLI-Version: 0.1.4' "$url/v1/requests") == 426 ]]
fi
