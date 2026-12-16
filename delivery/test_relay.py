"""Exercise the delivery entry point offline, including ECS rollout and rollback."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("relay.sh").resolve()
SHA = "a" * 40
OLD = "b" * 40
IMAGE = "000000000000.dkr.ecr.us-east-1.amazonaws.com/agent-access-relay@sha256:"

# Only the shell, jq and the real version policy run. Record requests outside subshells.
STUBS = r'''
set -eu
cd "$(dirname "$1")/.."
git() { [[ $1 == archive && $2 == "$GITHUB_SHA" ]]; }
sleep() { [[ $1 == 10 ]]; }
docker() {
  cat >/dev/null
  case "$1" in
    login) ;;
    buildx) echo '{"containerimage.digest":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}' > "$RUNNER_TEMP/relay-image.json";;
    *) exit 1;;
  esac
}
aws() {
  echo "$*" >> "$RUNNER_TEMP/calls"
  case "$1 $2" in
    'sts get-caller-identity') echo '{"Account":"000000000000","Arn":"arn:aws:sts::000000000000:assumed-role/relay/test"}';;
    'iam get-role') echo "$ROLE";;
    'cloudformation describe-stacks') echo '{"Stacks":[{"StackStatus":"UPDATE_COMPLETE","Outputs":[
      {"OutputKey":"DynamoTableName","OutputValue":"table"},{"OutputKey":"EcsClusterName","OutputValue":"cluster"},
      {"OutputKey":"EcsServiceName","OutputValue":"service"}]}]}';;
    'ecs describe-services')
      task=family:6 state=COMPLETED
      if [[ -f "$RUNNER_TEMP/updated" ]]; then
        echo poll >> "$RUNNER_TEMP/calls"
        case "$FAIL:$(grep -c '^poll$' "$RUNNER_TEMP/calls")" in
          api:*) echo 'DescribeServices denied' >&2; return 1;;
          failed:*) task=family:8 state=FAILED;;
          *:1) ;;  # stale old service
          *:2|timeout:*) task=family:8 state=IN_PROGRESS;;
          rollback:*) ;;
          *) task=family:8;;
        esac
      fi
      echo '{"services":[{"status":"ACTIVE","desiredCount":1,"runningCount":1,"taskDefinition":"'$task'",
        "deploymentConfiguration":{"minimumHealthyPercent":0,"maximumPercent":100,
        "deploymentCircuitBreaker":{"enable":true,"rollback":true}},
        "deployments":[{"status":"PRIMARY","rolloutState":"'$state'","taskDefinition":"'$task'"}]}]}';;
    'ecs describe-task-definition') [[ $4 == family:6 ]] && echo "$TASK";;
    'ecr get-login-password') ;;
    'ecs register-task-definition')
      [[ $3 == --cli-input-json && $4 == file://* ]] || exit 1
      cat "${4#file://}" > "$RUNNER_TEMP/registered"
      echo '{"taskDefinition":{"taskDefinitionArn":"family:8"}}';;
    'dynamodb scan')
      [[ "$*" == *"--consistent-read --select COUNT"* && "$*" == *REQ_STATE#NONTERMINAL* ]] || exit 1
      if [[ $FAIL == partial ]]; then echo '{"Count":0,"LastEvaluatedKey":{"pk":"more"}}'
      elif [[ $(grep -c '^dynamodb scan' "$RUNNER_TEMP/calls") == 2 ]]; then echo '{"Count":1}'
      else echo '{"Count":0}'; fi;;
    'ecs update-service') [[ "$*" == 'ecs update-service --cluster cluster --service service --task-definition family:8' ]] &&
      touch "$RUNNER_TEMP/updated";;
    *) exit 1;;
  esac
}
curl() {
  case "$*" in
    */healthz) echo ok;;
    */v1/requests) echo 426 >> "$RUNNER_TEMP/calls"; echo 426;;
    */v1/cli/version)
      if [[ -f "$RUNNER_TEMP/updated" ]]; then echo "$FINAL"; else echo "$LIVE"; fi;;
    *) exit 1;;
  esac
}
source "$1"
'''


class Relay(unittest.TestCase):
    def deploy(self, revision="", floor="", required="", fail="", previous=None, rollback=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            role = "arn:aws:iam::000000000000:role/relay"
            host = "token.actions.githubusercontent.com"
            trust = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                     "Principal": {"Federated": "arn:aws:iam::000000000000:oidc-provider/" + host},
                     "Condition": {"StringEquals": {
                         host + ":ref": "refs/heads/main", host + ":workflow": "Delivery",
                         host + ":aud": "sts.amazonaws.com",
                         host + ":sub": "*" if fail == "trust" else "repo:conn-castle@1/agent-access@2:environment:relay"}}}
            env = {"RELAY_DYNAMODB_TABLE": "other" if fail == "table" else "table"}
            live = {"latest": "0.1.4"}
            if revision:
                env.update(RELEASE_REVISION=revision, MIN_CLI_VERSION=floor)
                live.update(revision=revision, min=floor, sealed=True)
            task = {"taskDefinitionArn": "family:6", "family": "family", "revision": 6,
                    "status": "INACTIVE" if fail == "inactive" else "ACTIVE", "deregisteredAt": None,
                    "futureReadOnlyField": "ignore", "runtimePlatform": {"cpuArchitecture": "ARM64"},
                    "taskRoleArn": "task", "executionRoleArn": "execution", "enableFaultInjection": False,
                    "ephemeralStorage": {"sizeInGiB": 30},
                    "containerDefinitions": [{"name": "RelayContainer", "image": IMAGE + "d" * 64 if revision else "legacy",
                                              "environment": [dict(name=k, value=v) for k, v in env.items()],
                                              "secrets": [{"name": "key", "valueFrom": "reference"}]}]}
            result = subprocess.run(["bash", "-c", STUBS, "offline", str(SCRIPT)], capture_output=True, text=True, timeout=30,
                env=dict(PATH=os.environ["PATH"], RUNNER_TEMP=tmp, GITHUB_REF="refs/heads/main",
                         GITHUB_REPOSITORY="conn-castle/agent-access", GITHUB_REPOSITORY_OWNER_ID="1",
                         GITHUB_REPOSITORY_ID="2", GITHUB_SHA=SHA, GITHUB_JOB="relay", GITHUB_RUN_ID="3",
                         AWS_REGION="us-east-1", AWS_DEFAULT_REGION="us-east-1", DEPLOY_ROLE=role,
                         ROLE=json.dumps({"Role": {"Arn": role, "AssumeRolePolicyDocument": {"Statement": [trust]}}}),
                         PREVIOUS_RELAY=revision if previous is None else previous, ROLLBACK_RELAY=rollback,
                         MIN_CLI_VERSION=required, TASK=json.dumps({"taskDefinition": task}), FAIL=fail,
                         LIVE=json.dumps(live), FINAL=json.dumps(dict(revision=SHA, min=floor or required, sealed=True))))
            calls = (root / "calls").read_text()
            if fail:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn({"trust": "exact immutable repository and relay environment OIDC trust",
                               "unknown": "Unrecognized live relay", "inactive": "Expected an ACTIVE task definition",
                               "table": "Relay table differs from stack", "partial": "Incomplete relay scan",
                               "api": "DescribeServices denied", "failed": "Relay rollout failed",
                               "timeout": "Timed out waiting for relay rollout",
                               "rollback": "ECS did not retain the requested task revision"}[fail], result.stderr)
                self.assertEqual("ecs update-service" in calls, fail in ("api", "failed", "timeout", "rollback"))
                if fail in ("api", "failed"):
                    self.assertEqual(calls.count("poll"), 1)
                if fail == "inactive":
                    self.assertNotIn("ecs register-task-definition", calls)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("426" in calls, bool(required))
            if revision == SHA and floor == required:
                self.assertNotIn("ecs register", calls)
                self.assertNotIn("ecs update", calls)
                return
            self.assertEqual(calls.split("ecs update-service")[0].count("dynamodb scan"), 4)
            self.assertEqual(calls.count("poll"), 3)  # stale, IN_PROGRESS, COMPLETED
            self.assertEqual("ecr get-login-password" in calls, revision != SHA)
            registered = json.loads((root / "registered").read_text())
            container, = registered.pop("containerDefinitions")
            self.assertEqual(registered, {k: task[k] for k in ("family", "taskRoleArn", "executionRoleArn",
                                                               "runtimePlatform", "enableFaultInjection", "ephemeralStorage")})
            self.assertEqual(container["image"], IMAGE + ("d" if revision == SHA else "f") * 64)
            self.assertEqual(container["secrets"], task["containerDefinitions"][0]["secrets"])
            self.assertCountEqual(container["environment"], [
                dict(name="RELAY_DYNAMODB_TABLE", value="table"), dict(name="RELEASE_REVISION", value=SHA),
                dict(name="MIN_CLI_VERSION", value=floor or required)])

    def test_bridge_activation_and_retry(self):
        self.deploy()
        self.deploy(SHA, required="0.2.0")
        self.deploy(SHA, "0.2.0", "0.2.0")

    def test_recovery_preserves_stricter_floor(self):
        self.deploy(OLD, "0.3.0", "0.2.0", previous="c" * 40, rollback=OLD)

    def test_fail_closed(self):
        self.deploy(fail="trust")
        self.deploy(OLD, previous="c" * 40, fail="unknown")
        self.deploy(fail="inactive")
        self.deploy(fail="table")
        self.deploy(fail="partial")
        self.deploy(fail="api")
        self.deploy(fail="failed")
        self.deploy(fail="timeout")
        self.deploy(fail="rollback")
