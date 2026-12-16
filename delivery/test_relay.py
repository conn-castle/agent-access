"""Exercise the serverless Lambda delivery entry point offline, including alias flip and rollback."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("relay.sh").resolve()
SHA = "a" * 40
OLD = "b" * 40
OLD_ARTIFACT_SHA = "d" * 64
OLD_ARTIFACT_KEY = f"releases/{OLD}-{OLD_ARTIFACT_SHA}.zip"

# Only the shell, jq, Python zip packaging, and the real version policy run.
STUBS = r'''
set -eu
cd "$(dirname "$1")/.."
git() { [[ $1 == archive && $2 == "$GITHUB_SHA" ]]; }
tar() { [[ $1 == -x && $2 == -C ]]; }
go() {
  [[ $1 == build ]] || exit 1
  local out=""
  while (($#)); do
    if [[ $1 == -o ]]; then out=$2; shift 2; else shift; fi
  done
  printf 'fake-arm64-bootstrap' > "$out"
}
sleep() { [[ $1 == 5 ]]; }
aws() {
  echo "$*" >> "$RUNNER_TEMP/calls"
  case "$1 $2" in
    'sts get-caller-identity') echo '{"Account":"000000000000","Arn":"arn:aws:sts::000000000000:assumed-role/relay/test"}';;
    'iam get-role') echo "$ROLE";;
    'cloudformation describe-stacks') echo '{"Stacks":[{"StackStatus":"UPDATE_COMPLETE","Outputs":[
      {"OutputKey":"DynamoTableName","OutputValue":"table"},
      {"OutputKey":"RelayFunctionName","OutputValue":"agent-access-relay"},
      {"OutputKey":"RelayArtifactBucketName","OutputValue":"artifact-bucket"},
      {"OutputKey":"RelayBlobBucketName","OutputValue":"blob-bucket"}]}]}';;
    'lambda get-alias')
      if [[ -f "$RUNNER_TEMP/alias-updated" ]]; then
        if [[ $FAIL == rollback ]]; then echo '{"Name":"live","FunctionVersion":"6"}'
        else echo '{"Name":"live","FunctionVersion":"7"}'; fi
      elif [[ $FAIL == drift && -f "$RUNNER_TEMP/config-updated" ]]; then
        echo '{"Name":"live","FunctionVersion":"99"}'
      else
        echo '{"Name":"live","FunctionVersion":"6"}'
      fi;;
    'lambda get-function-configuration')
      if [[ "$*" == *"--qualifier 6"* ]]; then
        echo "$LIVE_CFG"
      else
        echo poll >> "$RUNNER_TEMP/calls"
        case "$FAIL:$(grep -c '^poll$' "$RUNNER_TEMP/calls")" in
          failed:*) echo '{"LastUpdateStatus":"Failed"}';;
          timeout:*) echo '{"LastUpdateStatus":"InProgress"}';;
          *:1) echo '{"LastUpdateStatus":"InProgress"}';;
          *) echo '{"LastUpdateStatus":"Successful"}';;
        esac
      fi;;
    's3 cp')
      [[ $4 == s3://artifact-bucket/releases/${GITHUB_SHA}-*.zip ]] || exit 1
      echo "$4" > "$RUNNER_TEMP/uploaded_s3_uri";;
    'lambda update-function-code')
      [[ $4 == agent-access-relay && $6 == artifact-bucket ]] || exit 1
      echo "$8" > "$RUNNER_TEMP/code_key";;
    'lambda update-function-configuration')
      [[ $4 == agent-access-relay && $5 == --environment && $6 == file://* ]] || exit 1
      cat "${6#file://}" > "$RUNNER_TEMP/env_update.json"
      touch "$RUNNER_TEMP/config-updated";;
    'lambda publish-version')
      [[ $4 == agent-access-relay ]] || exit 1
      echo '{"Version":"7"}';;
    'lambda update-alias')
      [[ "$*" == 'lambda update-alias --function-name agent-access-relay --name live --function-version 7' ]] || exit 1
      touch "$RUNNER_TEMP/alias-updated";;
    *) exit 1;;
  esac
}
curl() {
  case "$*" in
    *https://api.agent-access.dev/healthz) echo ok;;
    *https://api.agent-access.dev/v1/requests) echo 426 >> "$RUNNER_TEMP/calls"; echo 426;;
    *https://api.agent-access.dev/v1/cli/version)
      if [[ -f "$RUNNER_TEMP/alias-updated" ]]; then echo "$FINAL"; else echo "$LIVE"; fi;;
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
            env_vars = {
                "RELAY_DYNAMODB_TABLE": "other" if fail == "table" else "table",
                "RELAY_BLOB_BUCKET": "other-blob" if fail == "blob" else "blob-bucket",
                "RELAY_WS_ENDPOINT": "https://ws.execute-api.us-east-1.amazonaws.com/prod",
                "RELAY_TIMER_STATE_MACHINE_ARN": "arn:aws:states:us-east-1:000000000000:stateMachine:agent-access-relay-timer",
                "RELEASE_REVISION": "wrong" if fail == "disagree" else revision,
                "MIN_CLI_VERSION": floor,
                "RELAY_ARTIFACT_KEY": OLD_ARTIFACT_KEY if revision else "",
                "RELAY_ARTIFACT_SHA256": OLD_ARTIFACT_SHA if revision else "",
            }
            live = {"latest": "0.2.0", "sealed": True}
            if revision:
                live.update(revision=revision, min=floor)
            live_cfg = {
                "Version": "6",
                "State": "Inactive" if fail == "inactive" else "Active",
                "Runtime": "provided.al2023",
                "Handler": "bootstrap",
                "Architectures": ["arm64"],
                "Environment": {"Variables": env_vars},
            }
            result = subprocess.run(["bash", "-c", STUBS, "offline", str(SCRIPT)], capture_output=True, text=True, timeout=30,
                env=dict(PATH=os.environ["PATH"], RUNNER_TEMP=tmp, GITHUB_REF="refs/heads/main",
                         GITHUB_REPOSITORY="conn-castle/agent-access", GITHUB_REPOSITORY_OWNER_ID="1",
                         GITHUB_REPOSITORY_ID="2", GITHUB_SHA=SHA, GITHUB_JOB="relay", GITHUB_RUN_ID="3",
                         AWS_REGION="us-east-1", AWS_DEFAULT_REGION="us-east-1", DEPLOY_ROLE=role,
                         ROLE=json.dumps({"Role": {"Arn": role, "AssumeRolePolicyDocument": {"Statement": [trust]}}}),
                         PREVIOUS_RELAY=revision if previous is None else previous, ROLLBACK_RELAY=rollback,
                         MIN_CLI_VERSION=required, LIVE_CFG=json.dumps(live_cfg), FAIL=fail,
                         LIVE=json.dumps(live), FINAL=json.dumps(dict(revision=SHA, min=floor or required, sealed=True))))
            calls = (root / "calls").read_text()
            if fail:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn({
                    "trust": "exact immutable repository and relay environment OIDC trust",
                    "unknown": "Unrecognized live relay",
                    "inactive": "Expected an Active Lambda version",
                    "table": "Relay table differs from stack",
                    "blob": "Relay blob bucket differs from stack",
                    "disagree": "Live Lambda and HTTPS release disagree",
                    "failed": "Lambda update failed",
                    "timeout": "Timed out waiting for Lambda update",
                    "drift": "Stack or alias changed during delivery",
                    "rollback": "Lambda alias did not retain the requested version",
                }[fail], result.stderr)
                self.assertEqual("lambda update-alias" in calls, fail == "rollback")
                if fail in ("inactive", "table", "blob", "disagree"):
                    self.assertNotIn("lambda update-function", calls)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("426" in calls, bool(required))
            if revision == SHA and floor == required:
                self.assertNotIn("s3 cp", calls)
                self.assertNotIn("lambda update-function", calls)
                self.assertNotIn("lambda publish-version", calls)
                self.assertNotIn("lambda update-alias", calls)
                return
            self.assertEqual("s3 cp" in calls, revision != SHA)
            self.assertEqual("lambda update-function-code" in calls, revision != SHA)
            self.assertIn("lambda update-function-configuration", calls)
            self.assertIn("lambda publish-version", calls)
            self.assertIn("lambda update-alias", calls)
            env_update = json.loads((root / "env_update.json").read_text())["Variables"]
            self.assertEqual(env_update["RELAY_DYNAMODB_TABLE"], "table")
            self.assertEqual(env_update["RELAY_BLOB_BUCKET"], "blob-bucket")
            self.assertEqual(env_update["RELAY_WS_ENDPOINT"], "https://ws.execute-api.us-east-1.amazonaws.com/prod")
            self.assertEqual(env_update["RELEASE_REVISION"], SHA)
            self.assertEqual(env_update["MIN_CLI_VERSION"], floor or required)
            if revision == SHA:
                self.assertEqual(env_update["RELAY_ARTIFACT_KEY"], OLD_ARTIFACT_KEY)
                self.assertEqual(env_update["RELAY_ARTIFACT_SHA256"], OLD_ARTIFACT_SHA)
            else:
                uploaded_key = (root / "code_key").read_text().strip()
                self.assertEqual(env_update["RELAY_ARTIFACT_KEY"], uploaded_key)
                self.assertRegex(env_update["RELAY_ARTIFACT_SHA256"], r"^[a-f0-9]{64}$")

    def test_bootstrap_floor_activation_and_idempotent_retry(self):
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
        self.deploy(fail="blob")
        self.deploy(fail="disagree")
        self.deploy(fail="failed")
        self.deploy(fail="timeout")
        self.deploy(fail="drift")
        self.deploy(fail="rollback")
