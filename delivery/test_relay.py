"""Exercise the serverless Lambda delivery entry point offline, including digest checks, floor-only restore, and rollback."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).with_name("relay.sh").resolve()
SHA = "a" * 40
OLD = "b" * 40
OLD_ARTIFACT_SHA = "d" * 64
OLD_ARTIFACT_B64 = base64.b64encode(bytes.fromhex(OLD_ARTIFACT_SHA)).decode("ascii")
OLD_ARTIFACT_KEY = f"releases/{OLD}-{OLD_ARTIFACT_SHA}.zip"
STALE_B64 = base64.b64encode(bytes.fromhex("e" * 64)).decode("ascii")


def expected_fake_zip_sha_b64() -> tuple[str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        dst = Path(tmp) / "out.zip"
        with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            info = zipfile.ZipInfo("bootstrap", date_time=(2020, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100755 << 16
            zf.writestr(info, b"fake-arm64-bootstrap")
        digest = hashlib.sha256(dst.read_bytes()).digest()
        return digest.hex(), base64.b64encode(digest).decode("ascii")


NEW_ARTIFACT_SHA, NEW_ARTIFACT_B64 = expected_fake_zip_sha_b64()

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
        code_sha="$LATEST_SHA_B64"
        if [[ -f "$RUNNER_TEMP/code-updated" ]]; then
          if [[ $FAIL == code_mismatch ]]; then
            code_sha="$STALE_B64"
          else
            code_sha="$UPDATED_SHA_B64"
          fi
        fi
        case "$FAIL:$(grep -c '^poll$' "$RUNNER_TEMP/calls")" in
          failed:*) echo '{"LastUpdateStatus":"Failed","CodeSha256":"'"$code_sha"'"}';;
          timeout:*) echo '{"LastUpdateStatus":"InProgress","CodeSha256":"'"$code_sha"'"}';;
          *:1) echo '{"LastUpdateStatus":"InProgress","CodeSha256":"'"$code_sha"'"}';;
          *) echo '{"LastUpdateStatus":"Successful","CodeSha256":"'"$code_sha"'"}';;
        esac
      fi;;
    's3 cp')
      [[ $4 == s3://artifact-bucket/releases/${GITHUB_SHA}-*.zip ]] || exit 1
      echo "$4" > "$RUNNER_TEMP/uploaded_s3_uri";;
    'lambda update-function-code')
      [[ $4 == agent-access-relay && $6 == artifact-bucket ]] || exit 1
      echo "$8" > "$RUNNER_TEMP/code_key"
      touch "$RUNNER_TEMP/code-updated";;
    'lambda update-function-configuration')
      [[ $4 == agent-access-relay && $5 == --description && $7 == --environment && $8 == file://* ]] || exit 1
      echo "$6" > "$RUNNER_TEMP/config_desc"
      cat "${8#file://}" > "$RUNNER_TEMP/env_update.json"
      touch "$RUNNER_TEMP/config-updated";;
    'lambda publish-version')
      [[ $4 == agent-access-relay && $5 == --code-sha256 && $7 == --description ]] || exit 1
      echo "$6" > "$RUNNER_TEMP/pub_code_sha256"
      echo "$8" > "$RUNNER_TEMP/pub_desc"
      if [[ $FAIL == pub_mismatch ]]; then
        echo '{"Version":"7","CodeSha256":"'"$STALE_B64"'"}'
      else
        echo '{"Version":"7","CodeSha256":"'"$6"'"}'
      fi;;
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
    def deploy(self, revision="", floor="", required="", fail="", previous=None, rollback="", bootstrap="", stale_latest=False):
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
            live_code_sha = STALE_B64 if fail == "live_digest" else OLD_ARTIFACT_B64
            live_cfg = {
                "Version": "6",
                "State": "Inactive" if fail == "inactive" else "Active",
                "Runtime": "provided.al2023",
                "Handler": "bootstrap",
                "Architectures": ["arm64"],
                "CodeSha256": live_code_sha,
                "Environment": {"Variables": env_vars},
            }
            latest_sha = STALE_B64 if stale_latest else OLD_ARTIFACT_B64
            updated_sha = OLD_ARTIFACT_B64 if revision == SHA else NEW_ARTIFACT_B64
            result = subprocess.run(["bash", "-c", STUBS, "offline", str(SCRIPT)], capture_output=True, text=True, timeout=30,
                env=dict(PATH=os.environ["PATH"], RUNNER_TEMP=tmp, GITHUB_REF="refs/heads/main",
                         GITHUB_REPOSITORY="conn-castle/agent-access", GITHUB_REPOSITORY_OWNER_ID="1",
                         GITHUB_REPOSITORY_ID="2", GITHUB_SHA=SHA, GITHUB_JOB="relay", GITHUB_RUN_ID="3",
                         AWS_REGION="us-east-1", AWS_DEFAULT_REGION="us-east-1", DEPLOY_ROLE=role,
                         ROLE=json.dumps({"Role": {"Arn": role, "AssumeRolePolicyDocument": {"Statement": [trust]}}}),
                         PREVIOUS_RELAY=revision if previous is None else previous, ROLLBACK_RELAY=rollback,
                         BOOTSTRAP_RELAY=bootstrap,
                         MIN_CLI_VERSION=required, LIVE_CFG=json.dumps(live_cfg), FAIL=fail,
                         LATEST_SHA_B64=latest_sha, UPDATED_SHA_B64=updated_sha, STALE_B64=STALE_B64,
                         LIVE=json.dumps(live), FINAL=json.dumps(dict(revision=SHA, min=floor or required, sealed=True))))
            calls = (root / "calls").read_text()
            if fail:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn({
                    "trust": "exact immutable repository and relay environment OIDC trust",
                    "unknown": "Unrecognized live relay",
                    "missing_rev": "Missing live revision outside initial bootstrap",
                    "bad_bootstrap": "Invalid BOOTSTRAP_RELAY revision",
                    "inactive": "Expected an Active Lambda version",
                    "table": "Relay table differs from stack",
                    "blob": "Relay blob bucket differs from stack",
                    "disagree": "Live Lambda and HTTPS release disagree",
                    "live_digest": "Live Lambda CodeSha256 does not match pinned RELAY_ARTIFACT_SHA256",
                    "code_mismatch": "Deployed Lambda code digest does not match",
                    "pub_mismatch": "Published Lambda version CodeSha256 does not match",
                    "failed": "Lambda update failed",
                    "timeout": "Timed out waiting for Lambda update",
                    "drift": "Stack or alias changed during delivery",
                    "rollback": "Lambda alias did not retain the requested version",
                }[fail], result.stderr)
                self.assertEqual("lambda update-alias" in calls, fail == "rollback")
                if fail in ("inactive", "table", "blob", "disagree", "live_digest"):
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
            self.assertEqual("lambda update-function-code" in calls, revision != SHA or stale_latest)
            self.assertIn("lambda update-function-configuration", calls)
            self.assertIn("lambda publish-version", calls)
            self.assertIn("lambda update-alias", calls)
            env_update = json.loads((root / "env_update.json").read_text())["Variables"]
            self.assertEqual(env_update["RELAY_DYNAMODB_TABLE"], "table")
            self.assertEqual(env_update["RELAY_BLOB_BUCKET"], "blob-bucket")
            self.assertEqual(env_update["RELAY_WS_ENDPOINT"], "https://ws.execute-api.us-east-1.amazonaws.com/prod")
            self.assertEqual(env_update["RELEASE_REVISION"], SHA)
            self.assertEqual(env_update["MIN_CLI_VERSION"], floor or required)
            expected_min = floor or required
            if revision == SHA:
                self.assertEqual(env_update["RELAY_ARTIFACT_KEY"], OLD_ARTIFACT_KEY)
                self.assertEqual(env_update["RELAY_ARTIFACT_SHA256"], OLD_ARTIFACT_SHA)
                self.assertEqual((root / "pub_code_sha256").read_text().strip(), OLD_ARTIFACT_B64)
                self.assertEqual((root / "pub_desc").read_text().strip(), f"delivery rev:{SHA} min:{expected_min} sha256:{OLD_ARTIFACT_SHA}")
                if stale_latest:
                    self.assertEqual((root / "code_key").read_text().strip(), OLD_ARTIFACT_KEY)
            else:
                uploaded_key = (root / "code_key").read_text().strip()
                self.assertEqual(env_update["RELAY_ARTIFACT_KEY"], uploaded_key)
                self.assertEqual(env_update["RELAY_ARTIFACT_SHA256"], NEW_ARTIFACT_SHA)
                self.assertEqual((root / "pub_code_sha256").read_text().strip(), NEW_ARTIFACT_B64)
                self.assertEqual((root / "pub_desc").read_text().strip(), f"delivery rev:{SHA} min:{expected_min} sha256:{NEW_ARTIFACT_SHA}")

    def test_bootstrap_floor_activation_and_idempotent_retry(self):
        self.deploy()
        self.deploy(SHA, required="0.2.0")
        self.deploy(SHA, "0.2.0", "0.2.0")

    def test_floor_only_activation_restores_pinned_code_if_latest_drifted(self):
        self.deploy(SHA, required="0.2.0", stale_latest=True)

    def test_recovery_preserves_stricter_floor(self):
        self.deploy(OLD, "0.3.0", "0.2.0", previous="c" * 40, rollback=OLD)

    def test_bootstrap_at_a_followed_by_activation_at_b(self):
        # Manual bootstrap deployed commit OLD (A) with no delivery/relay/* receipt yet;
        # main advances to SHA (B) during App Review, then first automated delivery deploys B
        # and activation raises the CLI floor to 0.2.0.
        self.deploy(OLD, floor="", required="", previous="", bootstrap=OLD)
        self.deploy(SHA, floor="", required="0.2.0", previous=SHA, bootstrap="")
        # Single-step bootstrap at A straight to activation at B also works cleanly.
        self.deploy(OLD, floor="", required="0.2.0", previous="", bootstrap=OLD)

    def test_fail_closed(self):
        self.deploy(fail="trust")
        self.deploy(OLD, previous="c" * 40, fail="unknown")
        # Unknown live revision still fails even when BOOTSTRAP_RELAY is set.
        self.deploy("f" * 40, previous="", bootstrap=OLD, fail="unknown")
        # Stale BOOTSTRAP_RELAY cannot authorize OLD once a real PREVIOUS_RELAY receipt exists.
        self.deploy(OLD, previous="c" * 40, bootstrap=OLD, fail="unknown")
        # Empty live revision fails when BOOTSTRAP_RELAY is pinned.
        self.deploy("", previous="", bootstrap=OLD, fail="missing_rev")
        # Malformed BOOTSTRAP_RELAY fails closed.
        self.deploy(OLD, previous="", bootstrap="not-a-sha", fail="bad_bootstrap")
        self.deploy(fail="inactive")
        self.deploy(fail="table")
        self.deploy(fail="blob")
        self.deploy(fail="disagree")
        self.deploy(OLD, fail="live_digest")
        self.deploy(SHA, required="0.2.0", stale_latest=True, fail="code_mismatch")
        self.deploy(fail="code_mismatch")
        self.deploy(fail="pub_mismatch")
        self.deploy(fail="failed")
        self.deploy(fail="timeout")
        self.deploy(fail="drift")
        self.deploy(fail="rollback")
