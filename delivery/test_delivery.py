"""Offline policy checks. No deployment credentials or network clients."""
import os
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import apple
import plan


class Planner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = str(Path(tmp.name).resolve())
        # A hook can export repository, index, object and config overrides.
        clean = patch.dict(os.environ, {
            "PATH": os.environ["PATH"], "HOME": root,
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CEILING_DIRECTORIES": str(Path(root).parent),
            "GIT_DIR": root + "/.git", "GIT_WORK_TREE": root,
        }, clear=True)
        clean.start()
        self.addCleanup(clean.stop)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(root)
        plan.run("git", "init", "--template=", "-q")
        self.assertEqual(plan.run("git", "rev-parse", "--show-toplevel"), root)
        self.commit("cli/main.go")
        plan.run("git", "tag", plan.BASE)

    def commit(self, file):
        path = Path(file)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("change")
        plan.run("git", "add", file)
        plan.run("git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "test")
        self.head = plan.run("git", "rev-parse", "HEAD")
        os.environ["GITHUB_SHA"] = self.head

    def test_components_and_skipped_push(self):
        self.commit("apple/Sources/Mac/Panel.swift")
        self.commit("cli/internal_test.go")
        self.commit("web/index.html")
        self.assertEqual({c for c in plan.PATHS if plan.changed(c, plan.BASE)}, {"web", "MAC_OS"})
        self.commit("protocol/agentaccess.proto")
        self.assertEqual({c for c in plan.PATHS if plan.changed(c, plan.BASE)}, set(plan.PATHS))

    def test_formula_renderer_change_only_triggers_cli(self):
        self.commit("internal/renderformula/main.go")
        self.assertEqual({c for c in plan.PATHS if plan.changed(c, plan.BASE)}, {"cli"})

    def test_signing_fix_can_replace_missing_upload_without_releasing_unchanged_apps(self):
        name = "IOS/10-0.2.0-candidate"
        for tag in ("upload/" + name, "missing/" + name + "/1000"):
            plan.run("git", "tag", "delivery/" + tag)
        self.commit("delivery/signing.py")
        self.assertFalse(plan.changed("IOS", plan.BASE))
        source = plan.run("git", "rev-parse", plan.BASE)
        with patch.object(plan, "github", return_value={"object": {"type": "commit", "sha": source}}), \
             patch.object(apple, "api", side_effect=[[], [], [], []]), \
             patch.object(apple, "upload", side_effect=RuntimeError("new upload")) as upload:
            with self.assertRaisesRegex(RuntimeError, "new upload"):
                apple.deliver("app", "group", "IOS", False, False)
            upload.assert_called_once_with("app", "IOS", "0.2.0", 11, "11-0.2.0-candidate")

    def test_stale_and_red(self):
        for main, status in (("other", "success"), (self.head, "failure"), (self.head, None)):
            with patch.object(plan, "github", side_effect=[{"sha": main}, {"workflow_runs": [{"conclusion": status}]}]):
                with self.assertRaises(SystemExit):
                    plan.plan()

    def test_first_and_recovery(self):
        self.commit("protocol/agentaccess.proto")

        def calculate(latest):
            def api(path):
                if path == "commits/main":
                    return {"sha": self.head}
                if path.startswith("actions/workflows/"):
                    return {"workflow_runs": [{"conclusion": "success", "id": 1}]}
                if path == "actions/runs/1/jobs":
                    return {"jobs": [{"name": name, "conclusion": "success"} for name in
                                     ("Go, Infra, and GoReleaser (Linux)", "Go Checks and Apple Suite (macOS)")]}
                if path.startswith("git/ref/"):
                    return {"object": {"type": "commit", "sha": plan.run("git", "rev-parse", "refs/" + path[8:])}}
                self.assertEqual(path, "releases/latest")
                return {"tag_name": latest}
            with patch.object(plan, "github", side_effect=api):
                return plan.plan()
        plan.run("git", "tag", "delivery/public/MAC_OS/8")
        initial = calculate(plan.BASE)
        self.assertEqual(initial["website"], "web")
        self.assertTrue(initial["first"])
        self.assertEqual(initial["tag"], "v0.2.0")
        self.assertEqual(initial["minimum"], "")
        plan.run("git", "tag", "v0.2.0")
        self.assertEqual(calculate(plan.BASE)["tag"], "v0.2.0")
        plan.run("git", "tag", "delivery/formula/v0.2.0")
        recovery = calculate("v0.2.0")
        self.assertTrue(recovery["first"])
        self.assertEqual(recovery["tag"], "")
        self.assertEqual(recovery["minimum"], "0.2.0")
        plan.run("git", "tag", "delivery/activated/2")
        plan.run("git", "tag", "delivery/relay/2")
        self.commit("web/index.html")
        result = calculate("v0.2.0")
        self.assertFalse(result["first"] or result["relay"] or result["tag"])
        self.assertTrue(result["web"])
        self.assertEqual(result["relay_sha"], plan.run("git", "rev-parse", "delivery/relay/2"))
        self.assertNotEqual(result["relay_sha"], self.head)
        prior = result["relay_sha"]
        self.commit("relay/bad.go")
        latest_relay = self.head
        plan.run("git", "tag", "delivery/relay/4")
        self.commit("cli/update.go")
        cli_only = calculate("v0.2.0")
        self.assertEqual(cli_only["rollback_relay"], "")
        self.assertEqual(cli_only["relay_sha"], latest_relay)
        self.commit("relay/fix.go")
        fixed = calculate("v0.2.0")
        self.assertEqual(fixed["previous_relay"], latest_relay)
        self.assertEqual(fixed["rollback_relay"], prior)
        self.assertEqual(fixed["relay_sha"], self.head)

    def test_infra_gate(self):
        self.commit("infra/lib/stack.ts")
        with self.assertRaisesRegex(SystemExit, "VERIFIED_INFRA_TREE"):
            plan.verify_infra()
        os.environ["VERIFIED_INFRA_TREE"] = plan.run("git", "rev-parse", "HEAD:infra")
        self.commit("infra/test/stack.test.ts")
        plan.verify_infra()
        self.commit("infra/cdk.json")
        with self.assertRaisesRegex(SystemExit, "VERIFIED_INFRA_TREE"):
            plan.verify_infra()
        self.assertFalse(plan.changed("relay", plan.BASE))
        self.commit("relay/fix.go")
        with self.assertRaisesRegex(SystemExit, "VERIFIED_INFRA_TREE"):
            plan.verify_infra()
        os.environ["VERIFIED_INFRA_TREE"] = plan.run("git", "rev-parse", "HEAD:infra")
        plan.verify_infra()
        self.assertTrue(plan.changed("relay", plan.BASE))

    def test_cli_versions(self):
        plan.run("git", "tag", "v0.2.1")
        self.commit("cli/feature.go")
        self.assertEqual(plan.bump("v0.2.1"), "v0.2.2")
        self.commit("protocol/agentaccess.proto")
        self.assertEqual(plan.bump("v0.2.1"), "v0.3.0")

    def test_floor_and_required_jobs(self):
        self.assertEqual(plan.minimum("0.12.0", "0.2.0"), "0.12.0")
        self.assertEqual(plan.minimum("", "0.2.0"), "0.2.0")
        with self.assertRaises(ValueError):
            plan.minimum("bad", "")
        with patch.object(plan, "github", side_effect=[{"workflow_runs": [{"id": 1, "conclusion": "success"}]},
                                                      {"jobs": []}]), self.assertRaises(SystemExit):
            plan.require_ci(self.head)

    def test_stale_receipt(self):
        with patch.object(plan, "github", return_value={"object": {"type": "commit", "sha": "wrong"}}):
            with self.assertRaises(SystemExit):
                plan.verified_source(plan.BASE)

    def test_bootstrap_relay_revision_baseline_until_first_receipt(self):
        self.commit("protocol/agentaccess.proto")
        bootstrap_sha = self.head
        # main advances during App Review (commit B) without any delivery/relay/* receipt yet.
        self.commit("web/index.html")
        head_b = self.head

        def api(path):
            if path == "commits/main":
                return {"sha": head_b}
            if path.startswith("actions/workflows/"):
                return {"workflow_runs": [{"conclusion": "success", "id": 1}]}
            if path == "actions/runs/1/jobs":
                return {"jobs": [{"name": name, "conclusion": "success"} for name in
                                 ("Go, Infra, and GoReleaser (Linux)", "Go Checks and Apple Suite (macOS)")]}
            if path.startswith("git/ref/"):
                return {"object": {"type": "commit", "sha": plan.run("git", "rev-parse", "refs/" + path[8:])}}
            self.assertEqual(path, "releases/latest")
            return {"tag_name": plan.BASE}

        with patch.dict(os.environ, BOOTSTRAP_RELAY_REVISION=bootstrap_sha), \
             patch.object(plan, "github", side_effect=api):
            planned = plan.plan()
        self.assertTrue(planned["relay"])
        self.assertEqual(planned["previous_relay"], "")
        self.assertEqual(planned["bootstrap_relay"], bootstrap_sha)
        self.assertEqual(planned["relay_sha"], head_b)

        # Malformed or non-ancestor BOOTSTRAP_RELAY_REVISION fails closed.
        for bad in ("not-a-sha", "0" * 40):
            with patch.dict(os.environ, BOOTSTRAP_RELAY_REVISION=bad), \
                 patch.object(plan, "github", side_effect=api):
                with self.assertRaises(SystemExit):
                    plan.plan()

        # Once the first verified delivery/relay/* receipt is recorded at B,
        # BOOTSTRAP_RELAY_REVISION is ignored permanently.
        plan.run("git", "tag", "delivery/relay/3")
        with patch.dict(os.environ, BOOTSTRAP_RELAY_REVISION=bootstrap_sha), \
             patch.object(plan, "github", side_effect=api):
            after_receipt = plan.plan()
        self.assertFalse(after_receipt["relay"])
        self.assertEqual(after_receipt["previous_relay"], head_b)
        self.assertEqual(after_receipt["bootstrap_relay"], "")
        self.assertEqual(after_receipt["relay_sha"], head_b)


class Apple(unittest.TestCase):
    def test_api_http_error_redacts_resource_id_and_query(self):
        path = "builds/sample-build/buildBetaDetail?cursor=sample-page"
        body = BytesIO(b'{"errors":[{"code":"FORBIDDEN"},{"code":"NOT_AUTHORIZED"}]}')
        error = HTTPError(path, 403, "Forbidden", {}, body)
        with patch.dict("sys.modules", jwt=Mock(encode=Mock(return_value="offline"))), \
             patch.object(apple, "urlopen", side_effect=error), self.assertRaises(RuntimeError) as raised:
            apple.api(path)
        self.assertEqual(str(raised.exception),
                         "ASC GET builds/{id}/buildBetaDetail: 403 ['FORBIDDEN', 'NOT_AUTHORIZED']")

    def test_one_platform_or_mismatched_build_never_activates(self):
        with patch.dict(os.environ, FIRST_READERS="ios,mac"):
            for ios, mac, expected in [(None, "mac", False), ("ios", None, False),
                                       ("ios", "different", False), ("ios", "mac", True)]:
                readers = [v and (v, "source") for v in (ios, mac)]
                self.assertEqual(apple.ready(readers, True), expected)
                self.assertEqual(apple.ready(readers, False), bool(ios and mac))

    def test_approval_without_public_download_is_insufficient(self):
        with patch.object(apple, "api", return_value=[{"attributes": {"downloadable": False}}]):
            self.assertIsNone(apple.public_reader("app", "MAC_OS"))

    def test_downloadable_reader_requires_current_state_and_receipt(self):
        attrs = {"appVersionState": "READY_FOR_DISTRIBUTION", "versionString": "0.2.0", "downloadable": True}
        record = {"id": "store", "attributes": attrs}
        with patch.object(apple, "api", side_effect=[[record], {"attributes": {"version": "8"}}]), \
             patch.object(apple, "receipts", side_effect=[["delivery/IOS/8-0.2.0-candidate"], []]), \
             patch.object(apple, "verified_source", return_value="source"), patch.object(apple, "mark") as mark:
            self.assertEqual(apple.public_reader("app", "IOS"), ("8-0.2.0-candidate", "source"))
            mark.assert_not_called()
        attrs["appVersionState"] = "IN_REVIEW"
        with patch.object(apple, "api", return_value=[record]):
            self.assertIsNone(apple.public_reader("app", "IOS"))

    def test_reject_ineligible_binaries(self):
        for field, value in [("processingState", "INVALID"), ("expired", True),
                             ("buildAudienceType", "INTERNAL_ONLY")]:
            attrs = dict(processingState="VALID", expired=False, buildAudienceType="APP_STORE_ELIGIBLE")
            attrs[field] = value
            with patch.object(apple, "lookup", return_value={"attributes": attrs}):
                with self.assertRaises(RuntimeError):
                    apple.qualify("app", "group", "IOS", "0.2.0", 8)

    def test_submit_exact_build_and_automatic_release(self):
        with patch.object(apple, "api", side_effect=[[], {"id": "version"},
                          [{"attributes": {"description": "Agent Access"}}], {"id": "binary"},
                          {"id": "review"}, {}, {"attributes": {"state": "WAITING_FOR_REVIEW"}}]) as api:
            apple.submit(*apple.prepare_review("app", "MAC_OS", [], "0.2.0", "binary"))
            create = api.call_args_list[1].args[2]
            self.assertEqual(create["attributes"]["releaseType"], "AFTER_APPROVAL")
            self.assertEqual(create["relationships"]["build"]["data"]["id"], "binary")
            self.assertTrue(api.call_args.args[2]["attributes"]["submitted"])

    def test_in_review(self):
        with patch.object(apple, "api", return_value=[{"attributes": {"state": "IN_REVIEW"}}]) as api:
            self.assertIsNone(apple.prepare_review("app", "IOS", [], "0.2.0", "binary"))
            self.assertEqual(api.call_count, 1)

    def test_mac_review_does_not_block_ios_promotion(self):
        mac = [{"id": "existing", "attributes": {"versionString": "0.1.0", "appVersionState": "IN_REVIEW"}}]
        ios = {"attributes": {"version": "9", "expirationDate": "2030-01-01T00:00:00Z"}}
        with patch.object(apple, "guard"), patch.object(apple, "submit") as submit, \
             patch.object(apple, "api", side_effect=[[], [ios], [], [ios], mac, []]), \
             patch.object(apple, "receipts", side_effect=[["delivery/IOS/9-0.2.0-candidate"], [], [], []]), \
             patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark, \
             patch.object(apple, "qualify", return_value="qualified") as qualify, patch("builtins.print") as output, \
             patch.object(apple, "prepare_review", return_value=("IOS", "0.2.0", "review")) as prepare:
            apple.deliver_platforms("app", "group", dict(first=False, IOS=False, MAC_OS=True), True, True)
            upload.assert_called_once_with("app", "MAC_OS", "0.2.0", 8, "8-0.2.0-candidate")
            qualify.assert_any_call("app", "group", "MAC_OS", "0.2.0", 8, distribute=True)
            mark.assert_called_once_with("MAC_OS/8-0.2.0-candidate")
            prepare.assert_called_once_with("app", "IOS", [], "0.2.0", "qualified")
            submit.assert_called_once_with("IOS", "0.2.0", "review")
            self.assertIn("::warning::MAC_OS", output.call_args.args[0])

    def test_first_promotion_checks_both_ids_before_any_draft(self):
        def stored(state, number):
            attrs = dict(appVersionState=state, versionString="0.1.0" if number == "7" else "0.2.0", downloadable=True)
            return [[{"id": "v", "attributes": attrs}], {"id": "mac", "attributes": {"version": number}}]

        review, public = "IN_REVIEW", "READY_FOR_DISTRIBUTION"
        for ios, mac, responses, count in [
            ("", "mac", [], 0), ("ios", "", [], 0), ("other", "mac", [], 0), ("ios", "older", [], 0),
            ("ios", "mac", [], 2), ("ios", "mac", [[]], 0), ("ios", "other", stored(review, "8"), 0),
            ("ios", "mac", stored(review, "7"), 0), ("ios", "mac", stored(public, "7"), 0),
            ("ios", "mac", stored(review, "9"), 0),
            ("ios", "mac", stored(review, "8"), 1), ("ios", "mac", stored(public, "8"), 1),
        ]:
            inputs = dict(tested_ios_build_id=ios, tested_mac_os_build_id=mac)
            candidates = [("IOS", [], "0.2.0", "ios"), None if responses else ("MAC_OS", [], "0.2.0", "mac")]
            tag = "delivery/MAC_OS/8-0.2.0-candidate"
            with self.subTest(inputs=inputs, responses=responses), patch.multiple(
                apple, guard=Mock(), dispatch_inputs=Mock(return_value=inputs), deliver=Mock(side_effect=candidates),
                api=Mock(side_effect=responses), receipts=Mock(return_value=[tag]), verified_source=Mock(),
                prepare_review=Mock(return_value=("review",)), submit=Mock(),
            ):
                with nullcontext() if count else self.assertRaisesRegex(RuntimeError, "build ID"):
                    apple.deliver_platforms("app", "group", dict(first=True, IOS=False, MAC_OS=False), True, True)
                self.assertEqual([c.args[-1] for c in apple.prepare_review.call_args_list], ["ios", "mac"][:count])
                self.assertEqual(apple.submit.call_count, count)
                if count == 1:
                    apple.verified_source.assert_called_once_with(tag)

    def test_no_partial_submission(self):
        plan = dict(first=False, IOS=True, MAC_OS=True)
        with patch.object(apple, "guard"), patch.object(apple, "submit") as submit, \
             patch.object(apple, "deliver", side_effect=[("ios",), ("mac",)]), \
             patch.object(apple, "prepare_review", side_effect=[("ios",), RuntimeError("bad Mac draft")]):
            with self.assertRaisesRegex(RuntimeError, "bad Mac draft"):
                apple.deliver_platforms("app", "group", plan, True, True)
            submit.assert_not_called()

    def test_refresh_and_promotion(self):
        for days, published, refresh, submit in [(16, True, False, False), (15, True, True, False),
                                                 (40, False, False, True)]:
            expiry = datetime.now(timezone.utc) + timedelta(days=days)
            version = "0.2.0" if published else "0.1.0"
            store = [{"id": "store", "attributes": {"versionString": version,
                                                      "appVersionState": "READY_FOR_DISTRIBUTION"}}]
            build = {"attributes": {"expirationDate": expiry.isoformat(), "version": "9"}}
            with patch.object(apple, "api", side_effect=[store, [build], [], [build]]), \
                 patch.object(apple, "receipts", side_effect=[["delivery/IOS/9-0.2.0-candidate"], []]), \
                 patch.object(apple, "guard"), patch.object(apple, "mark") as mark, \
                 patch.object(apple, "upload") as upload, patch.object(apple, "qualify", return_value="qualified"):
                candidate = apple.deliver("app", "group", "IOS", False, True)
                self.assertEqual(upload.called, refresh)
                self.assertEqual(bool(candidate), submit)
                if refresh:
                    mark.assert_called_with("IOS/10-0.2.1-refresh")
                if submit:
                    self.assertEqual(candidate[-1], "qualified")

    def test_group_relationship_and_delayed_visibility(self):
        group = {"id": "group", "attributes": {"isInternalGroup": True, "name": "testing", "hasAccessToAllBuilds": False}}
        valid = {"id": "build", "attributes": {"processingState": "VALID", "expired": False,
                                              "buildAudienceType": "APP_STORE_ELIGIBLE"}}
        detail = {"attributes": {"internalBuildState": "IN_BETA_TESTING"}}
        with patch.dict(os.environ, BETA_GROUP="testing"), patch.object(apple.time, "sleep"), \
             patch.object(apple, "lookup", return_value=valid), \
             patch.object(apple, "api", side_effect=[[group], [], None, [], [valid], detail]) as api:
            gid = apple.internal_group("app")
            self.assertEqual(apple.qualify("app", gid, "IOS", "0.2.0", 8, distribute=True), "build")
            self.assertEqual([c.args[0] for c in api.call_args_list], [
                "apps/app/betaGroups", "betaGroups/group/builds", "betaGroups/group/relationships/builds",
                "betaGroups/group/builds", "betaGroups/group/builds", "builds/build/buildBetaDetail"])
            self.assertTrue(all(not c.kwargs for c in api.call_args_list))

        group["attributes"]["hasAccessToAllBuilds"] = True
        waiting = {"attributes": {"internalBuildState": "READY_FOR_BETA_TESTING"}}
        with patch.dict(os.environ, BETA_GROUP="testing"), patch.object(apple.time, "sleep"), \
             patch.object(apple, "lookup", return_value=valid), \
             patch.object(apple, "api", side_effect=[[group], [], [valid], waiting, [valid], detail]) as api:
            self.assertEqual(apple.qualify("app", apple.internal_group("app"), "IOS", "0.2.0", 8,
                                           distribute=True), "build")
            self.assertTrue(all(len(c.args) == 1 for c in api.call_args_list))
            self.assertEqual(api.call_count, 6)

    def test_active_review_allows_testflight_without_mutating_review(self):
        cases = [
            ("0.1.0", "IN_REVIEW", [], False, "0.2.0", 8, None),
            ("0.1.0", "IN_REVIEW", [], True, "0.2.0", 8, None),
            ("0.2.0", "IN_REVIEW", [], True, "0.2.1", 9, None),
            ("0.1.0", "READY_FOR_DISTRIBUTION", [{"attributes": {"state": "IN_REVIEW"}}], True, "0.2.0", 8, None),
            ("0.1.0", "REJECTED", [], False, None, None, "rejected"),
            ("0.1.0", "READY_FOR_DISTRIBUTION", [{"attributes": {"state": "READY_FOR_REVIEW"}}], False, None, None, "unfinished"),
            ("0.1.0", "READY_FOR_DISTRIBUTION", [{"attributes": {"state": "UNRESOLVED_ISSUES"}}], False, None, None, "unfinished"),
        ]
        for current, state, reviews, promote, version, number, error in cases:
            versions = [{"id": "version", "attributes": {"versionString": current, "appVersionState": state}}]
            builds = [{"attributes": {"version": str((number or 8) - 1)}}]
            responses = [versions, builds] + ([reviews] if state == "READY_FOR_DISTRIBUTION" else []) + ([[]] if not error else [])
            with self.subTest(current=current, state=state, reviews=reviews, promote=promote), \
                 patch.object(apple, "api", side_effect=responses) as api, \
                 patch.object(apple, "receipts", return_value=[]), \
                 patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark, \
                 patch.object(apple, "qualify", return_value="tf-build") as qualify, \
                 patch("builtins.print") as output:
                if error:
                    with self.assertRaisesRegex(RuntimeError, error):
                        apple.deliver("app", "group", "MAC_OS", True, promote)
                    upload.assert_not_called()
                    mark.assert_not_called()
                else:
                    self.assertIsNone(apple.deliver("app", "group", "MAC_OS", True, promote))
                    self.assertIsNone(apple.public_reader("app", "MAC_OS"))
                    self.assertTrue(all(len(c.args) == 1 for c in api.call_args_list))
                    upload.assert_called_once_with("app", "MAC_OS", version, number, f"{number}-{version}-candidate")
                    qualify.assert_called_once_with("app", "group", "MAC_OS", version, number, distribute=True)
                    mark.assert_called_once_with(f"MAC_OS/{number}-{version}-candidate")
                    warnings = [c.args[0] for c in output.call_args_list if str(c.args[0]).startswith("::warning::")]
                    self.assertEqual(len(warnings), int(promote))

    def test_tested_beta_held_during_review_and_promoted_when_clear(self):
        tag = "delivery/MAC_OS/8-0.2.0-candidate"
        for state, current, days, promote, expected_upload, expected_promote, expected_warn in [
            ("IN_REVIEW", "0.1.0", 40, False, False, False, 0),
            ("IN_REVIEW", "0.1.0", 40, True, False, False, 1),
            ("IN_REVIEW", "0.1.0", 15, True, True, False, 1),
            ("IN_REVIEW", "0.2.0", 40, True, False, False, 0),
            ("READY_FOR_DISTRIBUTION", "0.1.0", 40, True, False, True, 0),
        ]:
            expiry = datetime.now(timezone.utc) + timedelta(days=days)
            versions = [{"id": "v", "attributes": {"versionString": current, "appVersionState": state}}]
            build = {"attributes": {"version": "8", "expirationDate": expiry.isoformat()}}
            responses = [versions, [build]] + ([[]] if state == "READY_FOR_DISTRIBUTION" else []) + [[build]]
            with self.subTest(state=state, current=current, days=days, promote=promote), \
                 patch.object(apple, "api", side_effect=responses), \
                 patch.object(apple, "receipts", side_effect=[[tag], []]), \
                 patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark, \
                 patch.object(apple, "qualify", return_value="mac-8"), patch("builtins.print") as output:
                candidate = apple.deliver("app", "group", "MAC_OS", False, promote)
                self.assertEqual(upload.called, expected_upload)
                self.assertEqual(bool(candidate), expected_promote)
                if expected_upload:
                    upload.assert_called_once_with("app", "MAC_OS", "0.2.0", 9, "9-0.2.0-candidate")
                    mark.assert_called_once_with("MAC_OS/9-0.2.0-candidate")
                if expected_promote:
                    self.assertEqual((candidate[0], candidate[2], candidate[3]), ("MAC_OS", "0.2.0", "mac-8"))
                warnings = [c.args[0] for c in output.call_args_list if str(c.args[0]).startswith("::warning::")]
                self.assertEqual(len(warnings), expected_warn)

        # First promotion blocks both drafts while Mac 0.1.0 (7) is IN_REVIEW, then promotes both once clear.
        ios = {"attributes": {"version": "10", "expirationDate": "2030-01-01T00:00:00Z"}}
        mac_build = {"attributes": {"version": "8", "expirationDate": "2030-01-01T00:00:00Z"}}
        inputs = dict(tested_ios_build_id="ios-10", tested_mac_os_build_id="mac-8")
        for state, promoted in [("IN_REVIEW", False), ("READY_FOR_DISTRIBUTION", True)]:
            mac_versions = [{"id": "m", "attributes": {"versionString": "0.1.0", "appVersionState": state}}]
            extra = [[], [mac_build]] if promoted else [[mac_build], mac_versions, {"id": "mac-7", "attributes": {"version": "7"}}]
            with self.subTest(first_promotion_state=state), patch.multiple(
                apple, guard=Mock(), dispatch_inputs=Mock(return_value=inputs),
                api=Mock(side_effect=[[], [ios], [], [ios], mac_versions, [mac_build], *extra]),
                receipts=Mock(side_effect=[["delivery/IOS/10-0.2.0-candidate"], [], [tag], []]),
                qualify=Mock(side_effect=["ios-10", "mac-8"]),
                prepare_review=Mock(side_effect=[("IOS", "0.2.0", "r1"), ("MAC_OS", "0.2.0", "r2")]), submit=Mock(),
            ):
                with nullcontext() if promoted else self.assertRaisesRegex(RuntimeError, "build ID"):
                    apple.deliver_platforms("app", "group", dict(first=True, IOS=False, MAC_OS=False), True, True)
                self.assertEqual([c.args[-1] for c in apple.prepare_review.call_args_list], ["ios-10", "mac-8"] if promoted else [])
                self.assertEqual(apple.submit.call_count, 2 if promoted else 0)

    def test_upload_recovery_during_active_review(self):
        reservation = "delivery/upload/MAC_OS/8-0.2.0-candidate"
        reviewing = [{"id": "version", "attributes": {"versionString": "0.1.0", "appVersionState": "IN_REVIEW"}}]
        with patch.object(apple, "api", side_effect=[reviewing, [{"attributes": {"version": "8"}}]]), \
             patch.object(apple, "verified_source", return_value="src"), \
             patch.object(apple, "receipts", side_effect=[[], [reservation]]), \
             patch.object(apple, "qualify", return_value="mac-8") as qualify, \
             patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark:
            self.assertIsNone(apple.deliver("app", "group", "MAC_OS", True, True))
            qualify.assert_called_once_with("app", "group", "MAC_OS", "0.2.0", "8", distribute=True, recovering=True)
            upload.assert_not_called()
            mark.assert_called_once_with("MAC_OS/8-0.2.0-candidate", reservation)

        with patch.dict(os.environ, RETRY_UPLOAD="MAC_OS/8-0.2.0-candidate"), \
             patch.object(apple, "api", side_effect=[reviewing, [{"attributes": {"version": "8"}}]]), \
             patch.object(apple, "verified_source", return_value="src"), \
             patch.object(apple, "receipts", side_effect=[[], [reservation]]), \
             patch.object(apple, "qualify", side_effect=[apple.UnusableBuild("failed"), "mac-9"]), \
             patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark, \
             patch("builtins.print") as output:
            self.assertIsNone(apple.deliver("app", "group", "MAC_OS", False, True))
            upload.assert_called_once_with("app", "MAC_OS", "0.2.0", 9, "9-0.2.0-candidate")
            mark.assert_called_once_with("MAC_OS/9-0.2.0-candidate")
            self.assertIn("::warning::MAC_OS", output.call_args.args[0])

    def test_resume_upload_during_newer_merge(self):
        reservation = "delivery/upload/IOS/10-0.2.0-candidate"
        with patch.object(apple, "api", side_effect=[[], [], []]), patch.object(apple, "verified_source"), \
             patch.object(apple, "receipts", side_effect=[[], [reservation]]), \
             patch.object(apple, "qualify"), patch.object(apple, "upload") as upload, \
             patch.object(apple, "mark") as mark:
            apple.deliver("app", "group", "IOS", True, True)
            upload.assert_not_called()
            mark.assert_called_once_with("IOS/10-0.2.0-candidate", reservation)

    def test_supersede_only_terminal_upload_with_new_platform_source(self):
        reservation = "delivery/upload/IOS/10-0.2.0-candidate"
        for state, expired, corrected in [("INVALID", False, False), ("INVALID", False, True), ("VALID", True, True)]:
            failed = {"attributes": {"version": "10", "processingState": state, "expired": expired}}
            with patch.object(apple, "api", side_effect=[[], [failed], [], [failed]]), \
                 patch.object(apple, "receipts", side_effect=[["delivery/IOS/9-0.2.0-candidate"], [reservation]]), \
                 patch.object(apple, "verified_source", return_value="reserved"), patch.object(apple, "mark") as mark, \
                 patch.object(apple, "source_changed", return_value=corrected) as changed, \
                 patch.object(apple, "upload", side_effect=RuntimeError("stop before upload")) as upload:
                with self.assertRaisesRegex(RuntimeError, "stop before upload" if corrected else "corrected source"):
                    apple.deliver("app", "group", "IOS", True, True)
                self.assertEqual(changed.call_args.args[:2], ("IOS", "reserved"))
                mark.assert_not_called()
                if corrected:
                    upload.assert_called_once_with("app", "IOS", "0.2.0", 11, "11-0.2.0-candidate")
                else:
                    upload.assert_not_called()

    def test_missing_upload_requires_grace_and_correction_or_exact_retry(self):
        retry = "IOS/10-0.2.0-candidate"
        reservation = "delivery/upload/" + retry
        observation = "missing/" + retry + "/1000"
        for now, correction, requested, expected in [
            (1000, True, "", "absent"), (4599, False, retry, "grace"),
            (4600, False, "IOS/9-0.2.0-candidate", "corrected source"),
            (4600, False, retry, "new upload"), (4600, True, "", "new upload"),
        ]:
            observations = [] if now == 1000 else ["delivery/" + observation]
            with patch.dict(os.environ, RETRY_UPLOAD=requested), patch.object(apple.time, "time", return_value=now), \
                 patch.object(apple, "api", side_effect=[[], [], [], []]), patch.object(apple, "mark") as mark, \
                 patch.object(apple, "receipts", side_effect=[[], [reservation], observations]), \
                 patch.object(apple, "verified_source", return_value="source"), \
                 patch.object(apple, "source_changed", return_value=correction), \
                 patch.object(apple, "upload", side_effect=RuntimeError("new upload")) as upload:
                with self.assertRaisesRegex(RuntimeError, expected):
                    apple.deliver("app", "group", "IOS", True, False)
                if not observations:
                    mark.assert_called_once_with(observation, reservation)
                else:
                    mark.assert_not_called()
                if expected == "new upload":
                    upload.assert_called_once_with("app", "IOS", "0.2.0", 11, "11-0.2.0-candidate")
                else:
                    upload.assert_not_called()

    def test_processing_is_never_missing(self):
        retry = "IOS/10-0.2.0-candidate"
        build = {"attributes": {"processingState": "PROCESSING", "version": "10"}}
        with patch.dict(os.environ, RETRY_UPLOAD=retry), patch.object(apple, "verified_source"), \
             patch.object(apple, "receipts", side_effect=[[], ["delivery/upload/" + retry]]), \
             patch.object(apple, "api", side_effect=[[], [build], [], [build]]), \
             patch.object(apple, "upload") as upload, patch.object(apple, "mark") as mark, \
             patch.object(apple.time, "sleep", side_effect=AssertionError("unexpected polling")):
            with self.assertRaisesRegex(RuntimeError, "processing"):
                apple.deliver("app", "group", "IOS", True, True)
            upload.assert_not_called()
            mark.assert_not_called()

    def test_reviewed_copy_only(self):
        loc = {"id": "en", "type": "appStoreVersionLocalizations", "attributes": {
            "locale": "en-US", "description": "Run brew install --cask conn-castle/tap/agent-access"}}
        with patch.dict(os.environ, RELEASE_NOTES="unreviewed"), patch.object(apple, "api", side_effect=[[loc], {}]) as api:
            apple.metadata("draft", "MAC_OS", "0.2.0", True)
            attrs = api.call_args.args[2]["attributes"]
            self.assertIn("Stop", attrs["whatsNew"])
            self.assertNotIn("unreviewed", attrs["whatsNew"])
            self.assertEqual(attrs["description"], "Run brew install conn-castle/tap/agent-access")
        loc["attributes"]["whatsNew"] = "stale"
        with patch.object(apple, "api", return_value=[loc]), self.assertRaises(RuntimeError):
            apple.metadata("draft", "IOS", "0.2.0", True)
