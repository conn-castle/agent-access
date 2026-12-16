"""Offline signing and App Store upload boundaries."""
import os
import plistlib
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import call, patch

import apple
import signing


class Signing(unittest.TestCase):
    def test_manual_profile_lookup_preserves_uuid(self):
        team, bundle = "TESTTEAM00", "com.conncastle.agentaccess"
        uuid = "abcdef12-3456-7890-abcd-ef1234567890"
        for ios, key in [(True, "application-identifier"), (False, "com.apple.application-identifier")]:
            grants = {key: team + "." + bundle}
            if ios:
                grants["aps-environment"] = "production"
            profile = dict(UUID=uuid, Entitlements=grants, TeamIdentifier=[team], ExpirationDate=datetime(2099, 1, 1))
            options = signing.export_options(profile, team, ios)
            self.assertEqual(options["provisioningProfiles"], {bundle: uuid})
            self.assertEqual(options.get("installerSigningCertificate"), None if ios else "Mac Installer Distribution")
            with self.assertRaisesRegex(RuntimeError, "APPLE_TEAM_ID"):
                signing.export_options(profile, "invalid", ios)
            profile["UUID"] = "../" + uuid
            with self.assertRaisesRegex(RuntimeError, "UUID"):
                signing.export_options(profile, team, ios)

    def test_distribution_requires_one_matching_certificate_and_valid_identity(self):
        valid = b'"Apple Distribution: Example (TESTTEAM00)"'
        pem = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        profile = {"DeveloperCertificates": [b"abc"]}
        with patch.object(signing, "run", side_effect=[valid, pem]):
            signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", True)
        for identity, cert in [(b"", pem), (valid, b""), (valid, pem * 2), (valid, pem.replace(b"YWJj", b"YWJk"))]:
            with patch.object(signing, "run", side_effect=[identity, cert]), self.assertRaisesRegex(
                    RuntimeError, "Apple Distribution"):
                signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", True)

    def test_package_restores_keychains_and_removes_signing_material(self):
        credentials = dict(APPLE_TEAM_ID="TESTTEAM00", APPLE_SIGNING_PASSWORD="fixture",
                           IOS_APP_STORE_PROFILE="cHJvZmlsZQ==", APPLE_DISTRIBUTION_P12="cDEy")
        search = ("/usr/bin/security", "list-keychains", "-d", "user", "-s")

        def keychain(command, *args):
            if command == failure:
                self.assertTrue(any(root.rglob("*.mobileprovision")))
                raise RuntimeError(failure)

        def build(private, scheme, action, *args):
            if action == failure:
                raise RuntimeError(failure)
            if action == "-exportArchive":
                (artifact.parent / "unpacked" / (scheme + ".app")).mkdir(parents=True)
                artifact.touch()

        for failure in (None, "import", "archive", "-exportArchive"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp, \
                 patch.dict(os.environ, clear=True, HOME=tmp, RUNNER_ENVIRONMENT="github-hosted"), \
                 patch.object(signing, "generate_project"), patch.object(signing, "verify_identities"), \
                 patch.object(signing, "export_options", return_value={}), patch.object(signing, "run") as run, \
                 patch.object(signing, "keychain", side_effect=keychain) as keys, \
                 patch.object(signing, "xcodebuild", side_effect=build), patch.object(signing, "verify_app"):
                root = Path(tmp)
                artifact = root / "AgentAccessiOS/app.ipa"
                run.side_effect = [plistlib.dumps({"UUID": "fixture"}), b'"login keychain" "second"', None, None, None]
                if failure:
                    with self.assertRaisesRegex(RuntimeError, failure):
                        signing.package("IOS", "0.2.0", 9, credentials, root)
                else:
                    self.assertEqual(signing.package("IOS", "0.2.0", 9, credentials, root), artifact)
                chain = keys.call_args_list[0].args[-1]
                keys.assert_called_with("delete-keychain", chain)
                run.assert_has_calls([call(*search, chain), call(*search, "login keychain", "second")])
                self.assertFalse(chain.parent.exists())
                self.assertFalse(list(root.rglob("*.mobileprovision")))

    def test_signed_ios_requires_profile_production_push_and_original_keychain(self):
        team, bundle = "TESTTEAM00", "com.conncastle.agentaccess"
        info = dict(CFBundleIdentifier=bundle, CFBundleVersion="9", CFBundleShortVersionString="0.2.0")
        app_id = team + "." + bundle
        entitlements = {"application-identifier": app_id, "keychain-access-groups": [app_id],
                        "com.apple.developer.team-identifier": team, "aps-environment": "production",
                        "com.apple.developer.applesignin": ["Default"],
                        "com.apple.developer.usernotifications.time-sensitive": True}
        with tempfile.TemporaryDirectory() as tmp, patch.object(signing, "run") as codesign:
            app = Path(tmp)
            (app / "Info.plist").write_bytes(plistlib.dumps(info))
            codesign.return_value = plistlib.dumps(entitlements)
            with self.assertRaisesRegex(RuntimeError, "embedded"):
                signing.verify_app(app, True, "0.2.0", 9, team)
            (app / "embedded.mobileprovision").write_bytes(b"fixture")
            signing.verify_app(app, True, "0.2.0", 9, team)
            for key, value in [("keychain-access-groups", ["other"]), ("aps-environment", "development")]:
                codesign.return_value = plistlib.dumps({**entitlements, key: value})
                with self.assertRaisesRegex(RuntimeError, key):
                    signing.verify_app(app, True, "0.2.0", 9, team)

    @patch.dict(os.environ, clear=True, APPLE_SIGNING_PASSWORD="canary", GH_TOKEN="canary")
    @patch("subprocess.run")
    def test_xcode_reports_cause_without_disclosing_identity(self, run):
        run.return_value.returncode = 70
        run.return_value.stdout = b""
        run.return_value.stderr = b'error: exportArchive No signing certificate for "canary"'
        for action in ("archive", "-exportArchive"):
            with self.assertRaisesRegex(RuntimeError, "Apple Distribution") as failure:
                signing.xcodebuild(Path("private"), "App", action)
            self.assertNotIn("canary", str(failure.exception))
            self.assertNotIn("canary", str(run.call_args))

    def test_failed_or_stale_package_never_reserves(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, RUNNER_TEMP=tmp), \
             patch.object(apple, "mark") as mark, patch.object(apple, "guard") as guard, \
             patch.object(apple, "package") as package, patch.object(apple, "api") as api:
            artifact = Path(tmp) / "app.ipa"
            artifact.touch()
            package.side_effect = [RuntimeError("export"), artifact]
            with self.assertRaisesRegex(RuntimeError, "export"):
                apple.upload("app", "IOS", "0.2.0", 9, "9-0.2.0-candidate")
            guard.side_effect = [None, SystemExit("stale")]
            with self.assertRaisesRegex(SystemExit, "stale"):
                apple.upload("app", "IOS", "0.2.0", 9, "9-0.2.0-candidate")
            mark.assert_not_called()
            api.assert_not_called()

    def test_commit_checksums_actual_uploaded_bytes(self):
        parts = [dict(url="https://upload.invalid/part", method="PUT", offset=i, length=2,
                      requestHeaders=[{"name": "Part", "value": str(i)}]) for i in (2, 0)]
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, RUNNER_TEMP=tmp), \
             patch.object(apple, "guard"), patch.object(apple, "mark") as mark, \
             patch.object(apple, "package", return_value=Path(tmp) / "app.pkg") as package, \
             patch.object(apple, "api") as api, patch.object(apple, "urlopen") as put:
            package.return_value.write_bytes(b"abcd")
            api.side_effect = [{"id": "build"}, {"id": "file", "attributes": {"uploadOperations": parts}},
                               {"attributes": {"assetDeliveryState": {"state": "COMPLETE"}}}]
            apple.upload("app", "MAC_OS", "0.2.0", 9, "9-0.2.0-candidate")
            mark.assert_called_once_with("upload/MAC_OS/9-0.2.0-candidate")
            requests = [call.args[0] for call in put.call_args_list]
            self.assertEqual([(r.data, r.get_header("Part")) for r in requests], [(b"ab", "0"), (b"cd", "2")])
            self.assertTrue(all(r.method == "PUT" and not r.has_header("Authorization") for r in requests))
            self.assertEqual(api.call_args_list[1].args[2]["attributes"]["uti"], "com.apple.pkg")
            checksum = {"algorithm": "MD5", "hash": "e2fc714c4727ee9395f324cd2e7f331f"}
            self.assertEqual(api.call_args.args, ("buildUploadFiles/file", "PATCH", {
                "type": "buildUploadFiles", "id": "file",
                "attributes": {"uploaded": True, "sourceFileChecksums": {"file": checksum}}}))
