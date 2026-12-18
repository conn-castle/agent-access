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


UUID = "abcdef12-3456-7890-abcd-ef1234567890"
APP_SHA1 = "A9993E364706816ABA3E25717850C26C9CD0D89D"  # SHA-1 of b"abc"
PEM = (
    f"SHA-256 hash: {'0' * 64}\n"
    f"SHA-1 hash: {APP_SHA1}\n"
    "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
).encode()
INSTALLER_SHA1 = "B" * 40
APP = f'  1) {APP_SHA1} "Apple Distribution: Example (TESTTEAM00)"\n'.encode()
INSTALLER = f'  2) {INSTALLER_SHA1} "3rd Party Mac Developer Installer: Example (TESTTEAM00)"\n'.encode()


def store_profile(ios):
    key = "application-identifier" if ios else "com.apple.application-identifier"
    aps = "aps-environment" if ios else "com.apple.developer.aps-environment"
    grants = {key: "TESTTEAM00.com.conncastle.agentaccess", aps: "production",
              "com.apple.developer.usernotifications.time-sensitive": True}
    return dict(UUID=UUID, Entitlements=grants, TeamIdentifier=["TESTTEAM00"],
                ExpirationDate=datetime(2099, 1, 1), DeveloperCertificates=[b"abc"])


class Signing(unittest.TestCase):
    def test_rejects_invalid_team_and_profile_path(self):
        profile = store_profile(True)
        with self.assertRaisesRegex(RuntimeError, "APPLE_TEAM_ID"):
            signing.validate_profile(profile, "invalid", True)
        profile["UUID"] = "../" + UUID
        with self.assertRaisesRegex(RuntimeError, "UUID"):
            signing.validate_profile(profile, "TESTTEAM00", True)

        for ios, aps_key in ((True, "aps-environment"), (False, "com.apple.developer.aps-environment")):
            self.assertEqual(signing.validate_profile(store_profile(ios), "TESTTEAM00", ios), UUID)
            for key, bad_value in ((aps_key, "development"), (aps_key, None),
                                   ("com.apple.developer.usernotifications.time-sensitive", False),
                                   ("com.apple.developer.usernotifications.time-sensitive", None)):
                bad = store_profile(ios)
                if bad_value is None:
                    bad["Entitlements"].pop(key)
                else:
                    bad["Entitlements"][key] = bad_value
                with self.subTest(ios=ios, key=key, bad_value=bad_value), self.assertRaisesRegex(
                        RuntimeError, "capabilities"):
                    signing.validate_profile(bad, "TESTTEAM00", ios)

    def test_distribution_requires_one_matching_certificate_and_valid_identity(self):
        quoted_app = f'  1) {APP_SHA1} "Apple Distribution: LLC "Example" (TESTTEAM00)"\n'.encode()
        with patch.object(signing, "run", side_effect=[quoted_app, PEM]):
            certificates, subjects = signing.verify_identities(
                Path("private"), store_profile(True), "profile", "TESTTEAM00", True)
        self.assertEqual(certificates, {"signingCertificate": APP_SHA1})
        self.assertIn('LLC "Example"', subjects)

        wrong_hash = APP.replace(APP_SHA1.encode(), b"0" * 40)
        untrusted = APP.rstrip() + b" (CSSMERR_TP_NOT_TRUSTED)\n"
        missing_hash = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        for identity, cert in [(b"", PEM), (wrong_hash, PEM), (untrusted, PEM),
                               (APP, b""), (APP, missing_hash), (APP, PEM * 2)]:
            with patch.object(signing, "run", side_effect=[identity, cert]), self.assertRaisesRegex(
                    RuntimeError, "Apple Distribution"):
                signing.verify_identities(Path("private"), store_profile(True), "profile", "TESTTEAM00", True)
        with patch.object(signing, "run", side_effect=[APP, PEM]), self.assertRaisesRegex(
                RuntimeError, "Apple Distribution"):
            signing.verify_identities(Path("private"), {"DeveloperCertificates": []}, "profile", "TESTTEAM00", True)

        for installer in (b"", INSTALLER.replace(b"TESTTEAM00", b"OTHERTEAM0"), INSTALLER * 2):
            with patch.object(signing, "run", side_effect=[APP + installer, PEM]), self.assertRaisesRegex(
                    RuntimeError, "Mac Installer Distribution"):
                signing.verify_identities(Path("private"), store_profile(False), "profile", "TESTTEAM00", False)

    def test_package_pins_certificates_and_restores_keychains(self):
        credentials = dict(APPLE_TEAM_ID="TESTTEAM00", APPLE_SIGNING_PASSWORD="fixture",
                           IOS_APP_STORE_PROFILE="cHJvZmlsZQ==", MAC_APP_STORE_PROFILE="cHJvZmlsZQ==",
                           APPLE_DISTRIBUTION_P12="cDEy", MAC_INSTALLER_DISTRIBUTION_P12="aW5zdA==")
        search = ("/usr/bin/security", "list-keychains", "-d", "user", "-s")
        default = ("/usr/bin/security", "default-keychain", "-d", "user", "-s")
        xcodebuild = "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild"

        def tool(binary, command, *args, **kwargs):
            return responses.get(command)

        def keychain(command, *args):
            if command == failure:
                self.assertTrue(any(root.rglob(profile_ext)))
                raise RuntimeError(failure)

        def build(private, scheme, action, *args, redact):
            self.assertIn("Example", redact)
            if action == failure:
                raise RuntimeError(failure)
            if action == "-exportArchive":
                plist = args[args.index("-exportOptionsPlist") + 1]
                options = plistlib.loads(plist.read_bytes())
                self.assertEqual(options["method"], "app-store-connect")
                self.assertEqual(options["destination"], "export")
                self.assertEqual(options["signingStyle"], "manual")
                self.assertEqual(options["provisioningProfiles"], {"com.conncastle.agentaccess": UUID})
                self.assertFalse(options["manageAppVersionAndBuildNumber"])
                self.assertFalse(options["testFlightInternalTestingOnly"])
                self.assertEqual(options["signingCertificate"], APP_SHA1)
                self.assertEqual(options.get("installerSigningCertificate"), None if ios else INSTALLER_SHA1)
                (artifact.parent / "unpacked" / (scheme + ".app")).mkdir(parents=True)
                artifact.touch()

        for platform, failure in [("IOS", None), ("MAC_OS", None), ("MAC_OS", "import"),
                                  ("IOS", "archive"), ("MAC_OS", "-exportArchive")]:
            with self.subTest(platform=platform, failure=failure), tempfile.TemporaryDirectory() as tmp, \
                 patch.dict(os.environ, clear=True, HOME=tmp, RUNNER_ENVIRONMENT="github-hosted"), \
                 patch.object(signing, "generate_project"), patch.object(signing, "run", side_effect=tool) as run, \
                 patch.object(signing, "keychain", side_effect=keychain) as keys, \
                 patch.object(signing, "xcodebuild", side_effect=build), patch.object(signing, "verify_app"):
                root = Path(tmp)
                ios = platform == "IOS"
                responses = {
                    "cms": plistlib.dumps(store_profile(ios)), "--find": xcodebuild.encode(),
                    "list-keychains": b'"login keychain" "second"', "default-keychain": b'"login keychain"',
                    "find-identity": APP if ios else APP + INSTALLER, "find-certificate": PEM,
                }
                profile_ext = "*.mobileprovision" if ios else "*.provisionprofile"
                artifact = root / ("AgentAccessiOS/app.ipa" if ios else "AgentAccessMac/app.pkg")
                if failure:
                    with self.assertRaisesRegex(RuntimeError, failure):
                        signing.package(platform, "0.2.0", 9, credentials, root)
                else:
                    self.assertEqual(signing.package(platform, "0.2.0", 9, credentials, root), artifact)
                    imports = [c.args for c in keys.call_args_list if c.args[0] == "import"]
                    self.assertEqual(len(imports), 1 if ios else 2)
                    self.assertIn(xcodebuild, imports[0])
                    if not ios:
                        for tool_path in ("/usr/bin/codesign", "/usr/bin/productbuild",
                                          "/usr/bin/productsign", xcodebuild):
                            self.assertIn(tool_path, imports[1])
                    partition, = [c.args for c in keys.call_args_list if c.args[0] == "set-key-partition-list"]
                    self.assertIn("apple-tool:,apple:,codesign:", partition)
                chain = keys.call_args_list[0].args[-1]
                keys.assert_called_with("delete-keychain", chain)
                run.assert_has_calls([call(*search, chain), call(*default, chain)])
                run.assert_has_calls([call(*search, "login keychain", "second"), call(*default, "login keychain")])
                self.assertFalse(chain.parent.exists())
                self.assertFalse(list(root.rglob(profile_ext)))

    def test_signed_apps_require_profile_production_push_and_original_keychain(self):
        team, bundle = "TESTTEAM00", "com.conncastle.agentaccess"
        info = dict(CFBundleIdentifier=bundle, CFBundleVersion="9", CFBundleShortVersionString="0.2.0")
        app_id = team + "." + bundle
        cases = [
            (True, "Info.plist", "embedded.mobileprovision", "aps-environment", {
                "application-identifier": app_id, "keychain-access-groups": [app_id],
                "com.apple.developer.team-identifier": team, "aps-environment": "production",
                "com.apple.developer.applesignin": ["Default"],
                "com.apple.developer.usernotifications.time-sensitive": True,
            }),
            (False, "Contents/Info.plist", "Contents/embedded.provisionprofile",
             "com.apple.developer.aps-environment", {
                 "com.apple.application-identifier": app_id, "keychain-access-groups": [app_id],
                 "com.apple.developer.team-identifier": team,
                 "com.apple.developer.aps-environment": "production",
                 "com.apple.developer.applesignin": ["Default"],
                 "com.apple.developer.usernotifications.time-sensitive": True,
                 "com.apple.security.app-sandbox": True, "com.apple.security.network.client": True,
                 "com.apple.security.network.server": True,
             }),
        ]
        for ios, info_rel, profile_rel, aps_key, entitlements in cases:
            with self.subTest(ios=ios), tempfile.TemporaryDirectory() as tmp, patch.object(signing, "run") as codesign:
                app = Path(tmp)
                info_path = app / info_rel
                info_path.parent.mkdir(parents=True, exist_ok=True)
                info_path.write_bytes(plistlib.dumps(info))
                codesign.return_value = plistlib.dumps(entitlements)
                with self.assertRaisesRegex(RuntimeError, "embedded"):
                    signing.verify_app(app, ios, "0.2.0", 9, team)
                (app / profile_rel).write_bytes(b"fixture")
                signing.verify_app(app, ios, "0.2.0", 9, team)
                for key, value in [("keychain-access-groups", ["other"]), (aps_key, "development"),
                                   ("com.apple.developer.usernotifications.time-sensitive", False)]:
                    codesign.return_value = plistlib.dumps({**entitlements, key: value})
                    with self.assertRaisesRegex(RuntimeError, key):
                        signing.verify_app(app, ios, "0.2.0", 9, team)

    @patch.dict(os.environ, clear=True, APPLE_SIGNING_PASSWORD="canary", GH_TOKEN="canary")
    @patch("subprocess.run")
    def test_xcode_reports_cause_without_disclosing_identity(self, run):
        run.return_value.returncode = 70
        run.return_value.stdout = b""
        run.return_value.stderr = b'error: exportArchive No signing certificate for "canary"'
        for action in ("archive", "-exportArchive"):
            with self.assertRaisesRegex(RuntimeError, "Apple Distribution") as failure:
                signing.xcodebuild(Path("private"), "App", action)
            message = str(failure.exception)
            self.assertIn('No signing certificate for "<redacted>"', message)
            self.assertNotIn("canary", message)
            self.assertNotIn("canary", str(run.call_args))

    @patch("subprocess.run")
    def test_xcode_redacts_certificate_subjects_and_identifiers(self, run):
        run.return_value.returncode = 70
        run.return_value.stderr = (
            f"error: No certificate for team 'AB12CD34EF' matching '{APP_SHA1}' found\n"
            f"error: Profile '{UUID}' mismatched for Mac App Distribution: Jane Doe (AB12CD34EF)\n"
        ).encode()
        run.return_value.stdout = (
            b'error: Developer ID Installer: Jane Doe (AB12CD34EF) not trusted for user@example.com\n'
            b'error: Signing identity "Apple Distribution: O\'Connor LLC (AB12CD34EF)" expired\n'
        )
        with self.assertRaisesRegex(RuntimeError, "Mac Installer Distribution") as failure:
            signing.xcodebuild(Path("private"), "App", "-exportArchive")
        message = str(failure.exception)
        self.assertIn("No certificate for team '<redacted>' matching '<sha1>' found", message)
        self.assertIn("Profile '<uuid>' mismatched for Mac App Distribution: <redacted>", message)
        self.assertIn("Developer ID Installer: <redacted> not trusted for <redacted>", message)
        self.assertIn('"Apple Distribution: <redacted>" expired', message)
        for secret in ("AB12CD34EF", APP_SHA1, UUID, "Connor", "LLC", "Jane Doe", "user@example.com"):
            self.assertNotIn(secret, message)

    @patch("subprocess.run")
    def test_xcode_redacts_apostrophes_with_and_without_verified_subjects(self, run):
        name = "Apple Distribution: O'Connor LLC (AB12CD34EF)"
        run.return_value.returncode = 70
        run.return_value.stdout = b""
        run.return_value.stderr = (f"error: Signing identity {name} expired\n"
                                   f"error: Signing identity '{name}' revoked").encode()
        for redact in ((), signing.identity_redactions([name])):
            with self.assertRaisesRegex(RuntimeError, "Check Apple Distribution") as failure:
                signing.xcodebuild(Path("private"), "App", "-exportArchive", redact=redact)
            message = str(failure.exception)
            self.assertIn("Signing identity Apple Distribution: <redacted> expired", message)
            self.assertIn("Signing identity 'Apple Distribution: <redacted>' revoked", message)
            for secret in ("AB12CD34EF", "Connor", "LLC"):
                self.assertNotIn(secret, message)

    @patch("subprocess.run")
    def test_xcode_collects_private_and_reported_distribution_logs(self, run):
        with tempfile.TemporaryDirectory() as tmp:
            private = Path(tmp) / "private"
            local = private / "App.xcdistributionlogs"
            external = Path(tmp) / "external.xcdistributionlogs"
            local.mkdir(parents=True)
            external.mkdir()
            (local / "IDEDistribution.standard.log").write_text(
                "Failed to find an account with App Store Connect access for team 'AB12CD34EF'\n"
                '2026-12-18 03:55:32 +0000 productbuild: error: Cannot write product to "/var/folders/T/app.pkg". '
                'Could not find signing identity for “3rd Party Mac Developer Installer: Jane Doe (AB12CD34EF)” '
                'in keychain at "/private/tmp/signing.keychain-db".\n'
            )
            (external / "IDEDistribution.standard.log").write_text(
                "Step failed: productbuild failed with exit code 1 UserInfo={teamID='AB12CD34EF', teamName='O'Connor'}\n"
            )
            run.return_value.returncode = 70
            run.return_value.stdout = b""
            run.return_value.stderr = f'Created bundle at path "{external}".\n** EXPORT FAILED **\n'.encode()
            with self.assertRaisesRegex(RuntimeError, "Mac Installer Distribution") as failure:
                signing.xcodebuild(private, "App", "-exportArchive")
            message = str(failure.exception)
            self.assertIn("productbuild failed with exit code 1", message)
            self.assertIn("teamID='<redacted>', teamName='<redacted>'", message)
            self.assertIn('productbuild: error: Cannot write product to "<path>".', message)
            self.assertIn('3rd Party Mac Developer Installer: <redacted>', message)
            self.assertIn('in keychain at "<path>"', message)
            for secret in ("AB12CD34EF", "Jane Doe", "Connor", tmp, "signing.keychain-db",
                           "/var/folders", "Failed to find an account"):
                self.assertNotIn(secret, message)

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
