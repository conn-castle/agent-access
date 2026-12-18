"""Offline signing and App Store upload boundaries."""
import hashlib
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
        app_sha1 = "A" * 40
        installer_sha1 = "B" * 40
        for ios, key in [(True, "application-identifier"), (False, "com.apple.application-identifier")]:
            grants = {key: team + "." + bundle}
            if ios:
                grants["aps-environment"] = "production"
            profile = dict(UUID=uuid, Entitlements=grants, TeamIdentifier=[team], ExpirationDate=datetime(2099, 1, 1))
            options = signing.export_options(profile, team, ios)
            self.assertEqual(options["method"], "app-store-connect")
            self.assertEqual(options["destination"], "export")
            self.assertEqual(options["signingStyle"], "manual")
            self.assertEqual(options["provisioningProfiles"], {bundle: uuid})
            self.assertFalse(options["manageAppVersionAndBuildNumber"])
            self.assertFalse(options["testFlightInternalTestingOnly"])
            self.assertEqual(options.get("installerSigningCertificate"), None if ios else "Mac Installer Distribution")

            pinned = signing.export_options(
                profile, team, ios,
                signing_certificate=app_sha1,
                installer_signing_certificate=None if ios else installer_sha1,
            )
            self.assertEqual(pinned["signingCertificate"], app_sha1)
            self.assertEqual(pinned.get("installerSigningCertificate"), None if ios else installer_sha1)
            if not ios:
                with self.assertRaisesRegex(RuntimeError, "Mac Installer Distribution"):
                    signing.export_options(profile, team, False, signing_certificate=app_sha1,
                                           installer_signing_certificate=None)
            with self.assertRaisesRegex(RuntimeError, "APPLE_TEAM_ID"):
                signing.export_options(profile, "invalid", ios)
            profile["UUID"] = "../" + uuid
            with self.assertRaisesRegex(RuntimeError, "UUID"):
                signing.export_options(profile, team, ios)

    def test_distribution_requires_one_matching_certificate_and_valid_identity(self):
        pem = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        app_sha1 = hashlib.sha1(b"abc", usedforsecurity=False).hexdigest().upper()
        installer_sha1 = "1" * 40
        valid_app = f'  1) {app_sha1} "Apple Distribution: Example (TESTTEAM00)"\n'.encode()
        valid_installer = f'  2) {installer_sha1} "3rd Party Mac Developer Installer: Example (TESTTEAM00)"\n'.encode()
        profile = {"DeveloperCertificates": [b"abc"]}

        with patch.object(signing, "run", side_effect=[valid_app, pem]):
            verified = signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", True)
        self.assertEqual(verified["signing"], app_sha1)
        self.assertIsNone(verified["installer"])

        with patch.object(signing, "run", side_effect=[valid_app + valid_installer, pem]):
            verified = signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", False)
        self.assertEqual(verified["signing"], app_sha1)
        self.assertEqual(verified["installer"], installer_sha1)

        wrong_sha1 = f'  1) {"0" * 40} "Apple Distribution: Example (TESTTEAM00)"\n'.encode()
        for identity, cert in [
            (b"", pem), (wrong_sha1, pem), (valid_app, b""), (valid_app, pem * 2),
            (valid_app, pem.replace(b"YWJj", b"YWJk")),
        ]:
            with patch.object(signing, "run", side_effect=[identity, cert]), self.assertRaisesRegex(
                    RuntimeError, "Apple Distribution"):
                signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", True)

        wrong_team = f'  2) {installer_sha1} "3rd Party Mac Developer Installer: Example (OTHERTEAM0)"\n'.encode()
        dup_installer = valid_installer + f'  3) {"2" * 40} "3rd Party Mac Developer Installer: Example (TESTTEAM00)"\n'.encode()
        for identity in (valid_app, valid_app + wrong_team, valid_app + dup_installer):
            with patch.object(signing, "run", side_effect=[identity, pem]), self.assertRaisesRegex(
                    RuntimeError, "Mac Installer Distribution"):
                signing.verify_identities(Path("private"), profile, "profile", "TESTTEAM00", False)

    def test_package_restores_keychains_and_removes_signing_material(self):
        uuid = "abcdef12-3456-7890-abcd-ef1234567890"
        app_sha1, installer_sha1 = "A" * 40, "B" * 40
        xcodebuild_bin = "/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild"
        search = ("/usr/bin/security", "list-keychains", "-d", "user", "-s")
        default = ("/usr/bin/security", "default-keychain", "-d", "user", "-s")

        for platform, failure in [
            ("IOS", None), ("IOS", "import"), ("IOS", "archive"), ("IOS", "-exportArchive"),
            ("MAC_OS", None), ("MAC_OS", "import"), ("MAC_OS", "-exportArchive"),
        ]:
            ios = platform == "IOS"
            scheme = "AgentAccessiOS" if ios else "AgentAccessMac"
            ext = ".ipa" if ios else ".pkg"
            profile_ext = "*.mobileprovision" if ios else "*.provisionprofile"
            credentials = dict(
                APPLE_TEAM_ID="TESTTEAM00", APPLE_SIGNING_PASSWORD="fixture",
                APPLE_DISTRIBUTION_P12="cDEy",
                **({"IOS_APP_STORE_PROFILE": "cHJvZmlsZQ=="} if ios else {
                    "MAC_APP_STORE_PROFILE": "cHJvZmlsZQ==",
                    "MAC_INSTALLER_DISTRIBUTION_P12": "aW5zdA==",
                }),
            )
            grants = ({"application-identifier": "TESTTEAM00.com.conncastle.agentaccess", "aps-environment": "production"}
                      if ios else {"com.apple.application-identifier": "TESTTEAM00.com.conncastle.agentaccess"})
            profile = dict(UUID=uuid, Entitlements=grants, TeamIdentifier=["TESTTEAM00"],
                           ExpirationDate=datetime(2099, 1, 1))
            verified = dict(
                signing=app_sha1, installer=None if ios else installer_sha1,
                names=("Apple Distribution: Jane Doe (TESTTEAM00)",) if ios else (
                    "Apple Distribution: Jane Doe (TESTTEAM00)",
                    "3rd Party Mac Developer Installer: Jane Doe (TESTTEAM00)",
                ),
            )
            captured_plist = {}

            def keychain(command, *args):
                if command == failure:
                    self.assertTrue(any(root.rglob(profile_ext)))
                    raise RuntimeError(failure)

            def build(private, built_scheme, action, *args, redact=()):
                if action == "-exportArchive":
                    captured_plist.update(plistlib.loads((private / "ExportOptions.plist").read_bytes()))
                if action == failure:
                    raise RuntimeError(failure)
                if action == "-exportArchive":
                    (artifact.parent / "unpacked" / (built_scheme + ".app")).mkdir(parents=True)
                    artifact.touch()

            with self.subTest(platform=platform, failure=failure), tempfile.TemporaryDirectory() as tmp, \
                 patch.dict(os.environ, clear=True, HOME=tmp, RUNNER_ENVIRONMENT="github-hosted"), \
                 patch.object(signing, "generate_project"), \
                 patch.object(signing, "verify_identities", return_value=verified), \
                 patch.object(signing, "run") as run, \
                 patch.object(signing, "keychain", side_effect=keychain) as keys, \
                 patch.object(signing, "xcodebuild", side_effect=build), patch.object(signing, "verify_app"):
                root = Path(tmp)
                artifact = root / scheme / f"app{ext}"
                run.side_effect = [
                    plistlib.dumps(profile),
                    (xcodebuild_bin + "\n").encode(),
                    b'"login keychain" "second"',
                    b'"login keychain"\n',
                    None, None, None, None, None, None,
                ]
                if failure:
                    with self.assertRaisesRegex(RuntimeError, failure):
                        signing.package(platform, "0.2.0", 9, credentials, root)
                else:
                    self.assertEqual(signing.package(platform, "0.2.0", 9, credentials, root), artifact)
                chain = keys.call_args_list[0].args[-1]
                keys.assert_called_with("delete-keychain", chain)
                run.assert_has_calls([
                    call(*search, chain),
                    call(*default, chain),
                    call(*search, "login keychain", "second"),
                    call(*default, "login keychain"),
                ])
                if failure is None:
                    self.assertEqual(captured_plist["signingCertificate"], app_sha1)
                    self.assertEqual(captured_plist.get("installerSigningCertificate"),
                                     None if ios else installer_sha1)
                    import_calls = [c.args for c in keys.call_args_list if c.args[0] == "import"]
                    self.assertIn(xcodebuild_bin, import_calls[0])
                    if not ios:
                        self.assertEqual(len(import_calls), 2)
                        for tool in ("/usr/bin/codesign", "/usr/bin/productbuild",
                                     "/usr/bin/productsign", xcodebuild_bin):
                            self.assertIn(tool, import_calls[1])
                    part_calls = [c.args for c in keys.call_args_list if c.args[0] == "set-key-partition-list"]
                    self.assertEqual(len(part_calls), 1)
                    self.assertIn("apple-tool:,apple:,codesign:", part_calls[0])
                self.assertFalse(chain.parent.exists())
                self.assertFalse(list(root.rglob(profile_ext)))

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
            message = str(failure.exception)
            self.assertIn('No signing certificate for "<redacted>"', message)
            self.assertNotIn("canary", message)
            self.assertNotIn("canary", str(run.call_args))

    @patch("subprocess.run")
    def test_xcode_surfaces_sanitized_stderr_and_distribution_logs(self, run):
        sha1 = "FEDCBA9876543210FEDCBA9876543210FEDCBA98"
        uuid = "abcdef12-3456-7890-abcd-ef1234567890"
        with tempfile.TemporaryDirectory() as external_tmp:
            external_log = Path(external_tmp) / "AgentAccessMac_external.xcdistributionlogs"
            external_log.mkdir()
            (external_log / "IDEDistribution.standard.log").write_text(
                "2026-12-18 03:55:32 +0000 [MT] IDEDistribution: Step failed: "
                "Error Domain=IDEFoundationErrorDomain Code=1 "
                "\"productbuild failed with exit code 1\" "
                "UserInfo={teamID='AB12CD34EF', teamName='Jane Doe'}\n"
            )
            verified_oconnor_redact = (
                "AB12CD34EF",
                *signing.identity_redactions(("Apple Distribution: O'Connor LLC (AB12CD34EF)",)),
            )
            default_redact = ("AB12CD34EF", "Jane Doe")
            cases = [
                (
                    "stderr_certs_and_team",
                    (
                        f"error: exportArchive No certificate for team 'AB12CD34EF' matching '{sha1}' found\n"
                        f"error: exportArchive Signing identity \"Apple Distribution: O'Connor LLC (AB12CD34EF)\" expired\n"
                        f"error: exportArchive Profile '{uuid}' mismatched for Mac App Distribution: Jane Doe (AB12CD34EF)\n"
                        f"error: exportArchive Developer ID Installer: Jane Doe (AB12CD34EF) not trusted for user@example.com\n"
                    ).encode(),
                    None,
                    default_redact,
                    "Check the Mac Installer Distribution identity and expiry.",
                    [
                        "No certificate for team '<redacted>' matching '<sha1>' found",
                        'Apple Distribution: <redacted>',
                        "Profile '<uuid>' mismatched for Mac App Distribution: <redacted>",
                        "Developer ID Installer: <redacted> not trusted for <redacted>",
                    ],
                    ["AB12CD34EF", sha1, uuid, "O'Connor", "Connor", "LLC", "Jane Doe", "user@example.com"],
                ),
                (
                    "apostrophe_unquoted_and_single_quoted_with_verified_redact",
                    (
                        "error: exportArchive Signing identity Apple Distribution: O'Connor LLC (AB12CD34EF) expired\n"
                        "error: exportArchive Signing identity 'Apple Distribution: O'Connor LLC (AB12CD34EF)' revoked\n"
                    ).encode(),
                    None,
                    verified_oconnor_redact,
                    "Check Apple Distribution identity, expiry, keychain access and profile match.",
                    [
                        "Signing identity Apple Distribution: <redacted> expired",
                        "Signing identity 'Apple Distribution: <redacted>' revoked",
                    ],
                    ["AB12CD34EF", "O'Connor", "Connor", "LLC"],
                ),
                (
                    "apostrophe_unquoted_and_single_quoted_without_redact",
                    (
                        "error: exportArchive Signing identity Apple Distribution: O'Connor LLC (AB12CD34EF) expired\n"
                        "error: exportArchive Signing identity 'Apple Distribution: O'Connor LLC (AB12CD34EF)' revoked\n"
                    ).encode(),
                    None,
                    (),
                    "Check Apple Distribution identity, expiry, keychain access and profile match.",
                    [
                        "Signing identity Apple Distribution: <redacted> expired",
                        "Signing identity 'Apple Distribution: <redacted>' revoked",
                    ],
                    ["AB12CD34EF", "O'Connor", "Connor", "LLC"],
                ),
                (
                    "distribution_log_in_private",
                    b"** EXPORT FAILED **\n",
                    (
                        "2026-12-18 03:55:31 +0000 [MT] [OPTIONAL] Didn't find embedded provisioning profile\n"
                        "2026-12-18 03:55:31 +0000 [MT] Failed to find an account with App Store Connect access for team teamID='AB12CD34EF'\n"
                        "2026-12-18 03:55:32 +0000 productbuild: error: Cannot write product to "
                        "\"/var/folders/xx/T/tmp123/AgentAccessMac.pkg\". (Could not find appropriate signing identity "
                        "for \u201c3rd Party Mac Developer Installer: Jane Doe (AB12CD34EF)\u201d in keychain at "
                        "\"/private/tmp/signing.keychain-db\".)\n"
                    ),
                    default_redact,
                    "Check the Mac Installer Distribution identity and expiry.",
                    [
                        'productbuild: error: Cannot write product to "<path>".',
                        '3rd Party Mac Developer Installer: <redacted>',
                        'in keychain at "<path>"',
                    ],
                    ["AB12CD34EF", "Jane Doe", "signing.keychain-db", "/var/folders", "Failed to find an account"],
                ),
                (
                    "distribution_log_from_stderr_bundle_path",
                    (
                        f'2026-12-18 03:55:31.000 xcodebuild[1:2] [MT] IDEDistribution: '
                        f'-[IDEDistributionLogging _createLoggingBundleAtPath:]: Created bundle at path "{external_log}".\n'
                        f'** EXPORT FAILED **\n'
                    ).encode(),
                    None,
                    default_redact,
                    "Check the Mac Installer Distribution identity and expiry.",
                    [
                        'productbuild failed with exit code 1',
                        "teamID='<redacted>'",
                        "teamName='<redacted>'",
                    ],
                    ["AB12CD34EF", "Jane Doe", external_tmp],
                ),
            ]
            for label, stderr, dist_log, redact, expected_hint, expected_parts, forbidden in cases:
                with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                    private = Path(tmp)
                    if dist_log is not None:
                        log_dir = private / "AgentAccessMac_2026-12-18.xcdistributionlogs"
                        log_dir.mkdir()
                        (log_dir / "IDEDistribution.standard.log").write_text(dist_log)
                    run.return_value.returncode = 70
                    run.return_value.stdout = b""
                    run.return_value.stderr = stderr
                    with self.assertRaisesRegex(RuntimeError, expected_hint) as failure:
                        signing.xcodebuild(private, "AgentAccessMac", "-exportArchive", redact=redact)
                    message = str(failure.exception)
                    for part in expected_parts:
                        self.assertIn(part, message)
                    for secret in forbidden:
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
