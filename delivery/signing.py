"""Manual App Store archive and export on a clean GitHub-hosted Mac."""
import base64
import json
import os
import plistlib
import re
import secrets
import shlex
import ssl
import subprocess
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

BUNDLE = "com.conncastle.agentaccess"


def tool_env():
    # Build tools and their children need neither Actions tokens nor signing secrets.
    names = ("HOME", "PATH", "USER", "LANG", "TMPDIR", "DEVELOPER_DIR", "RUNNER_TEMP")
    return {k: os.environ[k] for k in names if k in os.environ}


def run(*args, data=None):
    # Distribution tools can echo identity details. Keep diagnostics to the
    # operation and status, including when security rejects its stdin.
    result = subprocess.run(args, input=data, capture_output=True, env=tool_env())
    if result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exited {result.returncode}")
    return result.stdout


def keychain(command, *args):
    # One command per security process so EOF returns that command's status.
    # security -i parses double quotes and backslash escapes on stdin.
    def quote(arg):
        if not str(arg).isprintable():
            raise ValueError("Invalid control character in signing input")
        return '"' + str(arg).replace('\\', '\\\\').replace('"', '\\"') + '"'

    line = command + " " + " ".join(map(quote, args)) + "\n"
    try:
        run("/usr/bin/security", "-i", data=line.encode())
    except RuntimeError as error:
        raise RuntimeError(f"Signing keychain failed during {command}") from error


def decoded(credentials, name):
    try:
        return base64.b64decode(credentials[name].strip(), validate=True)
    except ValueError:
        raise RuntimeError(f"Invalid base64 in {name}") from None


def export_options(profile, team, ios):
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise RuntimeError("Invalid APPLE_TEAM_ID")
    grants = profile["Entitlements"]
    identifier = "application-identifier" if ios else "com.apple.application-identifier"
    if (profile["TeamIdentifier"] != [team] or grants.get(identifier) != team + "." + BUNDLE
            or "ProvisionedDevices" in profile or profile.get("ProvisionsAllDevices")
            or grants.get("get-task-allow") or grants.get("com.apple.security.get-task-allow")
            or profile["ExpirationDate"].replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
            or (ios and grants.get("aps-environment") != "production")):
        raise RuntimeError("Check App Store profile identity, expiry and capabilities")
    uuid = profile["UUID"]
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid, re.I):
        raise RuntimeError("Invalid App Store profile UUID")
    options = dict(method="app-store-connect", destination="export", teamID=team,
                   signingStyle="manual", signingCertificate="Apple Distribution",
                   provisioningProfiles={BUNDLE: uuid}, manageAppVersionAndBuildNumber=False,
                   testFlightInternalTestingOnly=False)
    if not ios:
        options["installerSigningCertificate"] = "Mac Installer Distribution"
    return options


def generate_project(private, scheme, options):
    # Override XcodeGen's iPhone Developer identity only on this app's Release
    # target. Global xcodebuild overrides also reach Swift package targets.
    generator = Path(os.environ["RUNNER_TEMP"]) / "tools/bin/xcodegen"
    if not generator.is_file():
        run("/bin/bash", "delivery/xcodegen.sh")
    config = private / "Signing.xcconfig"
    config.write_text(f"DEVELOPMENT_TEAM = {options['teamID']}\nCODE_SIGN_STYLE = Manual\n"
                      f"PROVISIONING_PROFILE_SPECIFIER = {options['provisioningProfiles'][BUNDLE]}\n")
    target = {"configFiles": {"Release": str(config)},
              "settings": {"configs": {"Release": {"CODE_SIGN_IDENTITY": options["signingCertificate"]}}}}
    spec = private / "project.json"
    spec.write_text(json.dumps({"include": [{"path": str(Path("apple/project.yml").resolve()), "relativePaths": False}],
                                "targets": {scheme: target}}))
    run(generator, "generate", "--spec", spec, "--project-root", "apple", "--project", "apple")


def xcodebuild(private, scheme, action, *args):
    # Keep Xcode diagnostics private. Raw output can contain signing identities.
    result = subprocess.run(["xcodebuild", "-quiet", action, *args], cwd="apple",
                            env=dict(tool_env(), TMPDIR=str(private)), capture_output=True)
    if result.returncode:
        detail = (result.stderr + result.stdout).lower()
        if b"entitlement" in detail or b"capability" in detail:
            hint = "Compare the release entitlements with the App Store profile capabilities."
        elif b"installer" in detail:
            hint = "Check the Mac Installer Distribution identity and expiry."
        elif b"certificate" in detail or b"identity" in detail or b"keychain" in detail:
            hint = "Check Apple Distribution identity, expiry, keychain access and profile match."
        elif b"profile" in detail:
            hint = "Check the platform profile UUID, team and App ID."
        else:
            hint = "Check the hosted Xcode version, archive and export options."
        raise RuntimeError(f"{scheme} {action} failed (xcodebuild {result.returncode}). {hint}")


def verify_identities(chain, profile, profile_key, team, ios):
    # A certificate alone need not have a usable private key. Require a valid
    # identity and exactly one Apple Distribution certificate in this keychain.
    valid = run("/usr/bin/security", "find-identity", "-v", chain)
    pem = run("/usr/bin/security", "find-certificate", "-a", "-c", "Apple Distribution:", "-p", chain)
    if pem.count(b"-----BEGIN CERTIFICATE-----") != 1:
        raise RuntimeError("Expected exactly one Apple Distribution certificate in the signing keychain")
    if (b'"Apple Distribution:' not in valid
            or ssl.PEM_cert_to_DER_cert(pem.decode("ascii")) not in profile["DeveloperCertificates"]):
        raise RuntimeError(f"No valid Apple Distribution identity matches {profile_key}")
    if not ios and not any(b"3rd Party Mac Developer Installer:" in line and team.encode() in line
                           for line in valid.splitlines()):
        raise RuntimeError("Check Mac Installer Distribution identity, team and expiry")


def package(platform, version, number, credentials, tmp):
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("App Store signing requires a fresh GitHub-hosted runner")
    ios = platform == "IOS"
    scheme, destination = ("AgentAccessiOS", "iOS") if ios else ("AgentAccessMac", "macOS")
    archive = tmp / f"{scheme}.xcarchive"
    output = tmp / scheme
    profile_key = "IOS_APP_STORE_PROFILE" if ios else "MAC_APP_STORE_PROFILE"
    identities = {"APPLE_DISTRIBUTION_P12": ["-T", "/usr/bin/codesign"]}
    if not ios:
        identities["MAC_INSTALLER_DISTRIBUTION_P12"] = ["-T", "/usr/bin/productbuild", "-T", "/usr/bin/productsign"]
    for key in [profile_key, *identities, "APPLE_SIGNING_PASSWORD", "APPLE_TEAM_ID"]:
        if not credentials[key]:
            raise RuntimeError(f"Missing apple environment secret {key}")

    team = credentials["APPLE_TEAM_ID"]
    raw = decoded(credentials, profile_key)
    profile = plistlib.loads(run("/usr/bin/security", "cms", "-D", data=raw))
    options = export_options(profile, team, ios)

    profiles = Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    installed = profiles / (profile["UUID"] + (".mobileprovision" if ios else ".provisionprofile"))
    with TemporaryDirectory(dir=tmp) as directory, ExitStack() as cleanup:
        private = Path(directory)
        generate_project(private, scheme, options)
        plist = private / "ExportOptions.plist"
        plist.write_bytes(plistlib.dumps(options))
        installed.touch(mode=0o600, exist_ok=False)
        cleanup.callback(installed.unlink)
        installed.write_bytes(raw)

        # Make only the export identities discoverable, then restore the runner.
        search = ("/usr/bin/security", "list-keychains", "-d", "user")
        prior = shlex.split(run(*search).decode())
        chain = private / "signing.keychain-db"
        password = secrets.token_hex(32)
        keychain("create-keychain", "-p", password, chain)
        cleanup.callback(keychain, "delete-keychain", chain)
        cleanup.callback(run, *search, "-s", *prior)
        run(*search, "-s", chain)
        keychain("set-keychain-settings", "-lut", "3600", chain)
        keychain("unlock-keychain", "-p", password, chain)
        for name, access in identities.items():
            p12 = private / "identity.p12"
            p12.touch(mode=0o600, exist_ok=False)
            p12.write_bytes(decoded(credentials, name))
            keychain("import", p12, "-k", chain, "-f", "pkcs12", "-x",
                     "-P", credentials["APPLE_SIGNING_PASSWORD"], *access)
            p12.unlink()
        keychain("set-key-partition-list", "-s", "-S", "apple-tool:,apple:", "-k", password, chain)
        verify_identities(chain, profile, profile_key, team, ios)

        xcodebuild(private, scheme, "archive", "-scheme", scheme, "-configuration", "Release",
                   "-destination", "generic/platform=" + destination, "-archivePath", archive,
                   "-derivedDataPath", private / "DerivedData",
                   "MARKETING_VERSION=" + version, f"CURRENT_PROJECT_VERSION={number}")
        xcodebuild(private, scheme, "-exportArchive", "-archivePath", archive,
                   "-exportOptionsPlist", plist, "-exportPath", output)

    artifact, = output.glob("*.ipa" if ios else "*.pkg")
    unpacked = output / "unpacked"
    if ios:
        run("/usr/bin/ditto", "-x", "-k", artifact, unpacked)
    else:
        run("/usr/sbin/pkgutil", "--check-signature", artifact)
        run("/usr/sbin/pkgutil", "--expand-full", artifact, unpacked)
    signed, = unpacked.rglob(f"{scheme}.app")
    verify_app(signed, ios, version, number, team)
    return artifact


def verify_app(signed, ios, version, number, team):
    requirement = f'anchor apple generic and identifier "{BUNDLE}" and certificate leaf[subject.OU] = "{team}"'
    run("/usr/bin/codesign", "--verify", "--strict", "-R", "-", signed, data=requirement.encode())
    embedded = signed / ("embedded.mobileprovision" if ios else "Contents/embedded.provisionprofile")
    if not embedded.is_file() or not embedded.stat().st_size:
        raise RuntimeError(f"Missing embedded provisioning profile in {signed.name}")
    info = plistlib.loads((signed / ("Info.plist" if ios else "Contents/Info.plist")).read_bytes())
    if (info["CFBundleIdentifier"], info["CFBundleShortVersionString"], info["CFBundleVersion"]) != (
            BUNDLE, version, str(number)):
        raise RuntimeError(f"Unexpected {signed.name} bundle or build version")
    actual = plistlib.loads(run("/usr/bin/codesign", "-d", "--xml", "--entitlements", "-", signed))
    app_id = team + "." + BUNDLE
    required = {"com.apple.developer.team-identifier": team, "keychain-access-groups": [app_id],
                "com.apple.developer.applesignin": ["Default"]}
    if ios:
        required.update({"application-identifier": app_id, "aps-environment": "production",
                         "com.apple.developer.usernotifications.time-sensitive": True})
    else:
        required.update({"com.apple.application-identifier": app_id, "com.apple.security.app-sandbox": True,
                         "com.apple.security.network.client": True, "com.apple.security.network.server": True})
    if actual.get("get-task-allow") or actual.get("com.apple.security.get-task-allow"):
        raise RuntimeError(f"Unexpected debugger access in {signed.name}")
    for key, value in required.items():
        if actual.get(key) != value:
            raise RuntimeError(f"Unexpected {key} entitlement in {signed.name}")
