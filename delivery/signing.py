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
CERT_PREFIXES = (
    "Apple Distribution",
    "Apple Development",
    "3rd Party Mac Developer Installer",
    "3rd Party Mac Developer Application",
    "Mac App Distribution",
    "Mac Installer Distribution",
    "Developer ID Application",
    "Developer ID Installer",
    "iPhone Distribution",
    "iPhone Developer",
    "Mac Developer",
)
IDENTITY_LINE = re.compile(r'\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.+)"\s*')
CERT_SHA1 = re.compile(r"^SHA-1 hash:\s*([0-9A-Fa-f]{40})\s*$", re.M)
PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----[\sA-Za-z0-9+/=]+-----END CERTIFICATE-----")
DIST_LOG_PATH = re.compile(r'Created bundle at path "([^"]+\.xcdistributionlogs)"')
TIMESTAMP_PREFIX = re.compile(
    r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:\s+[+-]\d{4})?\s+(?:xcodebuild\[\d+:\d+\]\s+)?"
)
BANNER_LINE = re.compile(r"^\*\*\s+[A-Z ]+FAILED\s+\*\*$")
ERROR_LINE = re.compile(
    r"\b(?:error|failed|errsec\w*|cssmerr\w*|no signing|no certificate|not found|invalid|missing|"
    r"denied|cannot|could not|unable to|rejected|expired|mismatch|untrusted|"
    r"interaction is not allowed|nslocalizeddescription|nslocalizedrecoverysuggestion|"
    r"nslocalizedfailurereason|errordomain|fatal)\b|(?:productbuild|productsign|codesign):|Error Domain=",
    re.I,
)
DIST_LOG_NOISE = re.compile(
    r"\[OPTIONAL\]|Failed to find an account with App Store Connect access|"
    r"Starting export with options:|Running step:|^\s*Chain \(|</?IDEDistributionContext\b"
)


def quoted_value(prefix):
    # A single quote inside a name like O'Connor is not the closing delimiter.
    return (rf'(?:"{prefix}[^"]*"|“{prefix}[^”]*”|'
            rf"'{prefix}(?:[^']|'(?=[A-Za-z0-9]))*'|‘{prefix}(?:[^’]|’(?=[A-Za-z0-9]))*’)")


CERT_PREFIX = "(?:" + "|".join(CERT_PREFIXES) + "):"
CERT_CN_QUOTED = re.compile(quoted_value(CERT_PREFIX))
SUBJECT_CHAR = r'(?:[^"\'”’;]|[\'’](?=[A-Za-z0-9]))'
CERT_CN_TEAM = re.compile(rf'({CERT_PREFIX}){SUBJECT_CHAR}*?\((?:[A-Z0-9]{{10}}|<redacted>)\)')
CERT_CN_UNQUOTED = re.compile(rf'({CERT_PREFIX})(?!\s*<redacted>){SUBJECT_CHAR}+')
UUID_RE = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
SHA1_RE = re.compile(r"\b[0-9a-f]{40}\b", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PATH_START = r"(?:~|/(?:Users|private|var|tmp|Library))/"
QUOTED_PATH_RE = re.compile(quoted_value(PATH_START))
UNQUOTED_PATH_RE = re.compile(rf'{PATH_START}(?:[^\s"\'”’),;>]|[\'’](?=[A-Za-z0-9]))+')
SENSITIVE_FILE_RE = re.compile(
    r'[^\s"\'“‘”’),;>]+\.(?:keychain-db|keychain|p12|mobileprovision|provisionprofile|xcdistributionlogs)',
    re.I,
)
QUOTED_VALUE = quoted_value("")
SENSITIVE_KV_RE = re.compile(
    r'(["\']?\b(?:team_?id|team_?name|development_team|organization(?:alunit)?|'
    r'commonname|serialnumber|signer|subject)\b["\']?\s*[:=]\s*)'
    rf'({QUOTED_VALUE}|[^\s,;}})]+)', re.I,
)
TEAM_PROSE_RE = re.compile(rf'((?i:\bteam(?:\s+id)?\s+))({QUOTED_VALUE}|[A-Z0-9]{{10}}\b)')
PAREN_TEAM_RE = re.compile(r"\([A-Z0-9]{10}\)")
QUOTED_IDENTITY_RE = re.compile(
    r'(\b(?:certificate|identity|provisioning\s+profile)(?:\s+for\s+team\s+["\']?<redacted>["\']?)?\s+'
    r'(?:for\s+|matching\s+|named\s+)?)'
    rf'({QUOTED_VALUE})', re.I,
)
SECRET_ENV_KEYS = (
    "APPLE_SIGNING_PASSWORD", "APPLE_TEAM_ID", "GH_TOKEN", "ASC_PRIVATE_KEY", "ASC_KEY_ID", "ASC_ISSUER_ID",
)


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


def validate_profile(profile, team, ios):
    if not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise RuntimeError("Invalid APPLE_TEAM_ID")
    grants = profile["Entitlements"]
    identifier = "application-identifier" if ios else "com.apple.application-identifier"
    aps = "aps-environment" if ios else "com.apple.developer.aps-environment"
    if (profile["TeamIdentifier"] != [team] or grants.get(identifier) != team + "." + BUNDLE
            or "ProvisionedDevices" in profile or profile.get("ProvisionsAllDevices")
            or grants.get("get-task-allow") or grants.get("com.apple.security.get-task-allow")
            or profile["ExpirationDate"].replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
            or grants.get(aps) != "production"
            or grants.get("com.apple.developer.usernotifications.time-sensitive") is not True):
        raise RuntimeError("Check App Store profile identity, expiry and capabilities")
    uuid = profile["UUID"]
    if not UUID_RE.fullmatch(uuid):
        raise RuntimeError("Invalid App Store profile UUID")
    return uuid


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


def sanitize_diagnostic(text, redact, private):
    cleaned = QUOTED_PATH_RE.sub(lambda m: m[0][0] + "<path>" + m[0][-1], text)
    cleaned = UNQUOTED_PATH_RE.sub("<path>", cleaned)
    if private.is_absolute():
        cleaned = re.sub(re.escape(str(private)) + r'[^\s"\'”’),;>]*', "<path>", cleaned)
    cleaned = SENSITIVE_FILE_RE.sub("<path>", cleaned)

    # Replace known subjects before parsing certificate names in the log.
    for item in redact:
        prefix = re.match(CERT_PREFIX, item)
        cleaned = cleaned.replace(item, prefix[0] + " <redacted>" if prefix else "<redacted>")

    cleaned = CERT_CN_QUOTED.sub(lambda m: m[0].partition(":")[0] + ": <redacted>" + m[0][-1], cleaned)
    cleaned = CERT_CN_TEAM.sub(r"\1 <redacted>", cleaned)
    cleaned = CERT_CN_UNQUOTED.sub(r"\1 <redacted>", cleaned)

    cleaned = UUID_RE.sub("<uuid>", cleaned)
    cleaned = SHA1_RE.sub("<sha1>", cleaned)
    cleaned = EMAIL_RE.sub("<redacted>", cleaned)

    def redact_field(match):
        prefix, value = match.groups()
        quoted = value[0] in "\"'“‘" and value[-1] in "\"'”’"
        content = value[1:-1] if quoted else value
        if match.re is QUOTED_IDENTITY_RE and content.removesuffix(": <redacted>") in CERT_PREFIXES:
            return match[0]
        if content in ("", "(null)", "null", "<redacted>", "<uuid>", "<sha1>", "<path>"):
            return match[0]
        return prefix + (value[0] + "<redacted>" + value[-1] if quoted else "<redacted>")

    cleaned = SENSITIVE_KV_RE.sub(redact_field, cleaned)
    cleaned = TEAM_PROSE_RE.sub(redact_field, cleaned)
    cleaned = PAREN_TEAM_RE.sub("(<redacted>)", cleaned)
    cleaned = QUOTED_IDENTITY_RE.sub(redact_field, cleaned)
    return " ".join(cleaned.split())


def diagnostic_lines(text):
    for raw in text.splitlines():
        line = TIMESTAMP_PREFIX.sub("", raw).strip()
        if line and not BANNER_LINE.match(line):
            yield line


def distribution_log_lines(private, output):
    candidates = [Path(found) for found in DIST_LOG_PATH.findall(output)]
    candidates.extend(sorted(private.glob("*.xcdistributionlogs")))
    for directory in dict.fromkeys(candidates):
        for name in ("IDEDistribution.critical.log", "IDEDistribution.standard.log"):
            log = directory / name
            if not log.is_file():
                continue
            for line in diagnostic_lines(log.read_text(errors="replace")):
                if not DIST_LOG_NOISE.search(line) and ERROR_LINE.search(line):
                    yield line


def diagnostic_summary(private, stderr, stdout, dist_lines, redact):
    def messages(text):
        return [line for line in diagnostic_lines(text) if "Created bundle at path " not in line
                and not line.startswith(("--- xcodebuild: WARNING:", "note:"))]

    errors, output = messages(stderr), messages(stdout)
    selected = [line for line in errors + output if ERROR_LINE.search(line)]
    selected.extend(dist_lines)
    secrets = set(redact) | {os.environ.get(key) for key in SECRET_ENV_KEYS}
    terms = sorted(filter(None, secrets), key=len, reverse=True)
    sanitized = []
    for line in selected or (errors or output)[-3:]:
        clean = sanitize_diagnostic(line, terms, private)
        if clean and clean not in sanitized:
            sanitized.append(clean)
        if len(sanitized) == 5:
            break
    summary = " | ".join(sanitized)
    return summary[:497].rstrip() + "..." if len(summary) > 500 else summary


def xcodebuild(private, scheme, action, *args, redact=()):
    # Keep raw Xcode output private and only surface concise sanitized failure lines.
    result = subprocess.run(["xcodebuild", "-quiet", action, *args], cwd="apple",
                            env=dict(tool_env(), TMPDIR=str(private)), capture_output=True)
    if result.returncode:
        stderr = result.stderr.decode(errors="replace")
        stdout = result.stdout.decode(errors="replace")
        output = stderr + "\n" + stdout
        dist_lines = list(distribution_log_lines(private, output)) if action == "-exportArchive" else []
        summary = diagnostic_summary(private, stderr, stdout, dist_lines, redact)
        detail = "\n".join([output, *dist_lines]).lower()
        if "entitlement" in detail or "capability" in detail:
            hint = "Compare the release entitlements with the App Store profile capabilities."
        elif "installer" in detail or "productbuild" in detail or "productsign" in detail:
            hint = "Check the Mac Installer Distribution identity and expiry."
        elif "certificate" in detail or "identity" in detail or "keychain" in detail:
            hint = "Check Apple Distribution identity, expiry, keychain access and profile match."
        elif "profile" in detail:
            hint = "Check the platform profile UUID, team and App ID."
        else:
            hint = "Check the hosted Xcode version, archive and export options."
        message = f"{scheme} {action} failed (xcodebuild {result.returncode}). {hint}"
        if summary:
            message += f" Details: {summary}"
        raise RuntimeError(message)


def identity_redactions(names):
    terms = list(names)
    for name in names:
        subject = re.sub(r"\([A-Z0-9]{10}\)\s*$", "", name.partition(":")[2]).strip()
        if len(subject) >= 3:
            terms.append(subject)
    return terms


def verify_identities(chain, profile, profile_key, team, ios):
    # A certificate alone need not have a usable private key. Require valid
    # identities and exactly one Apple Distribution certificate in this keychain.
    output = run("/usr/bin/security", "find-identity", "-v", chain)
    valid = [match.groups() for line in output.decode(errors="replace").splitlines()
             if (match := IDENTITY_LINE.fullmatch(line))]
    cert_output = run("/usr/bin/security", "find-certificate", "-a", "-c", "Apple Distribution:", "-p", "-Z", chain)
    cert_text = cert_output.decode("ascii")
    pems = PEM_CERT.findall(cert_text)
    hashes = CERT_SHA1.findall(cert_text)
    if len(pems) != 1 or len(hashes) != 1:
        raise RuntimeError("Expected exactly one Apple Distribution certificate in the signing keychain")
    der = ssl.PEM_cert_to_DER_cert(pems[0])
    app_sha1 = hashes[0].upper()
    names = [name for sha1, name in valid if name.startswith("Apple Distribution:") and sha1.upper() == app_sha1]
    if len(names) != 1 or der not in profile["DeveloperCertificates"]:
        raise RuntimeError(f"No valid Apple Distribution identity matches {profile_key}")
    certificates = {"signingCertificate": app_sha1}
    if not ios:
        installers = [(sha1, name) for sha1, name in valid
                      if name.startswith("3rd Party Mac Developer Installer:") and f"({team})" in name]
        if len(installers) != 1:
            raise RuntimeError("Check Mac Installer Distribution identity, team and expiry")
        sha1, name = installers[0]
        certificates["installerSigningCertificate"] = sha1.upper()
        names.append(name)
    return certificates, identity_redactions(names)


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
        identities["MAC_INSTALLER_DISTRIBUTION_P12"] = [
            "-T", "/usr/bin/codesign", "-T", "/usr/bin/productbuild", "-T", "/usr/bin/productsign"]
    for key in [profile_key, *identities, "APPLE_SIGNING_PASSWORD", "APPLE_TEAM_ID"]:
        if not credentials[key]:
            raise RuntimeError(f"Missing apple environment secret {key}")

    team = credentials["APPLE_TEAM_ID"]
    raw = decoded(credentials, profile_key)
    profile = plistlib.loads(run("/usr/bin/security", "cms", "-D", data=raw))
    uuid = validate_profile(profile, team, ios)
    xcodebuild_bin = run("/usr/bin/xcrun", "--find", "xcodebuild").decode().strip()
    if not xcodebuild_bin:
        raise RuntimeError("Unable to locate xcodebuild binary")

    profiles = Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    installed = profiles / (uuid + (".mobileprovision" if ios else ".provisionprofile"))
    with TemporaryDirectory(dir=tmp) as directory, ExitStack() as cleanup:
        private = Path(directory)
        installed.touch(mode=0o600, exist_ok=False)
        cleanup.callback(installed.unlink)
        installed.write_bytes(raw)

        # Make only the export identities discoverable, then restore the runner.
        search = ("/usr/bin/security", "list-keychains", "-d", "user")
        default = ("/usr/bin/security", "default-keychain", "-d", "user")
        prior = shlex.split(run(*search).decode())
        prior_default = shlex.split(run(*default).decode())
        chain = private / "signing.keychain-db"
        password = secrets.token_hex(32)
        keychain("create-keychain", "-p", password, chain)
        cleanup.callback(keychain, "delete-keychain", chain)
        cleanup.callback(run, *default, "-s", *prior_default)
        cleanup.callback(run, *search, "-s", *prior)
        run(*search, "-s", chain)
        run(*default, "-s", chain)
        keychain("set-keychain-settings", "-lut", "3600", chain)
        keychain("unlock-keychain", "-p", password, chain)
        for name, access in identities.items():
            p12 = private / "identity.p12"
            p12.touch(mode=0o600, exist_ok=False)
            p12.write_bytes(decoded(credentials, name))
            keychain("import", p12, "-k", chain, "-f", "pkcs12", "-x",
                     "-P", credentials["APPLE_SIGNING_PASSWORD"], *access, "-T", xcodebuild_bin)
            p12.unlink()
        keychain("set-key-partition-list", "-s", "-S", "apple-tool:,apple:,codesign:", "-k", password, chain)
        certificates, subjects = verify_identities(chain, profile, profile_key, team, ios)
        options = dict(method="app-store-connect", destination="export", teamID=team,
                       signingStyle="manual", provisioningProfiles={BUNDLE: uuid},
                       manageAppVersionAndBuildNumber=False, testFlightInternalTestingOnly=False,
                       **certificates)
        generate_project(private, scheme, options)
        plist = private / "ExportOptions.plist"
        plist.write_bytes(plistlib.dumps(options))

        redact = [team, password, credentials["APPLE_SIGNING_PASSWORD"], *subjects]
        xcodebuild(private, scheme, "archive", "-scheme", scheme, "-configuration", "Release",
                   "-destination", "generic/platform=" + destination, "-archivePath", archive,
                   "-derivedDataPath", private / "DerivedData",
                   "MARKETING_VERSION=" + version, f"CURRENT_PROJECT_VERSION={number}",
                   redact=redact)
        xcodebuild(private, scheme, "-exportArchive", "-archivePath", archive,
                   "-exportOptionsPlist", plist, "-exportPath", output, redact=redact)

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
                "com.apple.developer.applesignin": ["Default"],
                "com.apple.developer.usernotifications.time-sensitive": True}
    if ios:
        required.update({"application-identifier": app_id, "aps-environment": "production"})
    else:
        required.update({"com.apple.application-identifier": app_id,
                         "com.apple.developer.aps-environment": "production",
                         "com.apple.security.app-sandbox": True,
                         "com.apple.security.network.client": True, "com.apple.security.network.server": True})
    if actual.get("get-task-allow") or actual.get("com.apple.security.get-task-allow"):
        raise RuntimeError(f"Unexpected debugger access in {signed.name}")
    for key, value in required.items():
        if actual.get(key) != value:
            raise RuntimeError(f"Unexpected {key} entitlement in {signed.name}")
