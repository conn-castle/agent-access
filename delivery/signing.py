"""Manual App Store archive and export on a clean GitHub-hosted Mac."""
import base64
import hashlib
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
SAFE_SELECTORS = frozenset(CERT_PREFIXES)
CERT_PREFIX_GROUP = "|".join(re.escape(prefix) for prefix in CERT_PREFIXES)
IDENTITY_LINE = re.compile(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"\s*$')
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
CERT_CN_PREFIX = re.compile(rf"^((?:{CERT_PREFIX_GROUP}):)\s*")
CERT_CN_QUOTED = re.compile(
    rf'(?:"((?:{CERT_PREFIX_GROUP}):)\s*[^"\r\n]+"|'
    rf"'((?:{CERT_PREFIX_GROUP}):)\s*(?:[^'\r\n]|'(?=[A-Za-z0-9]))+'|"
    rf'\u201c((?:{CERT_PREFIX_GROUP}):)\s*[^\u201d\r\n]+\u201d|'
    rf'\u2018((?:{CERT_PREFIX_GROUP}):)\s*(?:[^\u2019\r\n]|\u2019(?=[A-Za-z0-9]))+\u2019)'
)
CERT_CN_TEAM = re.compile(
    rf'(({CERT_PREFIX_GROUP}):)\s*(?:[^"\'\u201d\u2019;\r\n]|[\'\u2019](?=[A-Za-z0-9]))*?\((?:[A-Z0-9]{{10}}|<redacted>)\)'
)
CERT_CN_UNQUOTED = re.compile(
    rf'(({CERT_PREFIX_GROUP}):)(?!\s*<redacted>)\s*(?:[^"\'\u201d\u2019;\r\n]|[\'\u2019](?=[A-Za-z0-9]))+'
)
UUID_RE = re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)
SHA1_RE = re.compile(r"\b[0-9a-f]{40}\b", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PATH_START = r"(?:~|/(?:Users|private|var|tmp|Library))/"
QUOTED_PATH_RE = re.compile(
    rf'(?:"{PATH_START}[^"\r\n]+"|'
    rf"'{PATH_START}(?:[^'\r\n]|'(?=[A-Za-z0-9]))+'|"
    rf'\u201c{PATH_START}[^\u201d\r\n]+\u201d|'
    rf'\u2018{PATH_START}(?:[^\u2019\r\n]|\u2019(?=[A-Za-z0-9]))+\u2019)'
)
UNQUOTED_PATH_RE = re.compile(rf'{PATH_START}(?:[^\s"\'\u201d\u2019),;>]|[\'\u2019](?=[A-Za-z0-9]))+')
SENSITIVE_FILE_RE = re.compile(
    r'[^\s"\'\u201c\u2018\u201d\u2019),;>]+\.(?:keychain-db|keychain|p12|mobileprovision|provisionprofile|xcdistributionlogs)',
    re.I,
)
SENSITIVE_KV_RE = re.compile(
    r'(["\']?\b(?:teamid|team_id|teamname|team_name|development_team|organization(?:alunit)?|'
    r'commonname|serialnumber|signer|subject)\b["\']?\s*[:=]\s*)'
    r'(?:(["\'\u201c\u2018])([^"\'\u201d\u2019\r\n]*)(["\'\u201d\u2019])|([^\s,;})]+))',
    re.I,
)
TEAM_PROSE_RE = re.compile(
    r'((?i:\bteam(?:\s+id)?\s+))(?:(["\'\u201c\u2018])([^"\'\u201d\u2019\r\n]+)(["\'\u201d\u2019])|([A-Z0-9]{10})\b)'
)
PAREN_TEAM_RE = re.compile(r"\([A-Z0-9]{10}\)")
QUOTED_IDENTITY_RE = re.compile(
    r'(\b(?:installer\s+signing\s+certificate|signing\s+certificate|signing\s+identity|'
    r'certificate|identity|provisioning\s+profile)(?:\s+for\s+team\s+["\']?<redacted>["\']?)?\s+'
    r'(?:for\s+|matching\s+|named\s+)?)'
    r'(["\'\u201c\u2018])([^"\'\u201d\u2019\r\n]+)(["\'\u201d\u2019])',
    re.I,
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
    if (profile["TeamIdentifier"] != [team] or grants.get(identifier) != team + "." + BUNDLE
            or "ProvisionedDevices" in profile or profile.get("ProvisionsAllDevices")
            or grants.get("get-task-allow") or grants.get("com.apple.security.get-task-allow")
            or profile["ExpirationDate"].replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
            or (ios and grants.get("aps-environment") != "production")):
        raise RuntimeError("Check App Store profile identity, expiry and capabilities")
    uuid = profile["UUID"]
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid, re.I):
        raise RuntimeError("Invalid App Store profile UUID")
    return uuid


def export_options(profile, team, ios, signing_certificate="Apple Distribution",
                   installer_signing_certificate="Mac Installer Distribution"):
    uuid = validate_profile(profile, team, ios)
    options = dict(method="app-store-connect", destination="export", teamID=team,
                   signingStyle="manual", signingCertificate=signing_certificate,
                   provisioningProfiles={BUNDLE: uuid}, manageAppVersionAndBuildNumber=False,
                   testFlightInternalTestingOnly=False)
    if not ios:
        if not installer_signing_certificate:
            raise RuntimeError("Missing Mac Installer Distribution signing certificate")
        options["installerSigningCertificate"] = installer_signing_certificate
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


def sanitize_diagnostic(text, redact=(), private=None):
    cleaned = QUOTED_PATH_RE.sub(lambda m: f"{m.group(0)[0]}<path>{m.group(0)[-1]}", text)
    cleaned = UNQUOTED_PATH_RE.sub("<path>", cleaned)
    if private is not None:
        private_path = Path(private)
        if private_path.is_absolute():
            cleaned = re.sub(re.escape(str(private_path)) + r'[^\s"\'\u201d\u2019),;>]*', "<path>", cleaned)
    cleaned = SENSITIVE_FILE_RE.sub("<path>", cleaned)

    secrets_to_hide = {str(item) for item in redact if item}
    for key in SECRET_ENV_KEYS:
        value = os.environ.get(key)
        if value:
            secrets_to_hide.add(value)
    for item in sorted(secrets_to_hide, key=len, reverse=True):
        prefix = CERT_CN_PREFIX.match(item)
        replacement = f"{prefix.group(1)} <redacted>" if prefix else "<redacted>"
        cleaned = cleaned.replace(item, replacement)

    cleaned = CERT_CN_QUOTED.sub(
        lambda m: f"{m.group(0)[0]}{next(g for g in m.groups() if g)} <redacted>{m.group(0)[-1]}",
        cleaned,
    )
    cleaned = CERT_CN_TEAM.sub(r"\1 <redacted>", cleaned)
    cleaned = CERT_CN_UNQUOTED.sub(r"\1 <redacted>", cleaned)

    cleaned = UUID_RE.sub("<uuid>", cleaned)
    cleaned = SHA1_RE.sub("<sha1>", cleaned)
    cleaned = EMAIL_RE.sub("<redacted>", cleaned)

    def redact_kv(match):
        prefix, open_q, quoted, close_q, bare = match.groups()
        value = quoted if open_q else bare
        if value in ("", "(null)", "null", "<redacted>", "<uuid>", "<sha1>", "<path>"):
            return match.group(0)
        return f"{prefix}{open_q}<redacted>{close_q}" if open_q else f"{prefix}<redacted>"

    def redact_team_prose(match):
        prefix, open_q, _, close_q, _ = match.groups()
        return f"{prefix}{open_q}<redacted>{close_q}" if open_q else f"{prefix}<redacted>"

    def redact_identity_quote(match):
        prefix, open_q, value, close_q = match.groups()
        if (value in SAFE_SELECTORS
                or value in ("<redacted>", "<sha1>", "<uuid>", "<path>")
                or value.endswith(": <redacted>")):
            return match.group(0)
        return f"{prefix}{open_q}<redacted>{close_q}"

    cleaned = SENSITIVE_KV_RE.sub(redact_kv, cleaned)
    cleaned = TEAM_PROSE_RE.sub(redact_team_prose, cleaned)
    cleaned = PAREN_TEAM_RE.sub("(<redacted>)", cleaned)
    cleaned = QUOTED_IDENTITY_RE.sub(redact_identity_quote, cleaned)
    return " ".join(cleaned.split())


def distribution_log_lines(private, action, combined):
    if action != "-exportArchive":
        return []
    candidates = [Path(found) for found in DIST_LOG_PATH.findall(combined)]
    if private.is_dir():
        candidates.extend(sorted(private.glob("*.xcdistributionlogs")))
    seen, extracted = set(), []
    for log_dir in candidates:
        key = str(log_dir)
        if key in seen or not log_dir.is_dir():
            continue
        seen.add(key)
        for name in ("IDEDistribution.critical.log", "IDEDistribution.standard.log"):
            log_file = log_dir / name
            if not log_file.is_file():
                continue
            for raw_line in log_file.read_text(errors="replace").splitlines():
                line = TIMESTAMP_PREFIX.sub("", raw_line).strip()
                if not line or BANNER_LINE.match(line) or DIST_LOG_NOISE.search(line):
                    continue
                if ERROR_LINE.search(line):
                    extracted.append(line)
    return extracted


def extract_diagnostics(private, action, stdout_text, stderr_text, redact=()):
    combined = "\n".join(part for part in (stderr_text, stdout_text) if part)
    dist_lines = distribution_log_lines(Path(private), action, combined)

    def normalize(text):
        lines = []
        for raw_line in text.splitlines():
            line = TIMESTAMP_PREFIX.sub("", raw_line).strip()
            if (not line or BANNER_LINE.match(line) or "Created bundle at path " in line
                    or line.startswith("--- xcodebuild: WARNING:") or line.startswith("note:")):
                continue
            lines.append(line)
        return lines

    stderr_lines, stdout_lines = normalize(stderr_text), normalize(stdout_text)
    selected = [line for line in (*stderr_lines, *stdout_lines) if ERROR_LINE.search(line)]
    selected.extend(dist_lines)
    if not selected:
        selected = (stderr_lines or stdout_lines)[-3:]

    sanitized, seen = [], set()
    for line in selected:
        clean = sanitize_diagnostic(line, redact=redact, private=private)
        if clean and clean not in seen:
            seen.add(clean)
            sanitized.append(clean)
        if len(sanitized) >= 5:
            break
    summary = " | ".join(sanitized)
    if len(summary) > 500:
        summary = summary[:497].rstrip() + "..."
    return dist_lines, summary


def xcodebuild(private, scheme, action, *args, redact=()):
    # Keep raw Xcode output private and only surface concise sanitized failure lines.
    result = subprocess.run(["xcodebuild", "-quiet", action, *args], cwd="apple",
                            env=dict(tool_env(), TMPDIR=str(private)), capture_output=True)
    if result.returncode:
        stderr_text = result.stderr.decode("utf-8", errors="replace")
        stdout_text = result.stdout.decode("utf-8", errors="replace")
        dist_lines, summary = extract_diagnostics(private, action, stdout_text, stderr_text, redact=redact)
        detail = "\n".join([stderr_text, stdout_text, *dist_lines]).lower()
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
    terms = []
    for name in names:
        terms.append(name)
        _, sep, rest = name.partition(": ")
        if sep:
            subject = re.sub(r"\s*\([A-Z0-9]{10}\)\s*$", "", rest).strip()
            if len(subject) >= 3:
                terms.append(subject)
    return terms


def verify_identities(chain, profile, profile_key, team, ios):
    # A certificate alone need not have a usable private key. Require valid
    # identities and exactly one Apple Distribution certificate in this keychain.
    valid = []
    for line in run("/usr/bin/security", "find-identity", "-v", chain).decode("utf-8", errors="replace").splitlines():
        match = IDENTITY_LINE.match(line)
        if match:
            valid.append((match.group(1).upper(), match.group(2)))
    pem = run("/usr/bin/security", "find-certificate", "-a", "-c", "Apple Distribution:", "-p", chain)
    if pem.count(b"-----BEGIN CERTIFICATE-----") != 1:
        raise RuntimeError("Expected exactly one Apple Distribution certificate in the signing keychain")
    der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    app_sha1 = hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
    app = [(sha1, name) for sha1, name in valid if name.startswith("Apple Distribution:") and sha1 == app_sha1]
    if len(app) != 1 or der not in profile["DeveloperCertificates"]:
        raise RuntimeError(f"No valid Apple Distribution identity matches {profile_key}")
    names = [app[0][1]]
    installer_sha1 = None
    if not ios:
        installer = [(sha1, name) for sha1, name in valid
                     if name.startswith("3rd Party Mac Developer Installer:") and f"({team})" in name]
        if len(installer) != 1:
            raise RuntimeError("Check Mac Installer Distribution identity, team and expiry")
        installer_sha1 = installer[0][0]
        names.append(installer[0][1])
    return {"signing": app_sha1, "installer": installer_sha1, "names": tuple(names)}


def package(platform, version, number, credentials, tmp):
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("App Store signing requires a fresh GitHub-hosted runner")
    ios = platform == "IOS"
    scheme, destination = ("AgentAccessiOS", "iOS") if ios else ("AgentAccessMac", "macOS")
    archive = tmp / f"{scheme}.xcarchive"
    output = tmp / scheme
    profile_key = "IOS_APP_STORE_PROFILE" if ios else "MAC_APP_STORE_PROFILE"
    required_p12s = ("APPLE_DISTRIBUTION_P12",) if ios else (
        "APPLE_DISTRIBUTION_P12", "MAC_INSTALLER_DISTRIBUTION_P12")
    for key in [profile_key, *required_p12s, "APPLE_SIGNING_PASSWORD", "APPLE_TEAM_ID"]:
        if not credentials[key]:
            raise RuntimeError(f"Missing apple environment secret {key}")

    team = credentials["APPLE_TEAM_ID"]
    raw = decoded(credentials, profile_key)
    profile = plistlib.loads(run("/usr/bin/security", "cms", "-D", data=raw))
    uuid = validate_profile(profile, team, ios)
    xcodebuild_bin = run("/usr/bin/xcrun", "--find", "xcodebuild").decode().strip()
    if not xcodebuild_bin:
        raise RuntimeError("Unable to locate xcodebuild binary")
    identities = {"APPLE_DISTRIBUTION_P12": ["-T", "/usr/bin/codesign", "-T", xcodebuild_bin]}
    if not ios:
        identities["MAC_INSTALLER_DISTRIBUTION_P12"] = [
            "-T", "/usr/bin/codesign", "-T", "/usr/bin/productbuild",
            "-T", "/usr/bin/productsign", "-T", xcodebuild_bin,
        ]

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
                     "-P", credentials["APPLE_SIGNING_PASSWORD"], *access)
            p12.unlink()
        keychain("set-key-partition-list", "-s", "-S", "apple-tool:,apple:,codesign:", "-k", password, chain)
        verified = verify_identities(chain, profile, profile_key, team, ios)
        options = export_options(
            profile, team, ios,
            signing_certificate=verified["signing"],
            installer_signing_certificate=verified["installer"],
        )
        generate_project(private, scheme, options)
        plist = private / "ExportOptions.plist"
        plist.write_bytes(plistlib.dumps(options))

        redact = [team, password, credentials["APPLE_SIGNING_PASSWORD"], *identity_redactions(verified["names"])]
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
