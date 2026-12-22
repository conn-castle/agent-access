"""Upload promotable TestFlight builds and submit the exact qualified binaries."""
import hashlib
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from plan import PLATFORMS, guard, mark, receipts, verified_source
from plan import changed as source_changed
from signing import BUNDLE, package

ENV = os.environ

# Remove these from the inherited environment before any git, gh or build commands.
ASC = {name: ENV.pop(name, "") for name in ("ASC_ISSUER_ID", "ASC_PRIVATE_KEY", "ASC_KEY_ID")}
SIGNING = {name: ENV.pop(name, "") for name in (
    "APPLE_TEAM_ID",
    "APPLE_DISTRIBUTION_P12", "MAC_INSTALLER_DISTRIBUTION_P12", "APPLE_SIGNING_PASSWORD",
    "IOS_APP_STORE_PROFILE", "MAC_APP_STORE_PROFILE",
)}


def api(path, method="GET", data=None, **filters):
    import jwt
    now = int(time.time())
    token = jwt.encode({"iss": ASC["ASC_ISSUER_ID"], "iat": now, "exp": now + 600,
                        "aud": "appstoreconnect-v1"}, ASC["ASC_PRIVATE_KEY"],
                       algorithm="ES256", headers={"kid": ASC["ASC_KEY_ID"]})
    query = urlencode({f"filter[{k}]": v for k, v in filters.items()})
    req = Request("https://api.appstoreconnect.apple.com/v1/" + path + ("?" + query if query else ""),
                  headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                  method=method, data=json.dumps({"data": data}).encode() if data else None)
    try:
        with urlopen(req, timeout=45) as response:
            if response.status == 204:
                return
            result = json.load(response)
    except HTTPError as error:
        codes = [e["code"] for e in json.load(error)["errors"]]
        endpoint = path.partition("?")[0].split("/")
        if len(endpoint) > 1:
            endpoint[1] = "{id}"
        raise RuntimeError(f"ASC {method} {'/'.join(endpoint)}: {error.code} {codes}") from None
    following = result.get("links", {}).get("next")
    if following:
        base = "https://api.appstoreconnect.apple.com/v1/"
        if not following.startswith(base):
            raise RuntimeError("Unexpected ASC pagination host")
        result["data"].extend(api(following[len(base):]))
    return result["data"]


def link(kind, identifier):
    return {"data": {"type": kind, "id": identifier}}


def train(versions):
    current = max([(0, 1, 0)] + [tuple(map(int, v["versionString"].split("."))) for v in versions
                                if v["appVersionState"] != "PREPARE_FOR_SUBMISSION"])
    major, minor, patch = current
    return ".".join(map(str, max((0, 2, 0), (major, minor, patch + 1))))


def send_binary(artifact, operations, size, platform, number):
    checksum = hashlib.md5(usedforsecurity=False)  # ASC file integrity, separate from code signing
    with artifact.open("rb") as binary:
        for part in sorted(operations, key=lambda p: p["offset"]):
            if (part["method"] != "PUT" or not part["url"].startswith("https://")
                    or part["offset"] != binary.tell() or part["length"] <= 0):
                raise RuntimeError("Invalid ASC upload operation")
            chunk = binary.read(part["length"])
            if len(chunk) != part["length"]:
                raise RuntimeError("Short read during ASC upload")
            checksum.update(chunk)
            # Presigned URLs and headers must never appear in a traceback.
            try:
                headers = {h["name"]: h["value"] for h in part["requestHeaders"]}
                request = Request(part["url"], data=chunk, headers=headers, method="PUT")
                with urlopen(request, timeout=300):
                    pass
            except Exception as error:
                status = getattr(error, "code", type(error).__name__)
                raise RuntimeError(f"{platform} build {number} upload failed ({status}). Reconcile in ASC.") from None
        if binary.tell() != size:
            raise RuntimeError("Incomplete ASC upload operations")
    return checksum.hexdigest()


def upload(app, platform, version, number, name):
    guard()
    with TemporaryDirectory(dir=ENV["RUNNER_TEMP"]) as directory:
        artifact = package(platform, version, number, SIGNING, Path(directory))
        size = artifact.stat().st_size
        guard()
        mark(f"upload/{platform}/{name}")
        # Use the existing ASC client so no credentials go to Xcode or argv.
        build = api("buildUploads", "POST", {
            "type": "buildUploads", "relationships": {"app": link("apps", app)},
            "attributes": {"cfBundleVersion": str(number), "cfBundleShortVersionString": version,
                           "platform": platform}})
        file = api("buildUploadFiles", "POST", {
            "type": "buildUploadFiles", "relationships": {"buildUpload": link("buildUploads", build["id"])},
            "attributes": {"assetType": "ASSET", "fileName": artifact.name, "fileSize": size,
                           "uti": "com.apple" + artifact.suffix}})
        digest = send_binary(artifact, file["attributes"]["uploadOperations"], size, platform, number)
        committed = api("buildUploadFiles/" + file["id"], "PATCH", {
            "type": "buildUploadFiles", "id": file["id"],
            "attributes": {"uploaded": True, "sourceFileChecksums": {"file": {"algorithm": "MD5", "hash": digest}}}})
        if committed["attributes"]["assetDeliveryState"]["state"] not in ("COMPLETE", "UPLOAD_COMPLETE"):
            raise RuntimeError(f"Reconcile {platform} build {number} upload in ASC")


def lookup(app, platform, version, number):
    builds = api("builds", app=app, version=number,
                 **{"preReleaseVersion.platform": platform, "preReleaseVersion.version": version})
    if not builds:
        return None
    build, = builds
    return build


def internal_group(app):
    groups = api(f"apps/{app}/betaGroups")
    matches = [g for g in groups if g["attributes"]["isInternalGroup"]
               and g["attributes"]["name"] == ENV["BETA_GROUP"]]
    if len(matches) != 1:
        raise RuntimeError("Configure exactly one matching internal TestFlight group")
    return matches[0]


class UnusableBuild(RuntimeError):
    pass


def qualify(app, group, platform, version, number, *, distribute=False, recovering=False):
    for _ in range(80):
        build = lookup(app, platform, version, number)
        if recovering and not build:
            return None
        if recovering and build["attributes"]["processingState"] == "PROCESSING":
            raise RuntimeError(f"{platform} build {number} is still processing. Retry Delivery later.")
        if build and build["attributes"]["processingState"] != "PROCESSING":
            a = build["attributes"]
            if a["processingState"] in ("INVALID", "FAILED") or a["expired"] is True:
                raise UnusableBuild(f"{platform} build {number} failed or expired. Merge corrected source before retrying.")
            if a["processingState"] != "VALID" or a["expired"] is not False or a["buildAudienceType"] != "APP_STORE_ELIGIBLE":
                raise RuntimeError(f"{platform} build {number} is not App Store eligible")
            bid = build["id"]
            members = api(f"betaGroups/{group['id']}/builds")
            if any(b["id"] == bid for b in members):
                detail = api(f"builds/{bid}/buildBetaDetail")["attributes"]
                if detail["internalBuildState"] == "IN_BETA_TESTING":
                    return bid
            elif distribute and group["attributes"]["hasAccessToAllBuilds"] is False:
                api(f"betaGroups/{group['id']}/relationships/builds", "POST", [link("builds", bid)["data"]])
                distribute = False
        time.sleep(30)
    raise RuntimeError(f"Check ASC processing, compliance and internal distribution of {platform} {number}")


def busy(app, platform, versions):
    if any(v["appVersionState"] not in ("READY_FOR_DISTRIBUTION", "REPLACED_WITH_NEW_VERSION",
                                         "PREPARE_FOR_SUBMISSION") for v in versions):
        return True
    active = api(f"apps/{app}/reviewSubmissions", platform=platform,
                 state="READY_FOR_REVIEW,WAITING_FOR_REVIEW,IN_REVIEW,UNRESOLVED_ISSUES,CANCELING,COMPLETING")
    if any(r["attributes"]["state"] in ("UNRESOLVED_ISSUES", "READY_FOR_REVIEW") for r in active):
        raise RuntimeError(f"Resolve unfinished {platform} review in App Store Connect")
    return bool(active)


def metadata(vid, platform, version, update):
    # Only copy approved through main can enter What's New. Never use commit prose.
    approved = json.loads(Path(__file__).with_name("apple-notes.json").read_text())
    localizations = api(f"appStoreVersions/{vid}/appStoreVersionLocalizations")
    if not localizations:
        raise RuntimeError("Missing store listing")
    for loc in localizations:
        old = loc["attributes"]
        attrs = {}
        description = old["description"] or ""
        for command in ("brew install --cask conn-castle/tap/agent-access", "brew install --cask agent-access"):
            description = description.replace(command, "brew install conn-castle/tap/agent-access")
        if not description or "cask" in description.lower():
            raise RuntimeError("Review the installation instructions in the store draft")
        if description != old["description"]:
            attrs["description"] = description
        if update:
            text = approved.get(version, {}).get(platform, approved["maintenance"])
            known_notes = {
                "",
                None,
                text,
                approved["maintenance"],
                *(v for notes in approved.values() if isinstance(notes, dict) for v in notes.values()),
            }
            if not old["locale"].startswith("en") or not text.strip() or old.get("whatsNew") not in known_notes:
                raise RuntimeError("Reconcile localized What's New with approved release copy before review")
            if old.get("whatsNew") != text:
                attrs["whatsNew"] = text
        if attrs:
            api("appStoreVersionLocalizations/" + loc["id"], "PATCH",
                {"type": loc["type"], "id": loc["id"], "attributes": attrs})


def prepare_review(app, platform, versions, version, bid):
    if busy(app, platform, versions):
        print(f"::warning::{platform} promotion held. Review began during qualification.")
        return
    drafts = [v for v in versions if v["appVersionState"] == "PREPARE_FOR_SUBMISSION"]
    if drafts and drafts[0]["versionString"] != version:
        raise RuntimeError(f"Unexpected {platform} draft. Reconcile version {version} in ASC.")
    data = {"type": "appStoreVersions", "attributes": {"releaseType": "AFTER_APPROVAL"},
            "relationships": {"build": link("builds", bid)}}
    if drafts:
        vid = drafts[0]["id"]
        api("appStoreVersions/" + vid, "PATCH", dict(data, id=vid))
    else:
        data["attributes"].update(platform=platform, versionString=version)
        data["relationships"]["app"] = link("apps", app)
        vid = api("appStoreVersions", "POST", data)["id"]
    metadata(vid, platform, version, any(v["appVersionState"] == "READY_FOR_DISTRIBUTION" for v in versions))
    if api(f"appStoreVersions/{vid}/build")["id"] != bid:
        raise RuntimeError("ASC selected a different build")
    rid = api("reviewSubmissions", "POST", {"type": "reviewSubmissions", "attributes": {"platform": platform},
                                            "relationships": {"app": link("apps", app)}})["id"]
    api("reviewSubmissionItems", "POST", {"type": "reviewSubmissionItems", "relationships": {
        "reviewSubmission": link("reviewSubmissions", rid), "appStoreVersion": link("appStoreVersions", vid)}})
    return platform, version, rid


def submit(platform, version, rid):
    submitted = api("reviewSubmissions/" + rid, "PATCH", {"type": "reviewSubmissions", "id": rid,
                                                          "attributes": {"submitted": True}})
    if submitted["attributes"]["state"] not in ("WAITING_FOR_REVIEW", "IN_REVIEW", "COMPLETING", "COMPLETE"):
        raise RuntimeError(f"Confirm {platform} submission state in ASC")
    print(platform, version, "submitted for release on approval")


def confirm_missing(reservation, source):
    # Lightweight upload tags have no creation time. Start the grace period
    # at the first observed absence, never at the source commit's date.
    missing = reservation.replace("delivery/upload/", "missing/", 1)
    observations = receipts(missing)
    if not observations:
        mark(f"{missing}/{int(time.time())}", reservation)
        raise RuntimeError(f"{reservation} absent from ASC. Check ingestion and retry in at least one hour.")
    observation, = observations
    if verified_source(observation) != source:
        raise RuntimeError(f"Source mismatch for {observation}")
    if time.time() < int(observation.split("/")[-1]) + 3600:
        raise RuntimeError(f"{reservation} still within the one-hour ingestion grace period")


def deliver(app, group, platform, changed, promote):
    versions = [dict(v["attributes"], id=v["id"]) for v in api(f"apps/{app}/appStoreVersions", platform=platform)]
    tags = receipts(platform)
    version = train(versions)
    builds = api("builds", app=app, **{"preReleaseVersion.platform": platform})
    highest = max([7] + [int(b["attributes"]["version"]) for b in builds])
    if any(v["appVersionState"] in ("REJECTED", "INVALID_BINARY", "METADATA_REJECTED", "DEVELOPER_REJECTED")
           for v in versions):
        raise RuntimeError(f"Resolve rejected {platform} submission in ASC before continuing")
    reviewing = busy(app, platform, versions)

    def can_promote():
        if promote and reviewing:
            print(f"::warning::{platform} promotion held. Review already underway.")
            return False
        return promote

    uploads = receipts(f"upload/{platform}")
    if uploads and (not tags or uploads[0].split("/")[-1] != tags[0].split("/")[-1]):
        source = verified_source(uploads[0])
        name = uploads[0].split("/")[-1]
        number, previous, kind = name.split("-")
        if highest > int(number):
            raise RuntimeError(f"Reconcile untracked {platform} upload after build {number}")
        try:
            bid = qualify(app, group, platform, previous, number, distribute=True, recovering=True)
        except UnusableBuild:
            print(f"{platform} build {number} failed or expired")
        else:
            if bid:
                mark(f"{platform}/{name}", uploads[0])
                print(f"::warning::Recovered {platform} build {number}. Dispatch again for promotion or newer changes.")
                return
            if highest == int(number):
                raise RuntimeError(f"Reconcile ambiguous {platform} build {number} in ASC")
            confirm_missing(uploads[0], source)
        retry = f"{platform}/{name}"
        if ENV.get("RETRY_UPLOAD") != retry and not source_changed(
                platform, source, "delivery/apple.py", "delivery/signing.py", "delivery/xcodegen.sh",
                ".github/workflows/release.yml"):
            raise RuntimeError(f"Merge corrected source or confirm failed upload and dispatch retry_upload={retry}")
        print(f"Superseding {retry} with a higher build number")
        highest = int(number)
        changed = changed or kind == "candidate"
    elif not changed and not tags:
        return
    elif tags:
        number, previous, kind = tags[0].split("/")[-1].split("-")
        last = lookup(app, platform, previous, number)
        if not last or highest != int(number):
            raise RuntimeError(f"Reconcile untracked {platform} upload with the last receipt")
        expiry = datetime.fromisoformat(last["attributes"]["expirationDate"].replace("Z", "+00:00"))
        refresh = expiry <= datetime.now(timezone.utc) + timedelta(days=15)
        if not changed:
            if kind == "candidate" and previous == version and can_promote():
                bid = qualify(app, group, platform, previous, number)
                return platform, versions, previous, bid
            if not refresh:
                return
    number = highest + 1
    # A still-unsubmitted change must remain eligible on its next scheduled review.
    pending = any(t.endswith(f"-{version}-candidate") for t in tags)
    kind = "candidate" if changed or pending else "refresh"
    print(platform, version, number, kind, flush=True)
    name = f"{number}-{version}-{kind}"
    upload(app, platform, version, number, name)
    bid = qualify(app, group, platform, version, number, distribute=True)
    mark(f"{platform}/{name}")
    if changed and can_promote():
        return platform, versions, version, bid


def verified_candidate(platform, version, number):
    name = f"{number}-{version}-candidate"
    source = f"delivery/{platform}/{name}"
    if source in receipts(platform):
        return name, verified_source(source)


def already_promoted(app, platform, tested):
    for record in api(f"apps/{app}/appStoreVersions", platform=platform):
        attrs = record["attributes"]
        state = attrs["appVersionState"]
        if state in ("WAITING_FOR_REVIEW", "IN_REVIEW") or (
                state == "READY_FOR_DISTRIBUTION" and attrs.get("downloadable") is True):
            build = api(f"appStoreVersions/{record['id']}/build")
            if build["id"] == tested:
                return bool(verified_candidate(platform, attrs["versionString"], build["attributes"]["version"]))
    return False


def dispatch_inputs():
    # Keep the build IDs out of the step environment printed by Actions.
    return json.loads(Path(ENV["GITHUB_EVENT_PATH"]).read_text())["inputs"]


def deliver_platforms(app, group, plan, maintenance, promote):
    tested = {}
    if promote and plan["first"]:
        inputs = dispatch_inputs()
        tested = {p: inputs.get(f"tested_{p.lower()}_build_id", "") for p in PLATFORMS}
        if not all(bid.strip() for bid in tested.values()):
            raise RuntimeError("First promotion requires both tested iOS and native macOS ASC build IDs")

    # Check both selections before preparing either draft, even on a partial retry.
    candidates = []
    for platform in PLATFORMS:
        if not (plan[platform] or maintenance or tested):
            continue
        candidate = deliver(app, group, platform, plan[platform], promote)
        if candidate:
            if tested and candidate[-1] != tested[platform]:
                raise RuntimeError(f"{platform} selected build ID differs from the tested build. Repeat live tests.")
            candidates.append(candidate)
        elif tested and not already_promoted(app, platform, tested[platform]):
            raise RuntimeError(f"No qualified {platform} candidate matches the tested build ID. Check ASC and its tag.")
    if not candidates:
        if promote:
            print("::warning::No eligible Apple builds to submit on this run")
        return
    guard()
    reviews = [prepare_review(app, *candidate) for candidate in candidates]
    guard()
    for review in reviews:
        if review:
            submit(*review)


def public_reader(app, platform):
    for record in api(f"apps/{app}/appStoreVersions", platform=platform, appVersionState="READY_FOR_DISTRIBUTION"):
        a = record["attributes"]
        if a.get("downloadable") is not True or a["appVersionState"] != "READY_FOR_DISTRIBUTION":
            continue
        number = api(f"appStoreVersions/{record['id']}/build")["attributes"]["version"]
        candidate = verified_candidate(platform, a["versionString"], number)
        if candidate:
            name, sha = candidate
            public = f"public/{platform}/{number}"
            if "delivery/" + public in receipts("public/" + platform) and verified_source("delivery/" + public) != sha:
                raise RuntimeError(f"{platform} public build source mismatch")
            return name, sha
    return None


def ready(readers, first):
    if not all(readers):
        return False
    return not first or ENV.get("FIRST_READERS") == ",".join(r[0] for r in readers)


if __name__ == "__main__":
    app_record, = api("apps", bundleId=BUNDLE)
    app = app_record["id"]
    plan = json.loads(ENV["PLAN"])
    group = internal_group(app)
    deliver_platforms(app, group, plan, ENV["MAINTENANCE"] == "true", ENV["PROMOTE"] == "true")
    readers = [public_reader(app, p) for p in PLATFORMS]
    print("Downloadable qualified readers (iOS, native Mac)", readers)
    allow = ready(readers, plan["first"])
    if not allow:
        if not plan["first"]:
            raise RuntimeError("Missing qualified public reader. Check both storefronts and delivery tags.")
        print("::warning::Relay and CLI held until both stores and FIRST_READERS are verified")
    with open(ENV["GITHUB_OUTPUT"], "a") as out:
        if allow:
            for platform, (name, _) in zip(PLATFORMS, readers):
                public = f"public/{platform}/{name.split('-')[0]}"
                if "delivery/" + public not in receipts("public/" + platform):
                    mark(public, f"delivery/{platform}/{name}")
            print("readers=" + json.dumps({p: r[1] for p, r in zip(PLATFORMS, readers)}), file=out)
        print(f"ready={str(allow).lower()}", file=out)
