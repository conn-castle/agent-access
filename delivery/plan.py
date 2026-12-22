"""Compute outstanding deliveries from successful receipts, including skipped pushes."""
import json
import os
import re
import subprocess
from pathlib import Path

BASE = "v0.1.4"
FLOOR = "0.2.0"
PLATFORMS = ("IOS", "MAC_OS")
SHARED_GO = ["go.mod", "go.sum", "internal/e2ee", "internal/semver",
             "protocol/*.go", "protocol/gen/go", "protocol/agentaccess.proto"]
PATHS = {
    "cli": ["cli", "internal/renderformula", ".goreleaser.yaml", *SHARED_GO],
    "relay": ["relay", *SHARED_GO],
    "web": ["web"],
}
for platform, target in zip(PLATFORMS, ["iOS", "Mac"]):
    PATHS[platform] = [
        "apple/project.yml", "apple/Assets", "apple/Config/Base.xcconfig",
        f"apple/Config/AgentAccess{target}.entitlements", f"apple/Sources/{target}",
        "apple/Packages/AgentAccessCore/Package.swift", "apple/Packages/AgentAccessCore/Package.resolved",
        "apple/Packages/AgentAccessCore/Sources/AgentAccessKit",
        "apple/Packages/AgentAccessCore/Sources/AgentAccessE2EE",
        "protocol/Package.swift", "protocol/Package.resolved", "protocol/gen/swift", "protocol/swift/Sources",
        "protocol/agentaccess.proto",
    ]
EXCLUDE = [":!**/*_test.go", ":!relay/testdata", ":!web/tests", ":!**/*.md"]
# Job names in .github/workflows/ci.yml. The first two are also the required checks on main.
# The macOS check passes pull requests whose suites were skipped as unaffected, so delivery
# also requires each suite to have run and passed on the push to main.
CI_JOBS = {
    "Go, Infra, and GoReleaser (Linux)", "Go Checks and Apple Suite (macOS)",
    "Go Checks and Swift Interop (macOS)", "Cross-Stack E2E (macOS)", "Released Compatibility (macOS)",
    "Apple Packages and Mac App (macOS)", "Apple iOS App (macOS)",
}


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def github(path, *args):
    return json.loads(run("gh", "api", f"repos/{{owner}}/{{repo}}/{path}", *args))


def guard():
    if os.environ.get("GITHUB_RUN_ATTEMPT", "1") != "1":
        raise SystemExit("Dispatch Delivery on main to recompute outstanding work instead of replaying cached jobs.")
    sha = run("git", "rev-parse", "HEAD")
    if sha != os.environ["GITHUB_SHA"] or github("commits/main")["sha"] != sha:
        raise SystemExit("Stale checkout. Use the newest green main run.")
    return sha


def mark(name, source="HEAD"):
    # A newer merge during a deployment must not erase its successful receipt.
    sha = run("git", "rev-parse", source + "^{commit}")
    github("git/refs", "-f", f"ref=refs/tags/delivery/{name}", "-f", f"sha={sha}")
    print(f"Verified {name} at {sha}")


def receipts(component):
    return run("git", "tag", "--sort=-version:refname", "-l", f"delivery/{component}/*").splitlines()


def verified_source(tag):
    sha = run("git", "rev-parse", f"refs/tags/{tag}^{{commit}}")
    remote = github(f"git/ref/tags/{tag}")["object"]
    if remote["type"] != "commit" or remote["sha"] != sha:
        raise SystemExit(f"GitHub disagrees with local receipt {tag}")
    subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"], check=True)
    return sha


def changed(component, base, *extra_paths):
    subprocess.run(["git", "merge-base", "--is-ancestor", base, "HEAD"], check=True)
    return bool(run("git", "diff", "--name-only", base, "HEAD", "--", *PATHS[component], *extra_paths, *EXCLUDE))


def minimum(current, required):
    def parts(v):
        if not v:
            return ()
        if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", v):
            raise ValueError("Invalid CLI minimum. Refusing to deploy.")
        return tuple(map(int, v.split(".")))
    return max(current, required, key=parts)


def bump(tag):
    if tag == BASE:
        return "v" + FLOOR
    major, minor, patch = map(int, tag[1:].split("."))
    if run("git", "diff", "--name-only", tag, "HEAD", "--", "protocol/agentaccess.proto"):
        return f"v{major}.{minor+1}.0"
    return f"v{major}.{minor}.{patch+1}"


def require_ci(sha):
    runs = github(f"actions/workflows/ci.yml/runs?branch=main&event=push&head_sha={sha}")["workflow_runs"]
    if not runs or runs[0]["conclusion"] != "success":
        raise SystemExit("Current main needs successful push CI before delivery.")
    jobs = github(f"actions/runs/{runs[0]['id']}/jobs")["jobs"]
    if not CI_JOBS.issubset({j["name"] for j in jobs if j["conclusion"] == "success"}):
        raise SystemExit("Missing successful required CI jobs on current main")


def verify_infra():
    # Compare committed trees, excluding only the CDK test suite.
    verified = os.environ.get("VERIFIED_INFRA_TREE", "")
    if not re.fullmatch("[0-9a-f]{40}", verified) or subprocess.run(
        ["git", "diff", "--quiet", verified, "HEAD:infra", "--", ":!test/**"]
    ).returncode:
        raise SystemExit("Apply and verify infra on main before setting VERIFIED_INFRA_TREE. See RELEASE.md.")


def plan():
    sha = guard()
    require_ci(sha)
    activation = receipts("activated")
    first = not activation
    if activation:
        verified_source(activation[0])
    result = {"first": first}
    deployed = receipts("relay")
    previous = verified_source(deployed[0]) if deployed else ""
    bootstrap = ""
    if not deployed:
        raw_bootstrap = os.environ.get("BOOTSTRAP_RELAY_REVISION", "").strip()
        if raw_bootstrap:
            if not re.fullmatch(r"[0-9a-f]{40}", raw_bootstrap):
                raise SystemExit("Invalid BOOTSTRAP_RELAY_REVISION. Expected a 40-character commit SHA.")
            try:
                if run("git", "rev-parse", f"{raw_bootstrap}^{{commit}}") != raw_bootstrap:
                    raise SystemExit("BOOTSTRAP_RELAY_REVISION must be a full commit SHA.")
                subprocess.run(["git", "merge-base", "--is-ancestor", raw_bootstrap, "HEAD"], check=True)
            except subprocess.CalledProcessError as exc:
                raise SystemExit("BOOTSTRAP_RELAY_REVISION must be an ancestor commit on main.") from exc
            bootstrap = raw_bootstrap
    result["relay"] = not previous or changed("relay", previous)
    # Only a new relay deployment may recover from the preceding verified release.
    result["rollback_relay"] = verified_source(deployed[1]) if result["relay"] and len(deployed) > 1 else ""
    for component in PLATFORMS:
        tags = receipts(component)
        result[component] = changed(component, verified_source(tags[0]) if tags else BASE)
    result["website"] = "web" if first else "web-store"
    pages = receipts(result["website"])
    result["web"] = not pages or changed("web", verified_source(pages[0]))
    latest = github("releases/latest")["tag_name"]
    if not re.fullmatch(r"v\d+\.\d+\.\d+", latest) or (first and latest not in (BASE, "v" + FLOOR)):
        raise SystemExit("Unexpected latest release. Reconcile activation before continuing.")
    if latest != BASE:
        verified = f"delivery/formula/{latest}"
        if verified_source(verified) != verified_source(latest):
            raise SystemExit("Latest release has no matching verified Formula. Hold the floor.")
    elif not first:
        raise SystemExit("Latest regressed below the active CLI minimum.")
    tag = ""
    if changed("cli", latest):
        tag = bump(latest)
    if first and latest != BASE:
        tag = ""  # finish a partial activation before another release
    stable = run("git", "tag", "--sort=-version:refname", "-l", "v*").splitlines()
    highest = next(t for t in stable if re.fullmatch(r"v\d+\.\d+\.\d+", t))
    if highest != latest:
        if highest != tag or run("git", "rev-parse", highest + "^{commit}") != sha:
            raise SystemExit(f"Unfinished release {highest}. Reconcile tag, assets and tap before continuing.")
    result.update(tag=tag, latest=latest, floor=FLOOR, minimum="" if latest == BASE else FLOOR,
                  previous_relay=previous, bootstrap_relay=bootstrap,
                  relay_sha=sha if result["relay"] else previous)
    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        if sys.argv[1] == "guard":
            guard()
        elif sys.argv[1] == "verify-infra":
            verify_infra()
        elif sys.argv[1] == "formula":
            name = "formula/" + os.environ["TAG"]
            if "delivery/" + name not in receipts("formula"):
                mark(name)
        else:
            mark(sys.argv[1] + "/" + run("git", "rev-list", "--count", "HEAD"))
    else:
        data = json.dumps(plan())
        print(data)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
            print("plan=" + data, file=out)
