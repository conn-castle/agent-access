#!/usr/bin/env python3
"""Build isolated Debug fixtures and capture their real windows and Simulator displays."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import fcntl
from html import escape
import itertools
import json
import math
import os
from pathlib import Path
import platform
import plistlib
import re
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote
import uuid

from capture_graphics import Graphics

ROOT = Path(__file__).resolve().parents[2]
APPLE = ROOT / "apple"
RESULTS = ROOT / ".agent-layer/cache/screenshots"
BUNDLE = "com.conncastle.agentaccess.capture"
FIXTURE_MARKER = b"AgentAccessNativeCaptureFixtureV1"
PLATFORMS = ("mac", "iphone", "ipad")
APPEARANCES = ("light", "dark")
SCENES = (
    "requests.empty", "requests.pending", "requests.multiple", "requests.snoozed",
    "requests.long", "requests.remote", "requests.deny",
    "session.live", "session.code", "session.info", "session.completed", "session.failed",
    "history.list", "history.detail", "history.empty", "history.loading", "history.error",
    "history.unreadable", "settings", "devices", "account", "pairing", "revoke", "plan",
    "signed-out", "first-host", "key-sync", "panel.collapsed", "panel.expanded", "panel.live",
)
SETTINGS = {"settings", "devices", "account", "pairing", "revoke", "plan"}
EXTRA_SETTINGS = ("diagnostics", "support", "delete-account")
FAMILIES = {"iphone": "iPhone", "ipad": "iPad"}
LOCALE = ("-AppleLanguages", "(en)", "-AppleLocale", "en_US")
EMPTY_STATUS_BAR = "Current Status Bar Overrides:\n============================="
ERRORS = (OSError, RuntimeError, ValueError)


def command(*args, timeout=60, env=None, log=None):
    name = " ".join(str(arg) for arg in (args if args[:3] == ("xcrun", "simctl", "ui") else args[:4]))
    try:
        result = subprocess.run(args, env=env, text=True, timeout=timeout,
                                stdout=log or subprocess.PIPE,
                                stderr=subprocess.STDOUT if log else subprocess.PIPE)
    except subprocess.TimeoutExpired as error:
        raise TimeoutError(f"{name} timed out after {timeout}s") from error
    if result.returncode:
        detail = ((result.stderr or result.stdout).strip() if not log else f"see {log.name}")
        raise RuntimeError(f"{name} exited {result.returncode}: {detail}")
    return result.stdout.strip() if not log else ""


def simctl(*args, **options):
    return command("xcrun", "simctl", *args, **options)


def build(kind, products, output):
    project = APPLE / "AgentAccess.xcodeproj"
    scheme = "AgentAccessMac" if kind == "mac" else "AgentAccessiOS"
    if not (project / "xcshareddata/xcschemes" / f"{scheme}.xcscheme").is_file():
        raise RuntimeError(f"Missing generated {scheme} scheme in {project}; generate the project first")
    destination = f"platform=macOS,arch={platform.machine()}" if kind == "mac" else "generic/platform=iOS Simulator"
    print(f"Building {scheme} (Debug)", flush=True)
    with (output / f"build-{kind}.log").open("w") as log:
        command("xcodebuild", "-project", project, "-scheme", scheme, "-configuration", "Debug",
                "-destination", destination, f"CONFIGURATION_BUILD_DIR={products}",
                f"AGENT_ACCESS_BUNDLE_ID={BUNDLE}", "CODE_SIGNING_ALLOWED=NO",
                "CODE_SIGNING_REQUIRED=NO", "CODE_SIGN_ENTITLEMENTS=", "DEVELOPMENT_TEAM=",
                "CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO", "ENABLE_DEBUG_DYLIB=NO",
                "build", timeout=1200, log=log)
    bundle = products / f"{scheme}.app"
    layout = bundle / "Contents" if kind == "mac" else bundle
    with (layout / "Info.plist").open("rb") as stream:
        info = plistlib.load(stream)
    identifier = info.get("CFBundleIdentifier", "")
    if identifier != BUNDLE or not identifier.endswith(".capture"):
        raise RuntimeError(f"Unexpected bundle ID in {scheme}: {identifier!r}")
    executable_dir = layout / "MacOS" if kind == "mac" else layout
    executable = executable_dir / info["CFBundleExecutable"]
    if FIXTURE_MARKER not in executable.read_bytes():
        raise RuntimeError(f"{scheme} has no Debug capture startup marker; verify fixture integration "
                           "and regenerate the project if fixture files are missing")
    return bundle, executable, info


def version_key(version):
    return tuple(int(part) for part in version.split("."))


def dedicated_simulator(kind, requested, inventory):
    family = FAMILIES[kind]
    name = f"Agent Access Capture {family}"
    types = {item["identifier"]: item for item in inventory["devicetypes"]}
    runtimes = sorted(
        (item for item in inventory["runtimes"] if item["isAvailable"]
         and item.get("platform") == "iOS" and version_key(item["version"]) >= (18,)),
        key=lambda item: version_key(item["version"]), reverse=True,
    )
    matches = [
        (device, runtime) for runtime in runtimes
        for device in inventory["devices"].get(runtime["identifier"], [])
        if device["isAvailable"] and device["name"] == name
        and types[device["deviceTypeIdentifier"]]["productFamily"] == family
        and (not requested or device["udid"].lower() == requested.lower())
    ]
    if len(matches) == 1:
        return matches[0]
    if requested or matches:
        reason = "does not identify an available" if requested else "is needed to pick one"
        raise RuntimeError(f"{family.upper()}_UDID {reason} dedicated simulator named {name!r}")
    for runtime in runtimes:
        for device_type in runtime.get("supportedDeviceTypes", []):
            if device_type["productFamily"] == family:
                udid = simctl("create", name, device_type["identifier"], runtime["identifier"])
                return dict(udid=udid, state="Shutdown", deviceTypeIdentifier=device_type["identifier"]), runtime
    raise RuntimeError(f"No installed iOS runtime supports an {family} capture simulator")


def valid_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def valid_int(value):
    return type(value) is int and value > 0


def geometry(marker, mac):
    fields = ("width", "height", "scale")
    result = {key: marker.get(key) for key in fields}
    if any(not valid_number(value) or value <= 0 for value in result.values()):
        raise RuntimeError("Readiness needs positive width, height and scale")
    if mac:
        window, inset = marker.get("window"), marker.get("topInset")
        if not valid_int(window) or not valid_number(inset) or not 0 <= inset < result["height"]:
            raise RuntimeError("Mac readiness needs a window ID and an in-frame topInset")
        result.update(window=window, topInset=inset)
    return result


def wait_ready(path, token, scene, appearance, pid, mac, timeout, process=None):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process and process.poll() is not None:
            raise RuntimeError(f"Fixture process {pid} exited {process.returncode} before readiness")
        try:
            raw = path.read_text()
            break
        except FileNotFoundError:
            time.sleep(0.1)
    else:
        raise RuntimeError(f"Timed out after {timeout:g}s waiting for {path.name} from PID {pid}")
    marker = json.loads(raw)
    if not isinstance(marker, dict):
        raise RuntimeError("Readiness must be a JSON object")
    expected = dict(id=token, scene=scene, appearance=appearance, pid=pid)
    if any(marker.get(key) != value for key, value in expected.items()) or not valid_int(marker.get("pid")):
        raise RuntimeError("Readiness does not match the launch token, scene, appearance and PID")
    if not mac and marker.get("foreground") is not True:
        raise RuntimeError("Fixture reported it is not foreground-active")
    return marker


def snapshot(graphics, output, result, measured, role, capture):
    relative = Path(result["platform"]) / result["appearance"] / f"{result['scene']}{role}.png"
    png = output / relative
    png.parent.mkdir(parents=True, exist_ok=True)
    pending = png.with_suffix(".pending.png")
    try:
        capture(pending)
        pixels = graphics.png_size(pending)
        scale = measured["scale"]
        for dimension, actual in zip(("width", "height"), pixels):
            expected = measured[dimension] * scale
            if abs(actual - expected) > (max(2, scale) if result["platform"] == "mac" else 1):
                raise RuntimeError(f"{png.name} is {pixels[0]}×{pixels[1]} px; "
                                   f"readiness expects {measured['width'] * scale:g}×"
                                   f"{measured['height'] * scale:g} px")
        pending.rename(png)
    finally:
        pending.unlink(missing_ok=True)
    result["images"].append(dict(path=relative.as_posix(), role=role or "primary",
                                 pixels=list(pixels), **measured))


def stop_process(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def capture_mac(graphics, executable, output, result, timeout, insets):
    token = uuid.uuid4().hex
    scene, appearance = result["scene"], result["appearance"]
    args = ("--capture-scene", scene, "--appearance", appearance, "--capture-id", token)
    with tempfile.TemporaryDirectory(prefix="aa-ready-") as temporary, ExitStack() as cleanup:
        marker_path = Path(temporary) / f"aa-{token}.json"
        logfile = output / "mac" / appearance / f"{scene}.log"
        logfile.parent.mkdir(parents=True, exist_ok=True)
        log = cleanup.enter_context(logfile.open("w"))
        process = subprocess.Popen([executable, *args, "--capture-ready", marker_path, *LOCALE],
                                   env=dict(os.environ, TZ="UTC"), stdout=log, stderr=subprocess.STDOUT)
        cleanup.callback(stop_process, process)
        result.update(id=token, pid=process.pid, log=logfile.relative_to(output).as_posix())
        marker = wait_ready(marker_path, token, scene, appearance, process.pid, True, timeout, process)
        primary = geometry(marker, True)
        sheets = marker.get("sheets", [])
        if not isinstance(sheets, list) or any(not isinstance(sheet, dict) for sheet in sheets):
            raise RuntimeError("Mac readiness sheets must be an array of owned windows")
        windows = [primary, *(geometry(sheet, True) for sheet in sheets)]
        if len({item["window"] for item in windows}) != len(windows):
            raise RuntimeError("Readiness reports the same Mac window more than once")
        for index, measured in enumerate(windows):
            window, width, height = (measured[key] for key in ("window", "width", "height"))

            def capture(path):
                bounds = graphics.owned_bounds(window, process.pid, width, height)
                path.write_bytes((marker_path.parent / f"{window}.png").read_bytes())
                if process.poll() is not None or graphics.owned_bounds(window, process.pid, width, height) != bounds:
                    raise RuntimeError(f"Window {window} moved or closed during capture")
                measured["bounds"] = bounds

            snapshot(graphics, output, result, measured, f".sheet-{index}" if index else "", capture)
        if scene in SETTINGS or scene in EXTRA_SETTINGS:
            inset = primary["topInset"]
            reference = insets.setdefault(appearance, (scene, inset))
            if abs(inset - reference[1]) > 1:
                raise RuntimeError(f"Popover top inset is {inset:g} pt; {reference[0]} measured {reference[1]:g} pt")


def capture_sim(graphics, udid, container, output, result, timeout):
    token = uuid.uuid4().hex
    scene, appearance = result["scene"], result["appearance"]
    marker_path = container / "tmp" / f"aa-{token}.json"
    try:
        launch = simctl("launch", "--terminate-running-process", udid, BUNDLE,
                        "--capture-scene", scene, "--appearance", appearance, "--capture-id", token,
                        *LOCALE, env=dict(os.environ, SIMCTL_CHILD_TZ="UTC"))
        match = re.fullmatch(re.escape(BUNDLE) + r":\s+([1-9]\d*)", launch)
        if not match:
            raise RuntimeError(f"Could not read fixture PID from simctl launch: {launch!r}")
        pid = int(match.group(1))
        result.update(id=token, pid=pid)
        marker = wait_ready(marker_path, token, scene, appearance, pid, False, timeout)
        measured = geometry(marker, False)

        def capture(path):
            # Xcode 26 rejects "primary". Xcode 27 keeps "internal" as an alias.
            # The hosted Simulator can take over a minute to deliver a frame after a cold boot.
            simctl("io", udid, "screenshot", "--display=internal", "--type=png", "--mask=ignored",
                   path, timeout=180)

        snapshot(graphics, output, result, measured, "", capture)
    finally:
        marker_path.unlink(missing_ok=True)


def run_cases(capture, kind, cases, manifest):
    for scene, appearance in cases:
        result = dict(platform=kind, scene=scene, appearance=appearance, images=[])
        manifest["captures"].append(result)
        print(f"{kind} {appearance} {scene}", flush=True)
        try:
            capture(result)
        except ERRORS as error:
            result["error"] = str(error)
            failure(manifest, kind, f"{appearance} {scene}: {error}")


def failure(manifest, kind, message):
    manifest["failures"].append(dict(platform=kind, error=str(message)))
    print(f"{kind}: {message}", file=sys.stderr, flush=True)


def read_ui(udid, option):
    # On first boot the UI service can still be starting after bootstatus completes.
    # Retry only an unanswered read, before changing the device's settings.
    try:
        return simctl("ui", udid, option)
    except TimeoutError as error:
        print(f"{error}. Retrying the UI read once.", file=sys.stderr, flush=True)
        return simctl("ui", udid, option, timeout=120)


def run_simulator(graphics, kind, device, bundle, output, cases, manifest, timeout):
    udid = device["udid"]
    with ExitStack() as cleanup:
        def restore(*args):
            try:
                simctl(*args)
            except ERRORS as error:
                failure(manifest, kind, f"Cleanup failed: {error}")

        if device["state"] == "Shutdown":
            simctl("boot", udid)
            cleanup.callback(restore, "shutdown", udid)
        elif device["state"] != "Booted":
            raise RuntimeError(f"Dedicated simulator state is {device['state']!r}; wait for it to settle")
        print(f"{kind}: waiting for Simulator startup", flush=True)
        simctl("bootstatus", udid, timeout=300)
        print(f"{kind}: checking appearance and text size", flush=True)
        appearance = read_ui(udid, "appearance")
        content_size = read_ui(udid, "content_size")
        if appearance not in APPEARANCES or content_size in ("", "unknown", "unsupported"):
            raise RuntimeError("Could not read restorable Simulator appearance and content size")
        cleanup.callback(restore, "ui", udid, "appearance", appearance)
        if content_size != "large":
            cleanup.callback(restore, "ui", udid, "content_size", content_size)
            simctl("ui", udid, "content_size", "large")
        # CoreSimulator can clear overrides wholesale but cannot restore an arbitrary prior set.
        if simctl("status_bar", udid, "list") not in ("", EMPTY_STATUS_BAR):
            raise RuntimeError("Dedicated simulator already has status-bar overrides; clear them "
                               "explicitly on this simulator before capture")
        cleanup.callback(restore, "status_bar", udid, "clear")
        simctl("status_bar", udid, "override", "--time", "9:41", "--dataNetwork", "wifi",
               "--wifiMode", "active", "--wifiBars", "3", "--cellularMode", "active",
               "--cellularBars", "4", "--batteryState", "discharging", "--batteryLevel", "100")
        simctl("install", udid, bundle, timeout=120)
        cleanup.callback(restore, "uninstall", udid, BUNDLE)
        container = Path(simctl("get_app_container", udid, BUNDLE, "data"))
        if not container.is_absolute() or not container.is_dir():
            raise RuntimeError("simctl did not return an existing absolute fixture data container")

        # Each app launch also checks the key window's actual appearance before capture.
        for mode, group in itertools.groupby(cases, key=lambda item: item[1]):
            if mode != appearance:
                simctl("ui", udid, "appearance", mode)
                if simctl("ui", udid, "appearance") != mode:
                    raise RuntimeError(f"Simulator did not switch to {mode}")
                appearance = mode
            run_cases(lambda result: capture_sim(graphics, udid, container, output, result, timeout),
                      kind, group, manifest)


def contact_sheet(output, manifest, baseline):
    def image_link(path, label):
        url = escape(quote(os.path.relpath(path, output)))
        label = escape(label)
        return f'<figure><a href="{url}"><img src="{url}" alt="{label}" loading="lazy"></a>' \
               f'<figcaption>{label}</figcaption></figure>'

    previous = {}
    if baseline:
        baseline = baseline.resolve()
        with (baseline / "manifest.json").open() as stream:
            old = json.load(stream)
        for result in old["captures"]:
            for image in result["images"]:
                device = old["devices"][result["platform"]]
                key = comparison_key(result, device, image)
                path = (baseline / image["path"]).resolve()
                if path.is_relative_to(baseline) and path.is_file():
                    previous[key] = path

    parts = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Access screenshots</title>
<style>
  :root { color-scheme: light dark; font: 16px system-ui }
  body { margin: 2rem auto; padding: 0 1rem; max-width: 100rem }
  section { border-top: 1px solid GrayText; padding: .75rem 0 1.25rem }
  .images { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(17rem,100%), 1fr)); gap: 1rem }
  figure { margin: 0; min-width: 0 }
  img { max-width: 100%; max-height: 32rem; object-fit: contain; display: block }
  figcaption { margin-top: .5rem }
</style>
<h1>Agent Access screenshots</h1><p><a href="manifest.json">Run manifest</a></p>''']
    if manifest["failures"]:
        parts.append("<h2>Failures</h2><ul>")
        for entry in manifest["failures"]:
            parts.append(f"<li>{escape(entry['platform'])} · {escape(entry['error'])}</li>")
        parts.append("</ul>")
    if baseline:
        parts.append("<p>Earlier images appear where platform, model, OS build and scale match.</p>")
    for kind in PLATFORMS:
        if kind not in manifest["devices"]:
            continue
        parts.append(f"<h2>{kind}</h2>")
        for scene in dict.fromkeys(result["scene"] for result in manifest["captures"]):
            cases = [result for result in manifest["captures"]
                     if result["platform"] == kind and result["scene"] == scene]
            if not cases:
                continue
            parts.append(f'<section><h3>{scene}</h3><div class="images">')
            for result in cases:
                for image in result["images"]:
                    label = result["appearance"]
                    if image["role"] != "primary":
                        label += f" · {image['role'].lstrip('.')}"
                    match = previous.get(comparison_key(result, manifest["devices"][kind], image))
                    if match:
                        parts.append(image_link(match, f"Baseline · {label}"))
                    parts.append(image_link(output / image["path"], label))
            parts.append("</div></section>")
    parts.append("</html>")
    (output / "index.html").write_text("\n".join(parts) + "\n")


def comparison_key(result, device, image):
    return (result["platform"], result["scene"], result["appearance"], image["role"],
            device["model"], device["osBuild"], image["scale"])


def capture_run(args, output, manifest):
    if sys.platform != "darwin":
        raise RuntimeError("Native capture requires macOS and Xcode")
    manifest["xcode"] = command("xcodebuild", "-version")
    manifest["revision"] = command("git", "-C", ROOT, "rev-parse", "HEAD")
    manifest["dirty"] = bool(command("git", "-C", ROOT, "status", "--short"))
    graphics = Graphics()
    ios_products = None
    ios_error = None
    products = Path.home() / "Library/Caches/agent-access-screenshots"
    for kind in args.platforms:
        cases = [(scene, appearance) for appearance in args.appearances for scene in args.scenes
                 if kind == "mac" or not is_mac_only(scene)]
        if not cases:
            continue
        try:
            if kind == "mac":
                graphics.check_mac_access()
                _, executable, info = build(kind, products / kind, output)
                manifest["devices"][kind] = dict(
                    model=command("/usr/sbin/sysctl", "-n", "hw.model"),
                    osVersion=command("/usr/bin/sw_vers", "-productVersion"),
                    osBuild=command("/usr/bin/sw_vers", "-buildVersion"),
                    appBuild=info["CFBundleVersion"])
                insets = {}
                run_cases(lambda result: capture_mac(graphics, executable, output, result,
                                                     args.timeout, insets), kind, cases, manifest)
            else:
                inventory = json.loads(simctl("list", "-j"))
                device, runtime = dedicated_simulator(kind, getattr(args, f"{kind}_udid"), inventory)
                if ios_error:
                    raise RuntimeError(ios_error)
                if ios_products is None:
                    try:
                        ios_products = build("ios", products / "ios", output)
                    except ERRORS as error:
                        ios_error = str(error)
                        raise
                bundle, _, info = ios_products
                manifest["devices"][kind] = dict(
                    udid=device["udid"], model=device["deviceTypeIdentifier"],
                    osVersion=runtime["version"], osBuild=runtime["buildversion"],
                    appBuild=info["CFBundleVersion"])
                run_simulator(graphics, kind, device, bundle, output, cases, manifest, args.timeout)
        except ERRORS as error:
            failure(manifest, kind, error)


def is_mac_only(scene):
    return scene.startswith("panel.") or scene in EXTRA_SETTINGS


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=("all", *PLATFORMS), default=os.getenv("PLATFORM") or "all")
    scenes = (*SCENES, *EXTRA_SETTINGS)
    parser.add_argument("--scene", choices=scenes, default=os.getenv("SCENE") or None)
    parser.add_argument("--appearance", choices=("both", *APPEARANCES),
                        default=os.getenv("APPEARANCE") or "both")
    parser.add_argument("--iphone-udid", default=os.getenv("IPHONE_UDID"))
    parser.add_argument("--ipad-udid", default=os.getenv("IPAD_UDID"))
    parser.add_argument("--baseline", type=Path, default=os.getenv("BASELINE") or None)
    parser.add_argument("--timeout", type=float, default=35, help="per-launch readiness timeout in seconds")
    args = parser.parse_args()
    for label, value, choices in (("PLATFORM", args.platform, ("all", *PLATFORMS)),
                                   ("APPEARANCE", args.appearance, ("both", *APPEARANCES)),
                                   ("SCENE", args.scene, (None, *scenes))):
        if value not in choices:
            parser.error(f"{label} has an invalid value: {value!r}")
    if args.scene and is_mac_only(args.scene) and args.platform in FAMILIES:
        parser.error(f"{args.scene} is Mac-only")
    if not valid_number(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.baseline:
        args.baseline = args.baseline.resolve()
        if not (args.baseline / "manifest.json").is_file():
            parser.error("--baseline must be a previous run directory with manifest.json")
    args.platforms = PLATFORMS if args.platform == "all" else (args.platform,)
    args.appearances = APPEARANCES if args.appearance == "both" else (args.appearance,)
    args.scenes = (args.scene,) if args.scene else scenes
    return args


def main():
    args = parse_args()
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    output = RESULTS / run
    output.mkdir(parents=True)
    print(f"Output: {output}", flush=True)
    manifest = dict(run=run, configuration="Debug", bundle=BUNDLE,
                    requested=dict(platforms=args.platforms, appearances=args.appearances, scenes=args.scenes),
                    devices={}, captures=[], failures=[],
                    unchecked=["Mac status item, detached popover arrow and isolated-desktop anchor",
                               "Clipped controls, focus, navigation and accessibility interactions "
                               "need UI tests"])
    lock_dir = Path.home() / "Library/Caches"
    try:
        lock_dir.mkdir(parents=True, exist_ok=True)
        with (lock_dir / "agent-access-screenshots.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError("Another native screenshot runner holds the capture lock") from error
            capture_run(args, output, manifest)
    except ERRORS as error:
        failure(manifest, "run", error)
    except KeyboardInterrupt:
        failure(manifest, "run", "Capture interrupted")
    finally:
        try:
            contact_sheet(output, manifest, args.baseline)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
            failure(manifest, "report", f"Could not read baseline: {error}")
            contact_sheet(output, manifest, None)
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{output / 'index.html'}", flush=True)
    return bool(manifest["failures"])


def interrupt(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupt)
    sys.exit(main())
