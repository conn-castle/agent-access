"""Publish the verified main source as a site-only Pages branch."""
import http.client
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
from contextlib import closing

DELIVERY_HEADERS = {"User-Agent": "AgentAccess-Delivery/1"}
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def git(*args, **kwargs):
    return subprocess.check_output(["git", *args], **kwargs).decode().strip()


def store_home(html):
    old = "App Store for iPhone and iPad"
    new = "App Store for Mac, iPhone and iPad"
    beta = "<p>Mac testers can update through TestFlight.</p>"
    if html.count(old) != 1 or html.count(beta) != 1:
        raise SystemExit("Expected the iOS listing and Mac TestFlight notice before store activation")
    html = html.replace(old, new).replace(beta, "")
    if html.count(new) != 1 or old in html or "TestFlight" in html:
        raise SystemExit("Check the activated store listing and remove stale TestFlight copy")
    return html


def site_tree(source, website):
    # Use a fresh index. Only committed site assets and the two generated files
    # can enter the tree, without touching the checkout used for the receipt.
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, GIT_INDEX_FILE=tmp + "/index")
        git("restore", "--staged", "--source", source, "--",
            "web/404.html", "web/index.html", "web/styles.css", "web/lantern.js",
            "web/sitemap.xml", "web/robots.txt", "web/_routes.json", "web/functions",
            "web/docs", "web/fonts", "web/images", "web/privacy", "web/support", "web/terms", env=env)
        files = {"web/revision.txt": source + "\n"}
        if website == "web-store":
            home = subprocess.check_output(["git", "show", source + ":web/index.html"])
            files["web/index.html"] = store_home(home.decode())
        for path, content in files.items():
            blob = git("hash-object", "-w", "--stdin", input=content.encode())
            git("update-index", "--add", "--cacheinfo", "100644", blob, path, env=env)
        return git("write-tree", env=env)


def pages_tip():
    ref = git("ls-remote", "--refs", "origin", "refs/heads/pages")
    return ref.partition("\t")[0]


def publish(source, website):
    tree = site_tree(source, website)
    parent = pages_tip()
    parents = []
    if parent:
        previous = git("show", parent + ":web/revision.txt")
        subject = git("log", "-1", "--format=%s", parent)
        if not re.fullmatch("[0-9a-f]{40}", previous) or subject != f"Publish web from {previous}":
            raise SystemExit("Unexpected pages tip. Inspect the branch before publishing.")
        git("merge-base", "--is-ancestor", previous, source)
        if git("rev-parse", parent + "^{tree}") == tree:
            print(f"Reusing {parent} for a new Pages build.")
            return parent
        parents = ["-p", parent]
    commit = git("commit-tree", tree, *parents, "-m", f"Publish web from {source}")
    git("push", "origin", commit + ":refs/heads/pages")
    return commit


def trigger(path):
    # The path is a credential. Never follow redirects or report raw responses
    # or exceptions, any of which can contain the hook URL.
    try:
        with closing(http.client.HTTPSConnection("api.cloudflare.com", timeout=30)) as conn:
            conn.request("POST", path, body=b"", headers=DELIVERY_HEADERS)
            response = conn.getresponse()
            if response.status != 200:
                raise SystemExit(f"Pages deploy hook returned HTTP {response.status}")
            data = json.load(response)
            if data["success"] is True and not data.get("errors") and re.fullmatch(UUID, data["result"]["id"]):
                return
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        raise SystemExit("Pages deploy hook request or response failed") from None
    raise SystemExit("Pages deploy hook did not confirm a deployment")


def verify(source, commit):
    pages = {"revision.txt": "revision.txt", "": "index.html", "docs/": "docs/index.html"}
    expected = {url: subprocess.check_output(["git", "show", f"{commit}:web/{path}"])
                for url, path in pages.items()}
    for attempt in range(1, 31):
        for path, content in expected.items():
            url = f"https://agent-access.dev/{path}?rev={source}&attempt={attempt}"
            try:
                # Ask Cloudflare for the original bytes without injected analytics.
                request = urllib.request.Request(url, headers={**DELIVERY_HEADERS, "Accept": "text/plain"})
                with urllib.request.urlopen(request, timeout=15) as response:
                    if response.read() == content:
                        continue
                reason = "content mismatch"
            except (OSError, http.client.HTTPException) as error:
                reason = str(error)
            print(f"Waiting for /{path} (attempt {attempt}): {reason}", flush=True)
            break
        else:
            if pages_tip() != commit:
                raise SystemExit("The pages branch changed during verification.")
            return
        time.sleep(10)
    raise SystemExit(f"Pages did not serve the expected revision, home and docs. Check the hook build for {commit}.")


def main():
    hook = re.fullmatch(r"https://api\.cloudflare\.com(/client/v4/pages/webhooks/deploy_hooks/" + UUID + ")",
                        os.environ.pop("PAGES_DEPLOY_HOOK", ""))
    if not hook:
        raise SystemExit("Missing or invalid PAGES_DEPLOY_HOOK")
    sha = os.environ["GITHUB_SHA"]
    name = os.environ["WEBSITE"]
    if name not in ("web", "web-store") or git("rev-parse", "HEAD") != sha:
        raise SystemExit("Expected the guarded main checkout and a valid website target.")
    commit = publish(sha, name)
    if pages_tip() != commit:
        raise SystemExit("The pages branch changed before triggering the build.")
    trigger(hook[1])
    verify(sha, commit)


if __name__ == "__main__":
    main()
