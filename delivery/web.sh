#!/usr/bin/env bash
set -euo pipefail
# Keep tests, package metadata and function sources out of the static upload.
cd web
site="$RUNNER_TEMP/site"
mkdir "$site"
cp -R ./*.html ./*.css ./*.js ./*.xml ./*.txt _routes.json docs fonts images privacy support terms "$site/"
# Refuse to race Cloudflare's independent production Git deployment.
python3 - "$site/index.html" <<'PYTHON'
import json, os, sys, urllib.request
from pathlib import Path

if os.environ["WEBSITE"] == "web-store":
    home = Path(sys.argv[1])
    html = home.read_text()
    old = "App Store for iPhone and iPad"
    new = "App Store for Mac, iPhone and iPad"
    beta = "<p>Mac testers can update through TestFlight.</p>"
    if html.count(old) != 1 or html.count(beta) != 1:
        raise SystemExit("Expected the iOS listing and Mac TestFlight notice before store activation")
    html = html.replace(old, new).replace(beta, "")
    if html.count(new) != 1 or old in html or "TestFlight" in html:
        raise SystemExit("Check the activated store listing and remove stale TestFlight copy")
    home.write_text(html)

url = "https://api.cloudflare.com/client/v4/accounts/" + os.environ["CLOUDFLARE_ACCOUNT_ID"] + "/pages/projects/agent-access"
req = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"]})
with urllib.request.urlopen(req, timeout=30) as response:
    project = json.load(response)["result"]
if project["production_branch"] != "main" or project["source"]["config"]["production_deployments_enabled"] is not False:
    raise SystemExit("Require Pages main and disabled Git production deployments before uploading")
PYTHON
echo "$GITHUB_SHA" > "$site/revision.txt"
"$RUNNER_TEMP/tools/node_modules/.bin/wrangler" pages deploy "$site" \
  --project-name agent-access --branch main --commit-hash "$GITHUB_SHA"
for attempt in {1..30}; do
  query="?rev=$GITHUB_SHA&attempt=$attempt"
  if curl -fsSL "https://agent-access.dev/revision.txt$query" | cmp - "$site/revision.txt" &&
     curl -fsSL "https://agent-access.dev/$query" | cmp - "$site/index.html" &&
     curl -fsSL "https://agent-access.dev/docs/$query" | cmp - "$site/docs/index.html"; then
    exit 0
  fi
  sleep 10
done
echo 'Pages custom domain did not serve the deployed revision, home and docs' >&2
exit 1
