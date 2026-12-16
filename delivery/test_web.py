"""Exercise the Pages publisher against a disposable Git remote, offline."""
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from web import publish


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


@patch("http.client.HTTPSConnection")
class Pages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        clean = patch.dict(os.environ, {
            "PATH": os.environ["PATH"], "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CEILING_DIRECTORIES": str(root), "GIT_ALLOW_PROTOCOL": "file", "WEBSITE": "web",
        }, clear=True)
        clean.start()
        self.addCleanup(clean.stop)
        shutil.copytree("web", root / "source/web", ignore=shutil.ignore_patterns(".*", "__pycache__", "node_modules"))
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(root / "source")
        git("init", "--template=", "-qb", "main")
        git("init", "--template=", "-q", "--bare", "../remote.git")
        git("remote", "add", "origin", "../remote.git")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.invalid")
        Path(".github/workflows").mkdir(parents=True)
        Path(".github/workflows/test.yml").touch()
        git("add", ".")
        git("commit", "-qm", "Source")
        self.sha = os.environ["GITHUB_SHA"] = git("rev-parse", "HEAD")
        self.path = "/client/v4/pages/webhooks/deploy_hooks/" + str(uuid.uuid4())

    def deliver(self):
        os.environ["PAGES_DEPLOY_HOOK"] = "https://api.cloudflare.com" + self.path
        with redirect_stdout(io.StringIO()):
            publish.main()

    @patch("time.sleep", lambda seconds: None)
    @patch("urllib.request.urlopen")
    def test_publish_and_verify(self, request, https):
        conn = https.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"success": True, "errors": [], "result": {"id": str(uuid.uuid4())}})
        sha = self.sha
        live = {"/revision.txt": (sha + "\n").encode(), "/": Path("web/index.html").read_bytes(),
                "/docs/": Path("web/docs/index.html").read_bytes()}
        Path("web/images/private.txt").write_text("untracked")
        Path("web/index.html").write_text("dirty")

        headers = {"User-Agent": "AgentAccess-Delivery/1"}

        def serve(req, timeout):
            self.assertEqual(req.get_header("User-agent"), headers["User-Agent"])
            self.assertEqual(req.get_header("Accept"), "text/plain")
            self.assertTrue(req.full_url.startswith("https://agent-access.dev/"))
            return io.BytesIO(live[urlsplit(req.full_url).path])

        request.side_effect = serve
        self.deliver()
        conn.request.assert_called_once_with("POST", self.path, body=b"", headers=headers)
        first = git("rev-parse", "origin/pages")
        self.assertEqual(git("rev-list", "--count", first), "1")
        changes = git("diff", "--name-status", sha, first).splitlines()
        excluded = git("ls-files", ".github", "web/package.json", "web/publish.py", "web/tests")
        self.assertCountEqual(changes, ["D\t" + path for path in excluded.splitlines()] + ["A\tweb/revision.txt"])

        # Reject stale copy even when the revision already matches.
        os.environ["WEBSITE"] = "web-store"
        with self.assertRaisesRegex(SystemExit, "Pages did not serve"):
            self.deliver()
        second = git("rev-parse", "origin/pages")
        self.assertEqual(git("rev-parse", second + "^"), first)
        self.assertEqual(git("diff", "--name-only", first, second), "web/index.html")
        live["/"] = subprocess.check_output(["git", "show", second + ":web/index.html"])
        self.assertIn(b"App Store for Mac, iPhone and iPad", live["/"])
        self.assertNotIn(b"TestFlight", live["/"])

        hook = Path(".git/hooks/pre-push")
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        for path in ("/revision.txt", "/docs/"):
            with patch.dict(live, {path: b"stale"}), self.assertRaisesRegex(SystemExit, "Pages did not serve"):
                self.deliver()
        conn.request.reset_mock()
        self.deliver()
        conn.request.assert_called_once_with("POST", self.path, body=b"", headers=headers)
        self.assertEqual(git("rev-parse", "HEAD"), sha)
        self.assertEqual(git("rev-parse", "origin/pages"), second)

    def test_hook_errors_do_not_expose_path(self, https):
        with self.assertRaisesRegex(SystemExit, "PAGES_DEPLOY_HOOK"):
            publish.main()
        self.assertFalse(git("ls-remote", "origin", "refs/heads/pages"))
        response = https.return_value.getresponse.return_value
        response.read.return_value = self.path
        for status in (302, 503, 200):
            response.status = status
            with self.assertRaisesRegex(SystemExit, "deploy hook") as failure:
                self.deliver()
            self.assertNotIn(self.path, str(failure.exception))
        self.assertEqual(https.return_value.request.call_count, 3)

    def test_refuse_unexpected_branch(self, https):
        Path("web/revision.txt").write_text(self.sha + "\n")
        git("add", "web/revision.txt")
        git("commit", "-qm", "Unrelated work")
        git("push", "origin", "HEAD:pages")
        os.environ["GITHUB_SHA"] = git("rev-parse", "HEAD")
        with self.assertRaisesRegex(SystemExit, "Unexpected pages tip"):
            self.deliver()
        https.return_value.request.assert_not_called()
        self.assertEqual(git("rev-parse", "origin/pages"), os.environ["GITHUB_SHA"])
