"""Exercise the Pages publisher against a disposable Git remote, offline."""
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from web import publish


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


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
        offline = patch("urllib.request.urlopen", side_effect=AssertionError("Unexpected HTTP request"))
        self.request = offline.start()
        self.addCleanup(offline.stop)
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

    @patch("time.sleep", lambda seconds: None)
    def test_publish_and_verify(self):
        sha = self.sha
        home = Path("web/index.html").read_bytes()
        docs = Path("web/docs/index.html").read_bytes()
        Path("web/images/private.txt").write_text("untracked")
        Path("web/index.html").write_text("dirty")
        live = {"/revision.txt": (sha + "\n").encode(), "/": home, "/docs/": docs}

        def serve(url, timeout):
            self.assertTrue(url.startswith("https://agent-access.dev/"))
            return io.BytesIO(live[urlsplit(url).path])

        self.request.side_effect = serve
        publish.main()
        first = git("rev-parse", "origin/pages")
        self.assertEqual(git("rev-list", "--count", first), "1")
        changes = git("diff", "--name-status", sha, first).splitlines()
        excluded = git("ls-files", ".github", "web/package.json", "web/publish.py", "web/tests")
        self.assertCountEqual(changes, ["D\t" + path for path in excluded.splitlines()] + ["A\tweb/revision.txt"])

        # Activation can change the copy while the main revision stays the same.
        # A stale home must fail even when revision.txt already matches.
        os.environ["WEBSITE"] = "web-store"
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "automatic build"):
            publish.main()
        second = git("rev-parse", "origin/pages")
        self.assertEqual(git("rev-parse", second + "^"), first)
        self.assertEqual(git("diff", "--name-only", first, second), "web/index.html")
        live["/"] = subprocess.check_output(["git", "show", second + ":web/index.html"])
        self.assertIn(b"App Store for Mac, iPhone and iPad", live["/"])
        self.assertNotIn(b"TestFlight", live["/"])

        # Retries must verify all three responses without pushing anything.
        hook = Path(".git/hooks/pre-push")
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        for path in ("/revision.txt", "/docs/"):
            with patch.dict(live, {path: b"stale"}), redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(SystemExit, "automatic build"):
                    publish.main()
        publish.main()
        self.assertEqual(git("rev-parse", "HEAD"), sha)
        self.assertEqual(git("rev-parse", "origin/pages"), second)

    def test_refuse_unexpected_branch(self):
        # A normal push by another writer must not be overwritten.
        Path("web/revision.txt").write_text(self.sha + "\n")
        git("add", "web/revision.txt")
        git("commit", "-qm", "Unrelated work")
        git("push", "origin", "HEAD:pages")
        os.environ["GITHUB_SHA"] = git("rev-parse", "HEAD")
        with self.assertRaisesRegex(SystemExit, "Unexpected pages tip"):
            publish.main()
        self.assertEqual(git("rev-parse", "origin/pages"), os.environ["GITHUB_SHA"])
