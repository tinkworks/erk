#!/usr/bin/env bash
# Tests for realtext.py without a network: a local repository stands in for GitHub's, and a stub
# `gh` serves a zip of job logs. Also: the committed manifest and baseline name the same text.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

python3 -I - "$here" <<'E'
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(sys.argv.pop(1))
SCRIPT = HERE / "realtext.py"


def git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, text=True, check=True)
    return done.stdout.strip()


class Fetch(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name).resolve()
        repo = self.tmp / "remote" / "tinkworks" / "demo"
        repo.mkdir(parents=True)
        git(repo, "init", "-q", "-b", "main")
        self.commits = []
        for n, files in enumerate([
            {"README.md": "one\n", "left-out/a.md": "skipped\n", "Cargo.lock": "lock 1\n"},
            {"docs/guide.md": "two\n"},
            {"README.md": "three\n"},
        ]):
            for name, text in files.items():
                (repo / name).parent.mkdir(exist_ok=True)
                (repo / name).write_text(text)
            git(repo, "add", ".")
            git(repo, "commit", "-q", "-m", f"commit {n}")
            self.commits.append(git(repo, "rev-parse", "HEAD"))
        # Not pinned, so nothing of it may be fetched into a document.
        (repo / "README.md").write_text("later\n")
        git(repo, "commit", "-q", "-a", "-m", "later")

        with zipfile.ZipFile(self.tmp / "logs.zip", "w") as z:
            z.writestr("1_test.txt", "test log\n")
            z.writestr("0_build.txt", "build log\n")
            z.writestr("test/system.txt", "a repeat\n")
        stub = self.tmp / "bin" / "gh"
        stub.parent.mkdir()
        stub.write_text(
            "#!/bin/sh\n"
            'case "$2" in\n'
            f"  */runs/7/logs) exec cat '{self.tmp}/logs.zip' ;;\n"
            "  */runs/8/logs) echo 'gh: Gone (HTTP 410)' >&2; exit 1 ;;\n"
            "  *) echo 'gh: Bad gateway (HTTP 502)' >&2; exit 1 ;;\n"
            "esac\n"
        )
        stub.chmod(0o755)
        self.out = self.tmp / "out"
        self.manifest = self.tmp / "realtext.json"
        base = {"repo": "tinkworks/demo", "commit": self.commits[-1]}
        paths = [":/", ":(exclude,top)left-out"]
        self.sources = [
            {"id": "demo-diff", "kind": "diff", **base, "since": self.commits[0], "paths": paths},
            {"id": "demo-docs", "kind": "docs", **base, "paths": ["*.md", paths[1]]},
            {"id": "demo-lock", "kind": "lockfile", **base, "paths": ["*.lock"]},
            {"id": "demo-log", "kind": "log", **base, "run": 7},
        ]

    def run_script(self, *args, out=None):
        self.manifest.write_text(json.dumps({"format": 1, "sources": self.sources}))
        return self.rerun(*args, out=out)

    def rerun(self, *args, out=None):
        env = {
            **os.environ,
            "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
            "ERK_REALTEXT_REMOTE": str(self.tmp / "remote"),
        }
        cmd = [sys.executable, "-I", SCRIPT, "fetch", out or self.out, "--manifest", self.manifest]
        return subprocess.run([*cmd, *args], env=env, capture_output=True, text=True)

    def fetched(self):
        got = json.loads((self.out / "sources.json").read_text())["sources"]
        return {
            s["id"]: {d["name"]: (self.out / d["file"]).read_text() for d in s["documents"]} for s in got
        }

    def pin(self):
        done = self.run_script("--pin")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_gets_the_pinned_text_only(self):
        self.pin()
        got = self.fetched()
        self.assertEqual(got["demo-docs"], {"README.md": "three\n", "docs/guide.md": "two\n"})
        self.assertEqual(got["demo-lock"], {"Cargo.lock": "lock 1\n"})
        self.assertEqual(got["demo-log"], {"build.txt": "build log\n", "test.txt": "test log\n"})
        # The range starts after `since`, one document per commit.
        self.assertEqual(list(got["demo-diff"]), self.commits[1:])
        self.assertIn("+two\n", got["demo-diff"][self.commits[1]])
        self.assertIn("-one\n+three\n", got["demo-diff"][self.commits[2]])

    def test_a_second_fetch_checks_the_pinned_digest(self):
        self.pin()
        done = self.rerun()
        self.assertEqual(done.returncode, 0, done.stderr)
        text = self.manifest.read_text()
        digest = json.loads(text)["sources"][1]["sha256"]
        self.manifest.write_text(text.replace(digest, "0" * 64))
        done = self.rerun()
        self.assertEqual(done.returncode, 1)
        self.assertIn("not the pinned text: demo-docs", done.stderr)
        self.assertEqual((self.out / "sources.json").read_text(), "{}\n", "no record of unchecked text")

    def test_logs_github_deleted_are_named_and_left_out(self):
        self.pin()
        manifest = json.loads(self.manifest.read_text())
        manifest["sources"][3]["run"] = 8
        self.manifest.write_text(json.dumps(manifest))
        done = self.rerun()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("gone: demo-log", done.stderr)
        self.assertNotIn("demo-log", self.fetched())

    def test_another_failure_to_get_logs_is_an_error(self):
        self.sources[3]["run"] = 9
        done = self.run_script("--pin")
        self.assertEqual(done.returncode, 1)
        self.assertIn("HTTP 502", done.stderr)

    def test_refuses_a_directory_git_would_track_or_that_is_not_its_own(self):
        checkout = self.tmp / "checkout"
        checkout.mkdir()
        git(checkout, "init", "-q")
        done = self.run_script("--pin", out=checkout / "text")
        self.assertEqual(done.returncode, 1)
        self.assertIn("not ignored", done.stderr)
        (checkout / ".gitignore").write_text("/text\n")
        self.assertEqual(self.run_script("--pin", out=checkout / "text").returncode, 0)

        other = self.tmp / "other"
        (other / "docs").mkdir(parents=True)
        done = self.run_script("--pin", out=other)
        self.assertEqual(done.returncode, 1)
        self.assertTrue((other / "docs").is_dir(), "someone else's directory is untouched")

    def test_refuses_a_bad_manifest(self):
        for change in (
            {"repo": "someone/else"},
            {"commit": "main"},
            {"id": "../up"},
            {"id": "demo-diff"},
            {"kind": "photo"},
        ):
            good = dict(self.sources[1])
            self.sources[1] |= change
            done = self.run_script("--pin")
            self.assertEqual(done.returncode, 1, change)
            self.assertFalse(self.out.exists(), change)
            self.sources[1] = good


class Committed(unittest.TestCase):
    def test_the_baseline_was_recorded_on_the_pinned_text(self):
        manifest = json.loads((HERE.parent / "corpus/realtext.json").read_text())
        baseline = json.loads((HERE.parent / "docs/evals-realtext-baseline.json").read_text())
        self.assertEqual(
            {s["id"]: s["sha256"] for s in manifest["sources"]},
            {name: s["sha256"] for name, s in baseline["sources"].items()},
            "run `scripts/realtext.py fetch DIR --pin`, then `erk-eval realtext --dir DIR --update`",
        )


unittest.main()
E
