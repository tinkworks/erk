#!/usr/bin/env bash
# Tests for the license filters of heldout.py's `pick`, on a scratch repository and without a network.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

python3 -I - "$here" <<'E'
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(sys.argv.pop(1))
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import heldout  # noqa: E402

APACHE = "Apache License\nVersion 2.0, January 2004\n"
MIT = "Permission is hereby granted, free of charge, to any person\nobtaining a copy of this software\n"


def git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    done = subprocess.run(["git", *who, *args], cwd=cwd, env=env, capture_output=True, text=True, check=True)
    return done.stdout.strip()


class Filters(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name).resolve() / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")

    def commit(self, **files):
        """Commits these files, and removes the ones given as `None`."""
        for name, text in files.items():
            path = self.repo / name
            path.unlink() if text is None else path.write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "change")
        return git(self.repo, "rev-parse", "HEAD")

    def test_a_deleted_file_is_judged_by_what_it_held(self):
        added = self.commit(theirs="// BSD License\ncode\n", ours="code\n")
        deleted = self.commit(theirs=None, ours=None)
        for commit in (added, deleted):
            self.assertTrue(heldout.others_code(self.repo, commit, "theirs"))
            self.assertFalse(heldout.others_code(self.repo, commit, "ours"))

    def test_a_license_named_with_its_version_is_another_license(self):
        for name in ("GPL", "GPLv3", "GPL-3.0", "LGPLv2.1", "AGPLv3+", "MPLv2", "MPL 2.0", "GPLv2-or-later", "BSD"):
            self.assertTrue(heldout.OTHER_LICENSE.search(f"under the {name} license".encode()), name)
        for name in ("MIT", "Apache-2.0", "GPLvendor", "SPDX-License-Identifier: MIT"):
            self.assertFalse(heldout.OTHER_LICENSE.search(name.encode()), name)

    def test_a_license_that_only_mentions_an_open_one_is_not_it(self):
        fsl = (HERE.parent / "LICENSE-FSL.md").read_text(encoding="utf-8")
        bsl = "Business Source License 1.1\nChange License: Apache License, Version 2.0\n"
        for text in (fsl, bsl, "Functional Source\nLicense, MIT Future License\n" + MIT, "Commons Clause\n" + APACHE):
            self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=text), {}), text[:40])
        for text in (APACHE, MIT):
            self.assertTrue(heldout.licensed(self.repo, self.commit(LICENSE=text), {}), text[:40])

    def test_a_project_partly_under_another_license_is_left_out(self):
        notice = "Code is under the MIT License, documentation under CC BY 4.0."
        self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=MIT, NOTICE=notice), {}))
        self.assertFalse(heldout.licensed(self.repo, self.commit(NOTICE=None, **{"LICENSE.md": "GNU AFFERO\nGENERAL PUBLIC LICENSE"}), {}))
        self.assertTrue(heldout.licensed(self.repo, self.commit(NOTICE="Made by A.", **{"LICENSE.md": APACHE}), {}))

    def test_copyright_lines_hold_no_address(self):
        lines = "Copyright (c) 2011 A Name [me at example dot com](x)\nCopyright 2012 B <b@example.com>\nCopyright C Name\n"
        commit = self.commit(LICENSE=lines + "The above copyright notice and\nCopyright [yyyy] [name of copyright owner]\n" + MIT)
        self.assertEqual(heldout.copyright_of(self.repo, commit)[1], ["Copyright (c) 2011 A Name", "Copyright 2012 B", "Copyright C Name"])
        many = "".join(f"Copyright 2000 N{n}\n" for n in range(11))
        self.assertEqual(heldout.copyright_of(self.repo, self.commit(LICENSE=many))[1][-1], "and 3 more in its files")

    def test_a_run_stopped_while_it_writes_an_answer_can_go_on(self):
        commit = self.commit(LICENSE=MIT)
        work = self.repo.parent / "work"
        work.mkdir()
        self.repo.rename(work / "a_b.git")
        g = mock.Mock(**{"people_of.return_value": []})
        write = Path.write_text

        def cut_off(path, text, **options):
            write(path, text[:5], **options)
            raise KeyboardInterrupt

        source = {"commit": commit, "license": "MIT"}
        with mock.patch.dict(heldout.PICKER, g=g, work=work, rules="r"), mock.patch.object(heldout, "flagged", return_value=[]):
            with mock.patch.object(Path, "write_text", cut_off), self.assertRaises(KeyboardInterrupt):
                heldout.look("a/b", source, {})
            found = heldout.look("a/b", source, {})
            self.assertEqual(found["licenses"], ["LICENSE"])
            self.assertEqual(json.loads((work / "a_b.picked.json").read_text()), found)


unittest.main(argv=["heldout.test"])
E
