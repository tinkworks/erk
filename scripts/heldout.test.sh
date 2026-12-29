#!/usr/bin/env bash
# Tests for heldout.py on a scratch repository and without a network: the license filters of `pick`, and
# that a diff is the same on every machine.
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
            path.parent.mkdir(parents=True, exist_ok=True)
            path.unlink() if text is None else path.write_text(text)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "change")
        return git(self.repo, "rev-parse", "HEAD")

    def test_a_deleted_file_is_judged_by_what_it_held(self):
        added = self.commit(theirs="// BSD License\ncode\n", ours="code\n")
        deleted = self.commit(theirs=None, ours=None)
        for commit in (added, deleted):
            self.assertTrue(heldout.others_code(self.repo, commit, "theirs", {}))
            self.assertFalse(heldout.others_code(self.repo, commit, "ours", {}))

    def test_a_license_named_with_its_version_is_another_license(self):
        for name in ("GPL", "GPLv3", "GPL-3.0", "LGPLv2.1", "AGPLv3+", "MPLv2", "MPL 2.0", "GPLv2-or-later", "BSD"):
            self.assertTrue(heldout.OTHER_LICENSE.search(f"under the {name} license".encode()), name)
        for text in ("// license: gpl-3.0", "# License: gplv3", "license: bsd-3-clause", "dual mit and mpl-2.0", "docs cc-by-4.0", "license: 0bsd"):
            self.assertTrue(heldout.OTHER_LICENSE.search(text.encode()), text)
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

    def test_a_project_with_fonts_or_assets_under_another_license_is_left_out(self):
        fonts = MIT + "Fonts are under the SIL Open Font License 1.1\n"
        self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=fonts), {}))
        for says in ("License: code MIT, fonts SIL Open Font License", "License: code MIT, fonts OFL-1.1", "License: code MIT, assets WTFPL", "License: docs cc-by-4.0"):
            self.assertFalse(heldout.licensed(self.repo, self.commit(**{"LICENSE": MIT, "README.md": says}), {}), says)

    def test_a_font_is_someone_elses(self):
        paths = ("dist/fonts/a-webfont.svg", "font-awesome-4.1.0/a.txt", "lib/fontawesome/a.txt", "src/Font.js", "src/font_list.ts")
        commit = self.commit(LICENSE=MIT, **dict.fromkeys(paths, "x"))
        self.assertEqual([heldout.others_code(self.repo, commit, path, {}) for path in paths], [True] * 3 + [False] * 2)

    def test_every_license_file_and_readme_is_read(self):
        says = "Parts are under the license GPLv3."
        for name in ("COPYRIGHT", "COPYRIGHT.md", "ThirdPartyNotices.txt", "README.markdown", "README.zh-CN.md"):
            self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=MIT, **{name: says}), {}), name)
            self.commit(**{name: None})
        plain = {"COPYRIGHT": "Copyright 2011 A", "README.zh-CN.md": "License: MIT", "readme-images/a.txt": "x"}
        self.assertTrue(heldout.licensed(self.repo, self.commit(**plain), {}))
        self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=None, COPYRIGHT=MIT), {}))

    def test_a_folder_with_its_own_license_is_left_out(self):
        files = {"LICENSE": MIT, "docs/LICENSE-CC-BY-NC": "Creative Commons", "docs/a/b.md": "text", "src/license.js": "// GPL", "src/c.md": "text"}
        added = self.commit(**files, **{"lib2/COPYING.txt": "Altered source versions must be marked", "lib2/d.md": "text"})
        for path, theirs in (("docs/a/b.md", True), ("lib2/d.md", True), ("src/c.md", False)):
            self.assertEqual(heldout.others_code(self.repo, added, path, {}), theirs, path)
        gone = self.commit(**{"docs/a/b.md": None})
        self.assertTrue(heldout.others_code(self.repo, gone, "docs/a/b.md", {}))

    def test_only_a_projects_own_license_file_says_it_is_open(self):
        own = {"LICENSE.md": "You may use this in games you made."}
        self.assertFalse(heldout.licensed(self.repo, self.commit(**own, **{"THIRD PARTY NOTICE.md": MIT}), {}))
        self.assertFalse(heldout.licensed(self.repo, self.commit(**{"LICENSE.md": None}), {}))
        self.assertTrue(heldout.licensed(self.repo, self.commit(**{"MIT-LICENSE": MIT}), {}))
        self.assertFalse(heldout.licensed(self.repo, self.commit(DATA_LICENSE="Open Data Commons Attribution"), {}))

    def test_a_readme_that_limits_the_license_is_left_out(self):
        for says in ("Licensed under MIT.\nThis excludes the `blog` directory.", "License: research purposes only", "License: MIT, non-commercial",
                     "License: MIT, except for the icons", "License: MIT, not for commercial use", "The license does not cover the art"):
            self.assertFalse(heldout.licensed(self.repo, self.commit(**{"LICENSE": MIT, "README.md": says}), {}), says)
        says = "Licensed under Apache 2.0; you may not use this file except in compliance with the License."
        self.assertTrue(heldout.licensed(self.repo, self.commit(**{"README.md": says}), {}))

    def test_a_packed_library_is_someone_elses(self):
        self.assertTrue(heldout.others_code(self.repo, self.commit(LICENSE=MIT, **{"js/box.pack.js": "x"}), "js/box.pack.js", {}))

    def test_a_folder_of_licenses_is_left_out(self):
        self.assertFalse(heldout.licensed(self.repo, self.commit(LICENSE=MIT, **{"licenses/a.txt": "x"}), {}))

    def test_a_readme_that_names_another_license_is_left_out(self):
        says = "# Name\n\n## License\n\nThis project is under CC BY-NC-SA 4.0.\n"
        self.assertFalse(heldout.licensed(self.repo, self.commit(**{"LICENSE": MIT, "README.md": says}), {}))
        self.assertTrue(heldout.licensed(self.repo, self.commit(**{"README.md": "Runs on BSD.\n\n\n\nLicense: MIT\n"}), {}))

    def test_first_lines_that_name_a_license_only_by_link_or_header(self):
        links = {"a": "http://creativecommons.org/licenses/by/3.0", "b": "// SPDX-License-Identifier: Zlib", "c": "// (c) A. All rights reserved.", "e": "For non-commercial use", "f": "For research purposes only"}
        commit = self.commit(**links, d="// SPDX-License-Identifier: MIT")
        self.assertEqual([heldout.others_code(self.repo, commit, name, {}) for name in "abcefd"], [True] * 5 + [False])

    def test_an_address_in_the_credits_is_refused(self):
        head = "me@example.com\n| --- | --- | --- |\n"
        for form in ("me@example.com", "me(at)example.com", "me AT example.com", "me at example dot com", "me [at] example [dot] com"):
            self.assertTrue(heldout.holds_address(f"{head}| [a/b](https://x/y@z) | MIT | Copyright A {form} |"), form)
        self.assertFalse(heldout.holds_address(f"{head}| [a/b](https://x/y@z) | MIT | Copyright 2011 A |"))

    def test_disjoint_looks_at_repositories_without_a_slice(self):
        tot = self.repo.parent / "tot"
        lists = tot / "datasets" / "secret-real-text"
        lists.mkdir(parents=True)
        listed = {"a/b": {"commit": "0" * 40, "license": "MIT"}}
        for name in ("sources", "unseen", "fresh"):
            (lists / f"{name}.tsv").write_text(f"A/b\t{'0' * 40}\tMIT\tread\n")
        with mock.patch.object(heldout, "load_sources", return_value=listed), self.assertRaisesRegex(heldout.Problem, "tot has read a/b"):
            heldout.command_disjoint(mock.Mock(tot=tot))

    def test_copyright_lines_hold_no_address(self):
        lines = "Copyright (c) 2011 A Name [me at example dot com](x)\nCopyright 2012 B <b@example.com>\nCopyright C Name\n"
        commit = self.commit(LICENSE=lines + "The above copyright notice and\nCopyright [yyyy] [name of copyright owner]\n" + MIT)
        self.assertEqual(heldout.copyright_of(self.repo, commit)[1], ["Copyright (c) 2011 A Name", "Copyright 2012 B", "Copyright C Name"])
        many = "".join(f"Copyright 2000 N{n}\n" for n in range(11))
        self.assertEqual(heldout.copyright_of(self.repo, self.commit(LICENSE=many))[1][-1], "and 3 more in its files")

    def test_a_diff_does_not_depend_on_the_machines_or_the_users_attributes(self):
        # Apple's git ships `*.m diff=objc`, and a user can set it: it would name the method after `@@`, not the line git takes by default.
        lines = "- (void)method\nint line;\n" + "    code\n" * 9
        self.commit(**{"a.m": lines})
        commit = self.commit(**{"a.m": lines + "    more\n"})
        home = self.repo.parent / "home"
        (home / ".config" / "git").mkdir(parents=True)
        (home / ".config" / "git" / "attributes").write_text("*.m diff=objc\n")
        with mock.patch.dict(os.environ, HOME=str(home)):
            os.environ.pop("XDG_CONFIG_HOME", None)  # patch.dict puts it back
            self.assertIn(b"@@ int line;\n", heldout.document(self.repo, "diff", commit, "a.m"))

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
