#!/usr/bin/env python3
"""Fetch the real text that `erk-eval realtext` counts false positives on.

`corpus/realtext.json` pins each source: a public tinkworks repository at a commit, a range of its
history, or an Actions run, with the SHA-256 of the text it gives. The text itself is never
committed: it is downloaded into DIR, which must not be tracked by git.

    scripts/realtext.py fetch DIR          download every source and check its SHA-256
    scripts/realtext.py fetch DIR --pin    the same, but record the sizes and SHA-256 in the manifest

DIR gets the text, one file per document, and `sources.json`, which says where each came from.

GitHub deletes the logs of a run after a while (90 days unless set otherwise). A run whose logs are
gone is named and left out, and the eval then compares only the sources that are there. Replace it
in the manifest with a newer run, then `fetch DIR --pin` and `erk-eval realtext --dir DIR --update`.

Needs git, and `gh` signed in: GitHub gives Actions logs, also public ones, only to an account.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "corpus" / "realtext.json"
FORMAT = 1
KINDS = ("checksum", "diff", "docs", "lockfile", "log")
MARKER = "sources.json"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
REPO_RE = re.compile(r"^tinkworks/[a-z0-9][a-z0-9-]*$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# What a diff looks like must not depend on the user's git configuration or on how many objects
# the clone has (which sets the length of an abbreviated hash).
LOG_FLAGS = (
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--no-show-signature",
    "--no-notes",
    "--no-decorate",
    "--no-mailmap",
    "--full-index",
    "--diff-algorithm=myers",
    "--unified=3",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--format=medium",
    "--date=iso-strict",
)


class Problem(Exception):
    """An error to show as one line."""


class Gone(Exception):
    """The logs of a run that GitHub no longer has."""


def git(args, cwd, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Only the proxy and TLS settings of the user's configuration matter here: `fetch` reads it.
    if args[0] != "fetch":
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    env |= {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", **extra}
    done = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, check=False)
    if done.returncode != 0:
        raise Problem(f"git {args[0]} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def load_manifest(path):
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("format") != FORMAT:
        raise Problem(f"{path.name}: format is not {FORMAT}")
    seen = set()
    for source in manifest["sources"]:
        name = source.get("id", "")
        if not ID_RE.match(name) or name in seen:
            raise Problem(f"{path.name}: id {name!r} is malformed or used twice")
        seen.add(name)
        if source.get("kind") not in KINDS:
            raise Problem(f"{path.name}: {name}: unknown kind")
        if not REPO_RE.match(source.get("repo", "")):
            raise Problem(f"{path.name}: {name}: not a tinkworks repository")
        if source["kind"] == "log":
            if not isinstance(source.get("run"), int):
                raise Problem(f"{path.name}: {name}: a log needs a run number")
        elif not SHA_RE.match(source.get("commit", "")) or not source.get("paths"):
            raise Problem(f"{path.name}: {name}: needs a full commit and paths")
        if source["kind"] == "diff" and not SHA_RE.match(source.get("since", "0" * 40)):
            raise Problem(f"{path.name}: {name}: `since` is not a full commit")
    return manifest


def tree_documents(repo, source):
    """The files of the pinned commit that match `paths` (git pathspecs)."""
    listing = git(["ls-tree", "-r", "-z", "--full-tree", source["commit"]], repo)
    blobs = {}
    for entry in listing.split(b"\0"):
        if entry:
            meta, _, name = entry.partition(b"\t")
            mode, _, sha = meta.decode().split(" ")
            if mode in ("100644", "100755"):
                blobs[name] = sha
    # ls-tree takes no glob, and an index holds the files git can match one against.
    index = repo / f"index-{source['id']}"
    git(["read-tree", source["commit"]], repo, GIT_INDEX_FILE=str(index))
    listed = ["ls-files", "-z", "--cached", "--", *source["paths"]]
    names = git(listed, repo, GIT_INDEX_FILE=str(index))
    index.unlink()
    for name in sorted(filter(None, names.split(b"\0"))):
        if name in blobs:
            yield name.decode(errors="replace"), git(["cat-file", "blob", blobs[name]], repo)


def diff_documents(repo, source):
    """`git log -p` of the pinned range, one document per commit, oldest first."""
    since = [f"^{source['since']}"] if "since" in source else []
    revs = ["rev-list", "--reverse", "--topo-order", source["commit"], *since]
    commits = git([*revs, "--", *source["paths"]], repo).decode().split()

    def show(commit):
        return commit, git(["log", "-1", "-p", *LOG_FLAGS, commit, "--", *source["paths"]], repo)

    with ThreadPoolExecutor(4) as pool:
        yield from pool.map(show, commits)


def log_documents(_, source):
    """The log of each job of the run."""
    path = f"repos/{source['repo']}/actions/runs/{source['run']}/logs"
    done = subprocess.run(["gh", "api", path], capture_output=True, check=False)
    if done.returncode != 0:
        why = done.stderr.decode(errors="replace").strip()
        if "HTTP 404" in why or "HTTP 410" in why:
            raise Gone
        raise Problem(f"{source['id']}: gh api {path}: {why}")
    with zipfile.ZipFile(io.BytesIO(done.stdout)) as archive:
        # `<n>_<job>.txt` is a job's whole log; what is in a directory repeats it, step by step. The
        # number is the order the jobs ended in.
        jobs = [
            (re.sub(r"^\d+_", "", n), n)
            for n in archive.namelist()
            if "/" not in n and n.endswith(".txt")
        ]
        for job, name in sorted(jobs):
            yield job, archive.read(name)


DOCUMENTS = {"diff": diff_documents, "log": log_documents}


def materialize(out, repos, source):
    """Writes one source's documents; returns its record, or None when its logs are gone."""
    folder = out / source["kind"] / source["id"]
    folder.mkdir(parents=True)
    digest = hashlib.sha256()
    documents = []
    size = 0
    try:
        for name, data in DOCUMENTS.get(source["kind"], tree_documents)(
            repos.get(source["repo"]), source
        ):
            digest.update(f"{name}\0{len(data)}\0".encode())
            digest.update(data)
            size += len(data)
            # The name is another repository's: it goes in the record, never in a path.
            path = folder / f"{len(documents):05}.txt"
            path.write_bytes(data)
            documents.append({"file": path.relative_to(out).as_posix(), "name": name})
    except Gone:
        return None
    if not documents:
        raise Problem(f"{source['id']}: no text")
    pinned = {k: v for k, v in source.items() if k not in ("bytes", "sha256")}
    return {**pinned, "bytes": size, "sha256": digest.hexdigest(), "documents": documents}


def prepare_dir(out):
    """An empty DIR that git does not track, so the text cannot be committed by accident."""
    if out.exists() and any(out.iterdir()) and not (out / MARKER).is_file():
        raise Problem(f"{out} is not empty and holds no earlier fetch")
    out.mkdir(parents=True, exist_ok=True)
    inside = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"], cwd=out, capture_output=True, check=False
    )
    if inside.returncode == 0 and inside.stdout.strip() == b"true":
        ignored = subprocess.run(
            ["git", "check-ignore", "-q", str(out / MARKER)], cwd=out, check=False
        )
        if ignored.returncode != 0:
            raise Problem(f"{out} is in a git checkout and not ignored: use target/realtext")
    for kind in KINDS:
        shutil.rmtree(out / kind, ignore_errors=True)
    # Marks DIR as ours before anything is written, so an interrupted fetch can run again.
    (out / MARKER).write_text("{}\n", encoding="utf-8")


def fetch_repo(out, repo, commits):
    """A bare clone of `repo` that has `commits`; kept in DIR, so a second fetch is quick."""
    path = out / "repos" / repo.replace("/", "-")
    path.mkdir(parents=True, exist_ok=True)
    git(["init", "-q", "--bare", "."], path)
    base = os.environ.get("ERK_REALTEXT_REMOTE", "https://github.com")
    git(["fetch", "-q", "--no-tags", f"{base}/{repo}", *sorted(commits)], path)
    return path


def fetch(manifest_path, out, pin):
    manifest = load_manifest(manifest_path)
    out = out.resolve()
    prepare_dir(out)
    wanted = {}
    for source in manifest["sources"]:
        if source["kind"] != "log":
            wanted.setdefault(source["repo"], set()).add(source["commit"])
    repos = {repo: fetch_repo(out, repo, commits) for repo, commits in wanted.items()}
    with ThreadPoolExecutor(4) as pool:
        records = list(pool.map(lambda s: materialize(out, repos, s), manifest["sources"]))

    changed = []
    kept = []
    for source, record in zip(manifest["sources"], records, strict=True):
        if record is None:
            print(
                f"gone: {source['id']}: GitHub has no logs of run {source['run']}", file=sys.stderr
            )
            continue
        kept.append(record)
        if pin:
            source |= {"bytes": record["bytes"], "sha256": record["sha256"]}
        elif record["sha256"] != source.get("sha256"):
            changed.append(source["id"])
    if changed:
        raise Problem(f"not the pinned text: {', '.join(changed)}")
    (out / MARKER).write_text(
        json.dumps({"format": FORMAT, "sources": kept}, indent=1) + "\n", encoding="utf-8"
    )
    if pin:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for kind in KINDS:
        rows = [r for r in kept if r["kind"] == kind]
        count = sum(len(r["documents"]) for r in rows)
        print(
            f"{kind:<9} {len(rows):>3} sources {count:>5} documents {sum(r['bytes'] for r in rows):>10} bytes"
        )
    print(
        f"{'total':<9} {len(kept):>3} sources {'':>15} {sum(r['bytes'] for r in kept):>10} bytes in {out}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    get = commands.add_parser("fetch", help="download the pinned text into DIR")
    get.add_argument("dir", type=Path, metavar="DIR")
    get.add_argument("--pin", action="store_true", help="record sizes and SHA-256 in the manifest")
    get.add_argument("--manifest", type=Path, default=MANIFEST, help="the pinned sources (default: corpus/realtext.json)")
    args = parser.parse_args()
    try:
        fetch(args.manifest, args.dir, args.pin)
    except (Problem, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as err:
        print(f"realtext: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
