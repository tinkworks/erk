#!/usr/bin/env python3
"""Build the held-out set that tot's secret classifier is judged on (corpus/README.md, "Held-out set").

Every item is a document with a string erk's entropy detector flags: a made-up secret or a harmless
string. They come from two committed files, and what is built from them is never committed:

- `corpus/heldout.jsonl`: families of made-up lines, each with a recipe for the string in it;
- `corpus/heldout-real.tsv`: slices of the public repositories in `corpus/heldout-sources.tsv`, pinned
  by commit, byte range and SHA-256, whose flagged strings are harmless. Some get a made-up secret
  planted in them too.

    scripts/heldout.py generate --work DIR OUT   fetch the repositories into DIR, write the items to OUT
    scripts/heldout.py generate --made-up OUT    only the items that need no network
    scripts/heldout.py check                     check the two files
    scripts/heldout.py disjoint TOT              check that nothing is shared with the training data in
                                                 TOT, a checkout of tinkworks/tot
    scripts/heldout.py pick --work DIR --tot TOT --tot-set SET --erk ERK
                                                 choose the slices again and write the pins; SET is
                                                 tot's `secret-real-text`, built from TOT

`erk-eval candidates` turns the items into a tot dataset.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True  # nothing is left beside the scripts
import corpus  # noqa: E402

ROOT = corpus.ROOT
SPECS = ROOT / "corpus" / "heldout.jsonl"
PINS = ROOT / "corpus" / "heldout-real.tsv"
SPEC_FIELDS = {"family", "kind", "label", "count", "value", "templates"}
VALUE_FIELDS = {"alphabet", "len", "prefix", "suffix", "ensure", "encode"}
SYNTAXES = ("code", "data", "shell", "text")
SOURCES = ROOT / "corpus" / "heldout-sources.tsv"
EXCLUDED = ROOT / "corpus" / "heldout-excluded.txt"
ATTRIBUTION = ROOT / "corpus" / "ATTRIBUTION.md"
SOURCE_HEADER = "repo\tcommit\tlicense\n"
LICENSES = ("Apache-2.0", "FSL-1.1-ALv2", "MIT", "none (owner's own)")
PIN_HEADER = "repo\tcommit\tsource\tkind\tpath\tstart\tend\tsha256\n"
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
CONTEXT = 256  # erk's CONTEXT_BYTES
MARGIN = 2 * CONTEXT  # what a slice holds on each side of its string, before it grows to whole lines
MAX_SLICE = 8192
PLANT_EVERY = 4  # every fourth slice also gets a copy with a secret planted in it
PER_VALUE, PER_FILE, PER_REPO = 2, 4, 25
PER_SLICE = 8  # more strings than this in one slice, and it would weigh more than whole repositories
LOOK = 400

ALPHABETS = corpus.ALPHABETS | {
    "password": corpus.ALPHABETS["alnum"] + "!#$%&*?@^~+=",
    "password-plain": corpus.ALPHABETS["alnum"] + "!@#%*",
}
FILLERS = {
    "app": ("ledger", "courier", "atlas", "beacon", "harvest", "quarry", "signal", "tessera"),
    "env": ("staging", "preview", "sandbox", "canary", "load-test", "eu-west", "blue", "nightly"),
    "person": ("ops", "sre", "platform", "release", "support", "billing", "data", "infra"),
    "verb": ("rotate", "swap", "retire", "replace", "revoke", "move", "check", "copy"),
}


class Problem(Exception):
    """An error to show as one line. It never holds a value or a text."""


def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return env | {"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}


def git(repo, *args):
    env = clean_env()
    if args[0] != "fetch":  # `fetch` needs the user's proxy and TLS settings, the others none
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, check=False)
    if done.returncode != 0:
        raise Problem(f"git {args[0]} failed in {repo.name}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


# --- Made-up lines -------------------------------------------------------------------------------


def load_specs(path=SPECS):
    specs, seen = [], set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        where = f"{path.name}:{number}"
        try:
            spec = json.loads(line)
        except json.JSONDecodeError:
            raise Problem(f"{where}: not valid JSON") from None
        if set(spec) != SPEC_FIELDS | ({"syntax"} & set(spec)):
            raise Problem(f"{where}: fields must be {', '.join(sorted(SPEC_FIELDS))} and maybe syntax")
        if not corpus.SLUG_RE.match(spec["family"]) or spec["family"] in seen:
            raise Problem(f"{where}: family is malformed or used twice")
        seen.add(spec["family"])
        if spec["kind"] not in corpus.KINDS or spec["label"] not in corpus.LABELS:
            raise Problem(f"{where}: unknown kind or label")
        if spec.get("syntax", "text") not in SYNTAXES or ("syntax" in spec and spec["label"] != "secret"):
            raise Problem(f"{where}: syntax is for secrets that can be planted, one of {', '.join(SYNTAXES)}")
        value = spec["value"]
        if not {"alphabet", "len"} <= set(value) <= VALUE_FIELDS or value["alphabet"] not in ALPHABETS:
            raise Problem(f"{where}: malformed value recipe")
        low, high = value["len"]
        if not 1 <= low <= high <= 512 or not 1 <= spec["count"] <= 100:
            raise Problem(f"{where}: length or count out of range")
        if any(t.count("{v}") != 1 or not t.isascii() for t in spec["templates"]) or not spec["templates"]:
            raise Problem(f"{where}: each template is ASCII and holds {{v}} once")
        if not all(fixed_parts(t) for t in spec["templates"]):
            raise Problem(f"{where}: a template needs 8 characters of its own, for `disjoint` to compare")
        specs.append(spec)
    return specs


def make_value(rng, recipe):
    """A string of the recipe with a digit, a lower and an upper case letter where its alphabet has them."""
    chars = ALPHABETS[recipe["alphabet"]]
    groups = [g for g in corpus.GROUPS.values() if set(g) & set(chars)]
    groups += [recipe["ensure"]] if "ensure" in recipe else []
    low, high = recipe["len"]
    length = low + rng.below(high - low + 1)
    for _ in range(256):
        body = rng.pick(chars, length)
        if all(set(body) & set(group) for group in groups):
            break
    else:
        raise Problem("a value recipe cannot be met")
    value = recipe.get("prefix", "") + body + recipe.get("suffix", "")
    return base64.b64encode(value.encode()).decode() if recipe.get("encode") == "base64" else value


def fill(rng, template):
    """The template with every filler but `{v}` drawn."""

    def draw(match):
        name = match.group(1)
        if name == "v":
            return "{v}"
        if name in FILLERS:
            return FILLERS[name][rng.below(len(FILLERS[name]))]
        if name.startswith("n") and name[1:].isdigit():
            return "".join(str(1 + rng.below(9)) for _ in range(int(name[1:])))
        return corpus.make_filler(rng, name)

    return corpus.PLACEHOLDER_RE.sub(draw, template)


def item(name, kind, label, family, source, text, span):
    secret = label == "secret"
    return {
        "id": name,
        "kind": kind,
        "label": label,
        "secret_kind": "high-entropy" if secret else None,
        "secret_start": span[0] if secret else None,
        "secret_end": span[1] if secret else None,
        "family": family,
        "source": source,
        "text": text,
    }


def made_up(specs):
    for spec in specs:
        for n in range(spec["count"]):
            name = f"{spec['family']}-{n:03d}"
            rng = corpus.item_rng(f"heldout:{name}")
            template = fill(rng, spec["templates"][n % len(spec["templates"])])
            value = make_value(rng, spec["value"])
            at = template.index("{v}")
            text = template.replace("{v}", value)
            yield item(name, spec["kind"], spec["label"], spec["family"], "made-up", text, (at, at + len(value)))


# --- Real slices ---------------------------------------------------------------------------------


def load_excluded(path=EXCLUDED):
    """The digests of slices that a reader found to hold a credential, or something that may be one."""
    digests = [line for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
    if digests != sorted(set(digests)) or not all(map(DIGEST_RE.match, digests)):
        raise Problem(f"{path.name}: needs sorted digests, each once")
    return set(digests)


def load_sources(path=SOURCES):
    header, *lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    if header != SOURCE_HEADER:
        raise Problem(f"{path.name}: unknown header")
    sources = {}
    for number, line in enumerate(lines, 2):
        repo, commit, license_id = line.rstrip("\n").split("\t")
        if not REPO_RE.match(repo) or not SHA_RE.match(commit) or license_id not in LICENSES or repo in sources:
            raise Problem(f"{path.name}:{number}: malformed, listed twice, or not a license it may have")
        sources[repo] = {"commit": commit, "license": license_id}
    if list(sources) != sorted(sources, key=str.lower):
        raise Problem(f"{path.name}: rows are not sorted")
    return sources


def load_pins(path=PINS):
    header, *lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    if header != PIN_HEADER:
        raise Problem(f"{path.name}: unknown header")
    pins, seen = [], set()
    for number, line in enumerate(lines, 2):
        fields = line.rstrip("\n").split("\t")
        where = f"{path.name}:{number}"
        if len(fields) != 8:
            raise Problem(f"{where}: needs 8 fields")
        repo, commit, source, kind, name, start, end, digest = fields
        if not REPO_RE.match(repo) or not SHA_RE.match(commit) or not DIGEST_RE.match(digest):
            raise Problem(f"{where}: malformed repository, commit or digest")
        if source not in ("diff", "file") or kind not in corpus.KINDS or not name:
            raise Problem(f"{where}: unknown source or kind, or no path")
        if not (start.isdigit() and end.isdigit() and 0 < int(end) - int(start) <= MAX_SLICE):
            raise Problem(f"{where}: bad byte range")
        if digest in seen:
            raise Problem(f"{where}: the same slice twice")
        seen.add(digest)
        pins.append({"repo": repo, "commit": commit, "source": source, "kind": kind, "path": name, "start": int(start), "end": int(end), "sha256": digest})
    if {p["repo"] for p in pins} - set(load_sources()):
        raise Problem(f"{path.name}: a repository is not in {SOURCES.name}")
    if seen & load_excluded():
        raise Problem(f"{path.name}: holds a slice that {EXCLUDED.name} excludes")
    if pins != sorted(pins, key=pin_order):
        raise Problem(f"{path.name}: rows are not sorted")
    return pins


def pin_order(pin):
    return pin["repo"], pin["source"], pin["path"], pin["commit"], pin["start"]


def bare(work, repo):
    """A bare repository in `work` that fetches from GitHub, and gets a file's bytes when they are read."""
    path = work / f"{repo.replace('/', '_')}.pinned.git"  # `pick` keeps whole histories beside these
    if not (path / "HEAD").exists():
        path.mkdir(parents=True, exist_ok=True)
        git(path, "init", "-q", "--bare", ".")
        git(path, "config", "remote.origin.url", f"https://github.com/{repo}")
        git(path, "config", "remote.origin.promisor", "true")
        git(path, "config", "remote.origin.partialclonefilter", "blob:none")
    return path


def fetched(work, repo, commits):
    """The pinned commits and their parents, with no other history."""
    path = bare(work, repo)
    if not all(has(path, c) for c in commits):
        git(path, "fetch", "-q", "--depth=2", "--filter=blob:none", "origin", *commits)
    return path


def has(path, commit):
    env = clean_env() | {"GIT_NO_LAZY_FETCH": "1"}
    return subprocess.run(["git", "-C", str(path), "cat-file", "-e", commit], env=env, capture_output=True, check=False).returncode == 0


DIFF = ("log", "-1", "-p", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-notes", "--full-index")
DIFF += ("--diff-algorithm=myers", "--unified=3", "--src-prefix=a/", "--dst-prefix=b/", "--format=commit %H%n%n%w(0,4,4)%B")


def document(git_dir, source, commit, path):
    """A tracked file at a commit, or what the commit did to one, with its message and no author."""
    if source == "file":
        return git(git_dir, "cat-file", "blob", f"{commit}:{path}")
    return git(git_dir, *DIFF, commit, "--", f":(top,literal){path}")


def cut(pin, data):
    piece = data[pin["start"] : pin["end"]]
    if hashlib.sha256(piece).hexdigest() != pin["sha256"]:
        raise Problem(f"{pin['repo']} {pin['commit'][:12]}: a slice is not the pinned one")
    return piece.decode("utf-8")


def syntax_of(path):
    name = path.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in ("rs", "py", "js", "ts", "tsx", "swift", "kt", "go"):
        return "code"
    if ext in ("json", "toml", "yaml", "yml", "lock"):
        return "data"
    return "shell" if ext in ("sh", "bash", "zsh") or name in ("Makefile", "Dockerfile") else "text"


def hunk_start(text):
    """Where a slice of a diff is surely past the message and the header: after its first `@@` line. One
    without such a line is all inside a hunk if it has a removed line, and may be all above one if not."""
    if first := re.search(r"(?m)^@@ .*\n?", text):
        return first.end()
    return 0 if re.search(r"(?m)^-(?!--)", text) else len(text)


def planted(pin, name, text, specs):
    """The slice with a secret on a line of its own, written as the file it goes in would have it. None for
    a slice of a diff with no line that is surely in a hunk."""
    rng = corpus.item_rng(f"heldout:plant:{pin['sha256']}")
    syntax = syntax_of(pin["path"])
    families = [s for s in specs if s.get("syntax") == syntax]
    spec = families[rng.below(len(families))]
    line = fill(rng, spec["templates"][rng.below(len(spec["templates"]))]).strip("\n").split("\n")
    line = next(part for part in line if "{v}" in part)
    line = (line[1:] if spec["templates"][0].startswith("diff ") else line).strip()  # without a diff's own `+`
    value = make_value(rng, spec["value"])
    starts = [0] + [m.end() for m in re.finditer("\n", text) if m.end() < len(text)]
    if pin["source"] == "diff":  # only between the lines a commit added, as one more of them
        added = [at for at in starts if text[at : at + 1] == "+" and text[at : at + 3] != "+++"]
        surely = hunk_start(text)
        starts = added or [at for at in starts if at >= surely]
    if not starts:
        return None
    at = starts[rng.below(len(starts))]
    lead = re.match(r"[ +-]?[ \t]*" if pin["source"] == "diff" else r"[ \t]*", text[at:]).group(0)
    lead = "+" + lead[1:] if pin["source"] == "diff" else lead
    start = len((text[:at] + lead + line[: line.index("{v}")]).encode())
    whole = text[:at] + lead + line.replace("{v}", value) + "\n" + text[at:]
    return item(f"{name}-planted", pin["kind"], "secret", spec["family"], pin["repo"], whole, (start, start + len(value)))


def real(pins, specs, work):
    commits = {}
    for pin in pins:
        commits.setdefault(pin["repo"], set()).add(pin["commit"])
    with ThreadPoolExecutor(8) as pool:
        dirs = dict(zip(commits, pool.map(lambda r: fetched(work, r, sorted(commits[r])), commits), strict=True))
        wanted = sorted({(p["repo"], p["source"], p["commit"], p["path"]) for p in pins})
        documents = dict(zip(wanted, pool.map(lambda w: document(dirs[w[0]], *w[1:]), wanted), strict=True))
    for n, pin in enumerate(pins):
        text = cut(pin, documents[pin["repo"], pin["source"], pin["commit"], pin["path"]])
        name = f"real-{n:04d}"
        yield item(name, pin["kind"], "not-secret", f"real-{pin['source']}", pin["repo"], text, None)
        if n % PLANT_EVERY == 0 and (made := planted(pin, name, text, specs)):
            yield made


def outside_git(path):
    """Real text is never committed: refuse to write it, or fetch it, where git would see it."""
    whole = path.resolve()
    for folder in (whole, *whole.parents):
        if (folder / ".git").exists() or (folder / ".jj").exists():
            raise Problem(f"{path} is inside a repository: real text must stay outside every one")


def command_generate(args):
    specs = load_specs()
    items = list(made_up(specs))
    if not args.made_up:
        if args.work is None:
            raise Problem("generate needs --work DIR, or --made-up")
        outside_git(args.out)
        outside_git(args.work)
        items += real(load_pins(), specs, args.work.resolve())
    lines = [json.dumps(i, ensure_ascii=True, separators=(",", ":")) for i in items]
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(summary(items))


def summary(items):
    counts = Counter((i["label"], "made-up" if i["source"] == "made-up" else "real text") for i in items)
    parts = [f"{n} {label} in {source}" for (label, source), n in sorted(counts.items())]
    return f"heldout: {len(items)} items: " + ", ".join(parts)


def check_attribution(pins, sources):
    """Each repository the set has a slice of is credited, at the commit and license it is listed with."""
    credited = re.findall(r"(?m)^\| \[([^\]]+)\]\(https://github\.com/([^)]+)\) \| ([^:]+):", ATTRIBUTION.read_text(encoding="utf-8"))
    used = {p["repo"] for p in pins}
    expected = [(r, f"{r}/tree/{s['commit']}", s["license"]) for r, s in sources.items() if r in used]
    if credited != expected:
        raise Problem(f"{ATTRIBUTION.name}: its table differs from the repositories in {PINS.name}")


def check_planting(specs):
    """A planted line has the marker of a diff's added line in a diff, and none in a file."""
    for n in range(400):
        source, name = ("diff", "file")[n % 2], ("a.rs", "a.json", "a.sh", "a.md")[n // 2 % 4]
        pin = {"sha256": f"{n:064x}", "source": source, "path": name, "kind": "diff", "repo": "a/b"}
        text = "@@ -1,2 +1,3 @@\n one\n+  two\n three\n" if source == "diff" else "one\n  two\nthree\n"
        made = planted(pin, "check", text, specs)
        start = made["secret_start"]
        line = made["text"][made["text"].rfind("\n", 0, start) + 1 : start]
        if not re.match(r"\+[ \t]*(?!\+)" if source == "diff" else r"[ \t]*(?![+ \t])", line) or re.match(r"[ +]*\+[ \t]*\+", line):
            raise Problem("a planted line has a wrong diff marker")
    # A commit that only deletes: the line goes in its hunk, or nowhere when the slice shows none.
    header, removed = f"commit {'0' * 40}\n\n    Drop it\n\ndiff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n", " one\n-two\n three\n"
    for n in range(100):
        pin = {"sha256": f"{n:064x}", "source": "diff", "path": "a.rs", "kind": "diff", "repo": "a/b"}
        made = planted(pin, "check", header + "@@ -1,3 +1,2 @@\n" + removed, specs)
        if made is None or made["text"].index("@@ ") > made["secret_start"] or planted(pin, "check", removed, specs) is None:
            raise Problem("a line is planted above a diff's hunks")
        if planted(pin, "check", header, specs) is not None:
            raise Problem("a line is planted in a diff without a hunk")


def command_check(_):
    specs, pins, sources = load_specs(), load_pins(), load_sources()
    values = [i["text"] for i in made_up(specs)]
    if len(set(values)) != len(values):
        raise Problem("two made-up items have the same text")
    planted_too = {s.get("syntax") for s in specs}
    if not set(SYNTAXES) <= planted_too:
        raise Problem("a syntax has no secret family to plant")
    check_planting(specs)
    check_attribution(pins, sources)
    print(f"heldout: ok ({len(specs)} families, {len(values)} made-up items, {len(pins)} real slices of {len(sources)} repositories)")


# --- What tot trains on --------------------------------------------------------------------------


def tot_module(tot, name):
    path = tot / "tools" / "datasets" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(module)
    return module


def fixed_parts(template):
    """What a template says around its string and fillers: the parts long enough to be told apart."""
    return {p.strip() for p in re.split(r"\{[a-z0-9_]+\}|\n", template) if len(p.strip()) >= 8}


def command_disjoint(args):
    tot = args.tot
    listed, absent = {}, []
    for name in ("sources", "unseen", "fresh"):
        path = tot / "datasets" / "secret-real-text" / f"{name}.tsv"
        if name == "fresh" and not path.exists():  # tot commits before it, the one erk pins too, lack it
            absent.append(path.name)
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                fields = line.split("\t")
                listed.setdefault(fields[0], set()).add(fields[3])
    pins, specs = load_pins(), load_specs()
    ours = {p["repo"].lower() for p in pins}
    read = sorted(ours & {repo.lower() for repo, uses in listed.items() if uses != {"erk"}})
    if read:
        raise Problem(f"tot has read {', '.join(read)}")
    scripts = "\n".join(p.read_text(encoding="utf-8") for p in sorted((tot / "tools" / "datasets").glob("gen_secret*.py")))
    examples = (tot / "datasets" / "secret-vs-not" / "examples.jsonl").read_text(encoding="utf-8")
    # Every quoted word, as the generators name their families in several ways.
    families = {json.loads(line)["meta"]["source"] for line in examples.splitlines() if line}
    families |= set(re.findall(r'"([a-z0-9_]{4,})"', scripts))
    same = sorted(s["family"] for s in specs if s["family"].replace("-", "_") in families)
    if same:
        raise Problem(f"tot has families of the same name: {', '.join(same)}")
    texts = scripts + examples.replace('\\"', '"')
    shared = sorted({s["family"] for s in specs for t in s["templates"] for part in fixed_parts(t) if part in texts})
    if shared:
        raise Problem(f"tot's generators hold a line of: {', '.join(shared)}")
    print(f"heldout: disjoint ({len(ours)} repositories, {len(specs)} families against {len(families)} names in tot's generators)")
    if absent:
        print(f"heldout: not compared, as this tot checkout has no such list: {', '.join(absent)}")


# --- Choosing the slices -------------------------------------------------------------------------


def whole_lines(data, start, end):
    """The range grown to `MARGIN` bytes on each side and then to whole lines."""
    low = data.rfind(b"\n", 0, max(start - MARGIN, 0)) + 1
    high = data.find(b"\n", min(end + MARGIN, len(data)))
    return low, len(data) if high < 0 else high + 1


def command_pick(args):
    """The strings erk flags in the listed repositories, but for those that may be a secret, are near one
    or near a person's name, by the rules tot's own set is built with, and those tot's set holds too."""
    outside_git(args.work)
    g = tot_module(args.tot, "gen_secret_real_text")
    sources = load_sources()
    examples = (args.tot_set / "examples.jsonl").read_text(encoding="utf-8").split("\n")
    excluded = load_excluded()
    known = {run for line in examples if line for run in g.RUNS_OF.findall(json.loads(line)["input"].encode())}
    args.work.mkdir(parents=True, exist_ok=True)
    state = tempfile.TemporaryDirectory(prefix="erk-heldout-")
    scan = g.Erk(args.erk.resolve(), state.name)
    pins, dropped, values = [], Counter(), Counter()
    with ThreadPoolExecutor(args.jobs) as pool:
        for repo, source in sources.items():
            commit = source["commit"]
            g.check_github({"repository": repo, "license": source["license"], "use": "read"}, g.github_repo(repo))
            git_dir = args.work.resolve() / f"{repo.replace('/', '_')}.git"
            if not has(git_dir, commit):  # with every file's bytes: all of the history is read
                git_dir.mkdir(parents=True, exist_ok=True)
                git(git_dir, "init", "-q", "--bare", ".")
                git(git_dir, "fetch", "-q", f"https://github.com/{repo}", commit)
            people = g.people_of(git_dir, commit)
            wanted = flagged(g, scan, pool, repo, git_dir, commit)

            def judge(want, git_dir=git_dir, people=people):
                kind, at, path = want
                data = document(git_dir, kind, at, path)
                if b"\0" in data[:8000] or len(data) > g.MAX_DOCUMENT:
                    return []
                findings = scan(data)
                doc = {"kind": "doc", "file": path, "data": data}
                kept, drops, _ = g.judge_negatives(doc, findings, people)
                return [(want, data, kept, drops, {(f["start"], f["end"]) for f in findings})]

            found = [r for batch in pool.map(judge, wanted) for r in batch]
            rows = []
            for (kind, at, path), data, kept, drops, _ in found:
                dropped.update(drops)
                last = 0
                for start, end in sorted(kept):
                    low, high = whole_lines(data, start, end)
                    if known & set(g.RUNS_OF.findall(data[start:end])):
                        dropped["in tot's set"] += 1
                        continue
                    if low < last or high - low > MAX_SLICE:
                        dropped["overlaps or long lines"] += 1
                        continue
                    piece = data[low:high]
                    if not g.utf8(piece) or not harmless(g, piece, path, scan(piece), people, start - low, end - low):
                        dropped["not harmless on its own, or too many strings"] += 1
                        continue
                    last = high
                    digest = hashlib.sha256(piece).hexdigest()
                    rows.append((g.unmarked(data[start:end].decode()), {"repo": repo, "commit": at, "source": kind, "kind": doc_kind(kind, path), "path": path, "start": low, "end": high, "sha256": digest}))
            chosen = capped(rows, values, dropped)
            pins += chosen
            print(f"{repo}: {len(chosen)} slices from {len(wanted)} places", file=sys.stderr, flush=True)
    unique = {p["sha256"]: p for p in sorted(pins, key=pin_order, reverse=True)}
    # Last, so that no slice nobody has read takes the place of one a reader took out.
    rows = sorted((p for p in unique.values() if p["sha256"] not in excluded), key=pin_order)
    dropped["taken out by a reader"] = len(unique) - len(rows)
    lines = ["\t".join(str(p[k]) for k in PIN_HEADER.split()) + "\n" for p in rows]
    PINS.write_text(PIN_HEADER + "".join(lines), encoding="utf-8")
    print(f"heldout: {len(rows)} slices of {len({p['repo'] for p in rows})} repositories; left out: {dict(sorted(dropped.items()))}")


def harmless(g, piece, path, findings, people, start, end):
    """Read alone, the slice still gives the string, and the few strings flagged in it are all harmless."""
    if len(findings) > PER_SLICE:
        return False
    kept, _, _ = g.judge_negatives({"kind": "doc", "file": path, "data": piece}, findings, people)
    return (start, end) in kept and len(kept) == len(findings)


def capped(rows, values, dropped):
    """At most `PER_VALUE` slices of a value, `PER_FILE` of a path and `PER_REPO` of a repository: the
    ones whose digest is lowest, so the choice is the same on every run."""
    files, out = Counter(), []
    for value, pin in sorted(rows, key=lambda r: r[1]["sha256"]):
        if values[value] >= PER_VALUE or files[pin["path"]] >= PER_FILE or len(out) >= PER_REPO:
            dropped["over a cap"] += 1
            continue
        values[value] += 1
        files[pin["path"]] += 1
        out.append(pin)
    return out


def doc_kind(source, path):
    if source == "diff":
        return "diff"
    return "log" if path.endswith((".log", ".txt", ".out")) else "config" if syntax_of(path) == "data" else "transcript"


def flagged(g, scan, pool, repo, git_dir, commit):
    """Where erk flags a string: tracked docs and lockfiles, and the files each commit changed. At most
    `LOOK` places, those whose hash is lowest: a repository gives far fewer slices than that."""

    def places(doc):
        if len(doc["data"]) > g.MAX_DOCUMENT:
            return set()
        hits = [f["start"] for f in scan(doc["data"]) if f["kind"] == g.ENTROPY]
        source = "diff" if doc["kind"] == "history" else "file"
        return {(source, doc["commit"], path) for path in (g.where(doc, at) for at in hits) if path and plain(path)}

    found = set()
    for documents in (g.history_documents(repo, git_dir, commit), g.file_documents(repo, git_dir, commit)):
        found.update(*pool.map(places, documents))
    return sorted(found, key=lambda place: hashlib.sha256("\0".join(place).encode()).digest())[:LOOK]


def plain(path):
    return path.isascii() and not re.search(r"[\t\n\"\\]", path)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    generate = commands.add_parser("generate")
    generate.add_argument("--work", type=Path)
    generate.add_argument("--made-up", action="store_true")
    generate.add_argument("out", type=Path)
    generate.set_defaults(run=command_generate)
    commands.add_parser("check").set_defaults(run=command_check)
    disjoint = commands.add_parser("disjoint")
    disjoint.add_argument("tot", type=Path)
    disjoint.set_defaults(run=command_disjoint)
    pick = commands.add_parser("pick")
    pick.add_argument("--work", type=Path, required=True)
    pick.add_argument("--tot", type=Path, required=True)
    pick.add_argument("--tot-set", type=Path, required=True)
    pick.add_argument("--erk", type=Path, required=True)
    pick.add_argument("--jobs", type=int, default=4)
    pick.set_defaults(run=command_pick)
    args = parser.parse_args(argv)
    try:
        args.run(args)
    except (Problem, corpus.CorpusError, OSError) as error:
        print(f"heldout: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
