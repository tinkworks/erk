#!/usr/bin/env python3
"""Generate, check and size erk's synthetic end-to-end eval corpus.

The corpus is built deterministically from the committed manifest `corpus/spec.jsonl` and the
fixed seed below; full documents (which hold fake secret-shaped tokens) are materialized on demand
and are never committed. Only synthetic values from fixed alphabets and templates are built: the
generator reads no environment, network, or file other than its own manifest.

    scripts/corpus.py generate [PATH]   print JSONL to stdout, or write it to PATH
    scripts/corpus.py check [PATH]      validate the generated corpus and optionally that PATH
                                        equals the regenerated JSONL
    scripts/corpus.py size [PATH]       print item and text-byte counts by kind and in total
    scripts/corpus.py tokens           scan every committed file for literal provider-token
                                        shaped values (the static CI check)
    scripts/corpus.py real DIR [PATH]   cut the real-text negatives pinned in corpus/heldout.jsonl
                                        out of the text `realtext.py fetch DIR --manifest
                                        corpus/heldout-sources.json` downloaded
    scripts/corpus.py split TOT         check that nothing here is in the training data of the tot
                                        checkout TOT: no source repository, line or value
"""

import ast
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SEED = 0x45524B3233  # fixed seed ("ERK23"); changing it changes every generated value
ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "corpus" / "spec.jsonl"
HELDOUT_PATH = ROOT / "corpus" / "heldout.jsonl"
HELDOUT_SOURCES_PATH = ROOT / "corpus" / "heldout-sources.json"

KINDS = ("transcript", "diff", "log", "config")
LABELS = ("secret", "not-secret")
FIELDS = ("id", "kind", "label", "secret_kind", "secret_start", "secret_end", "text")
SPEC_FIELDS = ("id", "kind", "label", "secret_kind", "secret", "placement", "template")
# `count`: how many items the line makes, `<id>-001` and up, each with its own values. `value`: the
# recipe of a not-secret item's `{value}`, in the form of `secret`.
SPEC_FIELDS_OPTIONAL = ("count", "value")
MAX_COUNT = 999
HELDOUT_FIELDS = ("id", "kind", "source", "document", "start", "end", "sha256")
SECRET_FIELDS_REQUIRED = ("prefix", "alphabet", "len")
# `max`: the length is drawn from `len` to `max`. `suffix`: fixed text after the body (padding).
SECRET_FIELDS_OPTIONAL = ("ensure", "max", "suffix")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
PLACEHOLDER_RE = re.compile(r"\{([a-z0-9_]+)\}")
MASK64 = (1 << 64) - 1

ALPHABETS = {
    "alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "alnum-dash": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-",
    "base64": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "base58": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "hex": "0123456789abcdef",
    "password": "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*?@^~",
    "password": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!%^_+-.",
    "upper-alnum": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "url-safe": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
}
GROUPS = {
    "digit": "0123456789",
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "symbol": "!#$%&*?@^~",
}
SERVICES = (
    "atlas",
    "billing",
    "catalog",
    "courier",
    "dispatch",
    "ingest",
    "ledger",
    "mailer",
    "notify",
    "orders",
    "payout",
    "reports",
    "search",
    "sync",
    "telemetry",
    "warehouse",
)
PEOPLE = ("ana", "bo", "chen", "dara", "eli", "femi", "gita", "hugo", "ivy", "jon", "kaya", "lars")
WORDS = (
    "release",
    "pipeline",
    "candidate",
    "archive",
    "retry",
    "policy",
    "deploy",
    "worker",
    "staging",
    "report",
    "config",
    "bundle",
    "queue",
    "branch",
    "runner",
    "cache",
)

# Fixed-prefix formats from crates/erk-scan/src/formats.rs: kind, prefixes, class, min length,
# max length. Used to assert committed files hold no literal provider-token-shaped value.
FORMATS = (
    ("age-secret-key", ("AGE-SECRET-KEY-1",), "upper-alnum", 58, 58),
    ("anthropic-admin-key", ("sk-ant-admin01-",), "url-safe", 80, 120),
    ("anthropic-api-key", ("sk-ant-api03-",), "url-safe", 80, 120),
    ("aws-access-key-id", ("AKIA", "ASIA", "ABIA", "ACCA"), "upper-alnum", 16, 16),
    ("databricks-token", ("dapi",), "hex", 32, 32),
    ("digitalocean-token", ("dop_v1_",), "hex", 64, 64),
    ("discord-webhook", ("https://discord.com/api/webhooks/",), "url-safe-slash", 80, 100),
    ("doppler-token", ("dp.pt.",), "alnum", 43, 43),
    ("github-fine-grained-pat", ("github_pat_",), "url-safe", 82, 82),
    ("github-oauth-token", ("gho_",), "alnum", 36, 36),
    ("github-pat", ("ghp_",), "alnum", 36, 36),
    ("github-refresh-token", ("ghr_",), "alnum", 36, 36),
    ("github-server-token", ("ghs_",), "alnum", 36, 36),
    ("github-user-token", ("ghu_",), "alnum", 36, 36),
    ("gitlab-pat", ("glpat-",), "url-safe", 20, 20),
    ("gitlab-runner-token", ("glrt-",), "url-safe", 20, 20),
    ("gitlab-trigger-token", ("glptt-",), "hex", 40, 40),
    ("google-api-key", ("AIza",), "url-safe", 35, 35),
    ("google-oauth-access-token", ("ya29.",), "url-safe", 20, 300),
    ("google-oauth-client-secret", ("GOCSPX-",), "url-safe", 28, 28),
    ("groq-api-key", ("gsk_",), "alnum", 52, 52),
    ("hashicorp-vault-token", ("hvs.",), "url-safe", 90, 120),
    ("huggingface-token", ("hf_",), "alnum", 34, 34),
    ("linear-api-key", ("lin_api_",), "alnum", 40, 40),
    ("mailgun-api-key", ("key-",), "hex", 32, 32),
    ("npm-token", ("npm_",), "alnum", 36, 36),
    ("openai-api-key", ("sk-",), "alnum", 48, 48),
    ("openai-project-key", ("sk-proj-",), "url-safe", 40, 200),
    ("postman-api-key", ("PMAK-",), "hex-dash", 59, 59),
    ("pulumi-token", ("pul-",), "hex", 40, 40),
    ("pypi-token", ("pypi-AgEIcHlwaS5vcmc",), "url-safe", 50, 200),
    ("replicate-token", ("r8_",), "alnum", 37, 37),
    ("sendgrid-api-key", ("SG.",), "url-safe-dot", 66, 66),
    ("shopify-token", ("shpat_", "shpca_", "shppa_", "shpss_"), "hex", 32, 32),
    ("slack-app-token", ("xapp-",), "alnum-dash", 24, 100),
    ("slack-bot-token", ("xoxb-",), "alnum-dash", 24, 100),
    ("slack-user-token", ("xoxp-",), "alnum-dash", 24, 100),
    ("slack-webhook", ("https://hooks.slack.com/services/",), "alnum-slash", 24, 80),
    ("square-access-token", ("sq0atp-",), "url-safe", 22, 22),
    ("stripe-restricted-key", ("rk_live_",), "alnum", 24, 99),
    ("stripe-secret-key", ("sk_live_",), "alnum", 24, 99),
    ("stripe-webhook-secret", ("whsec_",), "alnum", 32, 64),
    ("twilio-api-key", ("SK",), "hex", 32, 32),
)

CLASS_RE = {
    "alnum": re.compile(r"[A-Za-z0-9]"),
    "alnum-dash": re.compile(r"[A-Za-z0-9-]"),
    "alnum-slash": re.compile(r"[A-Za-z0-9/]"),
    "hex": re.compile(r"[0-9a-f]"),
    "hex-dash": re.compile(r"[0-9a-f-]"),
    "upper-alnum": re.compile(r"[A-Z0-9]"),
    "url-safe": re.compile(r"[A-Za-z0-9_-]"),
    "url-safe-dot": re.compile(r"[A-Za-z0-9_\-.]"),
    "url-safe-slash": re.compile(r"[A-Za-z0-9_\-/]"),
}
WORD_BYTE_RE = re.compile(r"[A-Za-z0-9_]")


class CorpusError(Exception):
    """A check or input failure that names no secret."""


class Rng:
    """SplitMix64: a small fixed PRNG, independent of Python's random implementation."""

    def __init__(self, seed):
        self.state = seed & MASK64

    def next_u64(self):
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def below(self, n):
        return self.next_u64() % n

    def pick(self, alphabet, n):
        return "".join(alphabet[self.below(len(alphabet))] for _ in range(n))


def fnv1a64(text):
    value = 0xCBF29CE484222325
    for byte in text.encode("ascii"):
        value = ((value ^ byte) * 0x100000001B3) & MASK64
    return value


def item_rng(item_id):
    return Rng(SEED ^ fnv1a64("erk-corpus:" + item_id))


def validate_secret_spec(secret, where):
    if not isinstance(secret, dict):
        raise CorpusError(f"{where}: secret must be an object or null")
    unknown = set(secret) - set(SECRET_FIELDS_REQUIRED) - set(SECRET_FIELDS_OPTIONAL)
    if unknown:
        raise CorpusError(f"{where}: unknown secret field {sorted(unknown)[0]!r}")
    for key in SECRET_FIELDS_REQUIRED:
        if key not in secret:
            raise CorpusError(f"{where}: secret is missing {key!r}")
    if not isinstance(secret["prefix"], str):
        raise CorpusError(f"{where}: secret prefix must be a string")
    if secret["alphabet"] not in ALPHABETS:
        raise CorpusError(f"{where}: unknown alphabet {secret['alphabet']!r}")
    length = secret["len"]
    if not isinstance(length, int) or isinstance(length, bool) or not 1 <= length <= 4096:
        raise CorpusError(f"{where}: secret len must be 1..4096")
    longest = secret.get("max", length)
    if not isinstance(longest, int) or isinstance(longest, bool) or not length <= longest <= 4096:
        raise CorpusError(f"{where}: secret max must be len..4096")
    if not isinstance(secret.get("suffix", ""), str):
        raise CorpusError(f"{where}: secret suffix must be a string")
    ensure = secret.get("ensure", [])
    if not isinstance(ensure, list) or any(group not in GROUPS for group in ensure):
        raise CorpusError(f"{where}: secret ensure must list known character groups")


def load_specs(path=SPEC_PATH):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise CorpusError(f"{path}: {error.strerror or error}") from None
    specs = []
    seen = set()
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        where = f"{path}:{line_no}"
        try:
            spec = json.loads(line)
        except json.JSONDecodeError:
            raise CorpusError(f"{where}: not valid JSON") from None
        if not isinstance(spec, dict):
            raise CorpusError(f"{where}: spec must be a JSON object")
        missing = sorted(set(SPEC_FIELDS) - set(spec))
        extra = sorted(set(spec) - set(SPEC_FIELDS) - set(SPEC_FIELDS_OPTIONAL))
        if missing or extra:
            detail = f"missing {missing[0]!r}" if missing else f"unknown {extra[0]!r}"
            raise CorpusError(f"{where}: spec keys: {detail}")
        item_id = spec["id"]
        if not isinstance(item_id, str) or not SLUG_RE.match(item_id):
            raise CorpusError(f"{where}: id must be a lowercase slug")
        if item_id in seen:
            raise CorpusError(f"{where}: duplicate id {item_id!r}")
        seen.add(item_id)
        if spec["kind"] not in KINDS:
            raise CorpusError(f"{where}: kind must be one of {', '.join(KINDS)}")
        if spec["label"] not in LABELS:
            raise CorpusError(f"{where}: label must be secret or not-secret")
        if not isinstance(spec["placement"], str) or not spec["placement"]:
            raise CorpusError(f"{where}: placement must be non-empty text")
        if not isinstance(spec["template"], str):
            raise CorpusError(f"{where}: template must be a string")
        if spec["label"] == "secret":
            kind = spec["secret_kind"]
            if not isinstance(kind, str) or not kind:
                raise CorpusError(f"{where}: secret items need secret_kind")
            validate_secret_spec(spec["secret"], where)
        else:
            if spec["secret_kind"] is not None or spec["secret"] is not None:
                raise CorpusError(f"{where}: not-secret items need null secret_kind and secret")
        if "value" in spec:
            if spec["label"] == "secret":
                raise CorpusError(f"{where}: `value` is for not-secret items")
            validate_secret_spec(spec["value"], where)
        if "count" not in spec:
            specs.append(spec)
            continue
        count = spec["count"]
        if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_COUNT:
            raise CorpusError(f"{where}: count must be 1..{MAX_COUNT}")
        for number in range(1, count + 1):
            variant = f"{item_id}-{number:03}"
            if variant in seen:
                raise CorpusError(f"{where}: duplicate id {variant!r}")
            seen.add(variant)
            specs.append({**spec, "id": variant})
    specs.sort(key=lambda spec: (KINDS.index(spec["kind"]), spec["id"]))
    return specs


def generate_secret(rng, spec):
    prefix = spec["prefix"]
    chars = ALPHABETS[spec["alphabet"]]
    ensure = spec.get("ensure", [])
    length = spec["len"]
    if "max" in spec:
        length += rng.below(spec["max"] - length + 1)
    for _ in range(256):
        body = rng.pick(chars, length)
        # erk leaves punctuation at a password's ends out of its finding, as in a sentence.
        if spec["alphabet"] == "password" and not (body[0].isalnum() and body[-1].isalnum()):
            continue
        if all(any(ch in GROUPS[group] for ch in body) for group in ensure):
            return prefix + body + spec.get("suffix", "")
    raise CorpusError("could not generate a secret satisfying its character groups")


def make_filler(rng, name):
    base = re.sub(r"_[0-9]+$", "", name)
    if base == "word":
        return WORDS[rng.below(len(WORDS))]
    if base == "svc":
        return SERVICES[rng.below(len(SERVICES))]
    if base == "user":
        return PEOPLE[rng.below(len(PEOPLE))]
    if base == "num":
        return str(1 + rng.below(9999))
    if base == "clock":
        return f"{rng.below(24):02}:{rng.below(60):02}:{rng.below(60):02}"
    if base == "sha256":
        return rng.pick(ALPHABETS["hex"], 64)
    if base == "sha1":
        return rng.pick(ALPHABETS["hex"], 40)
    if base == "short_sha":
        return rng.pick(ALPHABETS["hex"], 7)
    if base == "uuid":
        raw = rng.pick(ALPHABETS["hex"], 32)
        return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}"
    if base == "base64_png":
        return "iVBORw0KGgoAAAANSUhEUg" + rng.pick(ALPHABETS["base64"], 48)
    if base == "nonce":
        return rng.pick(ALPHABETS["base64"], 24)
    if base == "etag":
        return rng.pick(ALPHABETS["base64"], 32)
    if base == "request_id":
        return rng.pick(ALPHABETS["url-safe"], 32)
    if base == "cache_key":
        return rng.pick(ALPHABETS["url-safe"], 43)
    if base == "font_data":
        return rng.pick(ALPHABETS["base64"], 60)
    if base == "prom_instance":
        return rng.pick(ALPHABETS["alnum"], 20)
    if base == "react_id":
        return rng.pick(ALPHABETS["url-safe"], 28)
    if base == "deploy_nonce":
        return rng.pick(ALPHABETS["alnum"], 32)
    if base == "minified_value":
        return rng.pick(ALPHABETS["alnum"], 28)
    if base == "publishable_body":
        return rng.pick(ALPHABETS["alnum"], 40)
    if base in ("ident_snake", "ident_kebab", "ident_camel"):
        words = [WORDS[rng.below(len(WORDS))] for _ in range(5)]
        if base == "ident_snake":
            return "_".join(words)
        if base == "ident_kebab":
            return "-".join(words)
        return "".join(word.capitalize() for word in words)
    raise CorpusError(f"unknown template placeholder {{{name}}}")


def render_item(spec):
    item_id = spec["id"]
    rng = item_rng(item_id)
    secret_value = None
    if spec["label"] == "secret":
        secret_value = generate_secret(rng, spec["secret"])
    cache = {}
    if "value" in spec:
        cache["value"] = generate_secret(rng, spec["value"])
    parts = []
    pos = 0
    start = None
    end = None
    template = spec["template"]

    def byte_len(text):
        return len(text.encode("utf-8"))

    for match in PLACEHOLDER_RE.finditer(template):
        parts.append(template[pos:match.start()])
        name = match.group(1)
        if name == "secret":
            if spec["label"] != "secret":
                raise CorpusError(f"{item_id}: not-secret item uses {{secret}}")
            if start is not None:
                raise CorpusError(f"{item_id}: template has more than one {{secret}}")
            current = "".join(parts)
            start = byte_len(current)
            parts.append(secret_value)
            end = start + byte_len(secret_value)
        else:
            if name not in cache:
                cache[name] = make_filler(rng, name)
            parts.append(cache[name])
        pos = match.end()
    parts.append(template[pos:])
    text = "".join(parts)
    if not text.isascii():
        raise CorpusError(f"{item_id}: template must be ASCII")
    if spec["label"] == "secret" and start is None:
        raise CorpusError(f"{item_id}: secret item has no {{secret}} placeholder")
    if spec["label"] == "not-secret" and start is not None:
        raise CorpusError(f"{item_id}: not-secret item has a secret range")
    item = {
        "id": item_id,
        "kind": spec["kind"],
        "label": spec["label"],
        "secret_kind": spec["secret_kind"],
        "secret_start": start,
        "secret_end": end,
        "text": text,
    }
    expected = secret_value.encode("utf-8") if secret_value is not None else None
    return item, expected


def generate_corpus(spec_path=SPEC_PATH):
    specs = load_specs(spec_path)
    generated = []
    seen = set()
    for spec in specs:
        item, expected = render_item(spec)
        if item["id"] in seen:
            raise CorpusError(f"duplicate item id {item['id']!r}")
        seen.add(item["id"])
        validate_item(item, expected, f"generated item {item['id']!r}")
        generated.append((item, expected))
    return generated


def serialize_items(generated):
    lines = []
    for item, _expected in generated:
        ordered = {field: item[field] for field in FIELDS}
        lines.append(json.dumps(ordered, ensure_ascii=True, separators=(",", ":")))
    return ("\n".join(lines) + "\n").encode("utf-8")


def validate_item(item, expected, where):
    if not isinstance(item, dict):
        raise CorpusError(f"{where}: item must be a JSON object")
    if set(item) != set(FIELDS):
        missing = sorted(set(FIELDS) - set(item))
        extra = sorted(set(item) - set(FIELDS))
        detail = f"missing {missing[0]!r}" if missing else f"unknown {extra[0]!r}"
        raise CorpusError(f"{where}: item keys: {detail}")
    if not isinstance(item["id"], str) or not SLUG_RE.match(item["id"]):
        raise CorpusError(f"{where}: id must be a lowercase slug")
    if item["kind"] not in KINDS:
        raise CorpusError(f"{where}: bad kind")
    if item["label"] not in LABELS:
        raise CorpusError(f"{where}: bad label")
    text = item["text"]
    if not isinstance(text, str):
        raise CorpusError(f"{where}: text must be a string")
    raw = text.encode("utf-8")
    if item["label"] == "secret":
        if expected is None:
            raise CorpusError(f"{where}: secret item has no expected secret value")
        if not isinstance(item["secret_kind"], str) or not item["secret_kind"]:
            raise CorpusError(f"{where}: secret item needs a secret_kind")
        start = item["secret_start"]
        end = item["secret_end"]
        if not isinstance(start, int) or isinstance(start, bool) or not isinstance(end, int) or isinstance(end, bool):
            raise CorpusError(f"{where}: secret range must be integers")
        if not 0 <= start < end <= len(raw):
            raise CorpusError(f"{where}: secret range is out of bounds")
        if raw[start:end] != expected:
            raise CorpusError(f"{where}: secret range does not match the generated secret")
    else:
        if item["secret_kind"] is not None or item["secret_start"] is not None or item["secret_end"] is not None:
            raise CorpusError(f"{where}: not-secret item must have null secret fields")


def body_run(text, at, pattern, limit):
    run = 0
    length = len(text)
    while run < limit and at + run < length and pattern.match(text[at + run]):
        run += 1
    return run


def provider_matches(text):
    """Yield (line, column, kind) for literal fixed-prefix tokens matching erk's formats."""
    for kind, prefixes, cls_name, low, high in FORMATS:
        pattern = CLASS_RE[cls_name]
        for prefix in prefixes:
            start = 0
            while True:
                found = text.find(prefix, start)
                if found < 0:
                    break
                start = found + 1
                if found > 0 and WORD_BYTE_RE.match(text[found - 1]):
                    continue
                body_at = found + len(prefix)
                run = body_run(text, body_at, pattern, high + 1)
                end = body_at + run
                after_ok = end >= len(text) or not WORD_BYTE_RE.match(text[end])
                if low <= run <= high and after_ok:
                    line = text.count("\n", 0, found) + 1
                    line_start = text.rfind("\n", 0, found) + 1
                    yield (line, found - line_start + 1, kind)


def committed_file_paths():
    paths = set()
    try:
        listed = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            check=True,
            capture_output=True,
        ).stdout
        for raw in listed.split(b"\0"):
            if raw:
                paths.add(raw.decode("utf-8", "surrogateescape"))
    except (OSError, subprocess.CalledProcessError):
        pass
    explicit = (
        "corpus/heldout-sources.json",
        "corpus/heldout.jsonl",
        "corpus/spec.jsonl",
        "corpus/README.md",
        "scripts/corpus.py",
        "docs/evals.md",
        "apps/erk/tests/e2e.rs",
        "changelog.d/erk-corpus.added.md",
    )
    for relative in explicit:
        if (ROOT / relative).is_file():
            paths.add(relative)
    return sorted(path for path in paths if (ROOT / path).is_file())


def check_committed_clean():
    findings = []
    for relative in committed_file_paths():
        try:
            data = (ROOT / relative).read_bytes()
        except OSError:
            continue
        if b"\0" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for line, column, kind in provider_matches(text):
            findings.append(f"{relative}:{line}:{column}: literal {kind}-shaped token")
    if findings:
        raise CorpusError("committed files must not hold literal provider-token-shaped values: " + "; ".join(findings[:5]))


def read_corpus_file(path):
    try:
        data = Path(path).read_bytes()
    except OSError as error:
        raise CorpusError(f"{path}: {error.strerror or error}") from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CorpusError(f"{path}: not UTF-8") from None
    items = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            raise CorpusError(f"{path}:{line_no}: not valid JSON") from None
        items.append((line_no, item))
    return data, items


def validate_materialized(path, expected_bytes, generated):
    data, items = read_corpus_file(path)
    if data != expected_bytes:
        expected_lines = expected_bytes.splitlines()
        actual_lines = data.splitlines()
        for index, (want, got) in enumerate(zip(expected_lines, actual_lines), 1):
            if want != got:
                raise CorpusError(f"{path}: line {index} differs from the regenerated corpus")
        raise CorpusError(f"{path}: differs from the regenerated corpus in length")
    expected_by_id = {item["id"]: (item, secret) for item, secret in generated}
    seen = set()
    for line_no, item in items:
        where = f"{path}:{line_no}"
        if not isinstance(item, dict):
            raise CorpusError(f"{where}: item must be a JSON object")
        item_id = item.get("id")
        if not isinstance(item_id, str) or item_id not in expected_by_id:
            raise CorpusError(f"{where}: unknown item id")
        if item_id in seen:
            raise CorpusError(f"{where}: duplicate id {item_id!r}")
        seen.add(item_id)
        expected_secret = expected_by_id[item_id][1]
        validate_item(item, expected_secret, where)
    if len(items) != len(generated):
        raise CorpusError(f"{path}: item count differs from the regenerated corpus")


def summary_counts(items):
    counts = {kind: {"secret": 0, "not-secret": 0, "bytes": 0} for kind in KINDS}
    for item in items:
        kind = item["kind"]
        label = item["label"]
        counts[kind][label] += 1
        counts[kind]["bytes"] += len(item["text"].encode("utf-8"))
    return counts


def format_size(counts):
    lines = []
    total = {"secret": 0, "not-secret": 0, "bytes": 0}
    for kind in KINDS:
        row = counts[kind]
        items = row["secret"] + row["not-secret"]
        total["secret"] += row["secret"]
        total["not-secret"] += row["not-secret"]
        total["bytes"] += row["bytes"]
        lines.append(f"{kind}: {items} items (secret {row['secret']}, not-secret {row['not-secret']}), {row['bytes']} bytes")
    items = total["secret"] + total["not-secret"]
    lines.append(f"total: {items} items (secret {total['secret']}, not-secret {total['not-secret']}), {total['bytes']} bytes")
    return "\n".join(lines) + "\n"


def command_generate(args):
    if len(args) > 1:
        raise CorpusError("usage: corpus.py generate [PATH]")
    data = serialize_items(generate_corpus())
    if not args:
        sys.stdout.buffer.write(data)
        return 0
    target = Path(args[0])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return 0


def command_check(args):
    if len(args) > 1:
        raise CorpusError("usage: corpus.py check [PATH]")
    generated = generate_corpus()
    expected_bytes = serialize_items(generated)
    if args:
        validate_materialized(args[0], expected_bytes, generated)
    load_heldout()
    items = [item for item, _ in generated]
    secret_count = sum(1 for item in items if item["label"] == "secret")
    not_count = len(items) - secret_count
    print(f"corpus: ok ({len(items)} items: {secret_count} secret, {not_count} not-secret; {len(KINDS)} kinds)")
    return 0


def command_tokens(args):
    if args:
        raise CorpusError("usage: corpus.py tokens")
    check_committed_clean()
    print(f"corpus: tokens ok ({len(committed_file_paths())} committed files scanned)")
    return 0


def command_size(args):
    if len(args) > 1:
        raise CorpusError("usage: corpus.py size [PATH]")
    if args:
        _data, pairs = read_corpus_file(args[0])
        items = []
        for line_no, item in pairs:
            if not isinstance(item, dict) or "kind" not in item or "label" not in item or "text" not in item:
                raise CorpusError(f"{args[0]}:{line_no}: item needs kind, label and text")
            if item["kind"] not in KINDS or item["label"] not in LABELS or not isinstance(item["text"], str):
                raise CorpusError(f"{args[0]}:{line_no}: bad kind, label or text")
            items.append(item)
    else:
        items = [item for item, _ in generate_corpus()]
    sys.stdout.write(format_size(summary_counts(items)))
    return 0


def load_heldout():
    """The pinned real-text negatives: where each is, and its SHA-256. The text is never committed."""
    sources = {}
    for source in json.loads(HELDOUT_SOURCES_PATH.read_text(encoding="utf-8"))["sources"]:
        sources[source["id"]] = source
    rows = []
    for line_no, line in enumerate(HELDOUT_PATH.read_text(encoding="utf-8").splitlines(), 1):
        where = f"{HELDOUT_PATH.name}:{line_no}"
        row = json.loads(line)
        if set(row) != set(HELDOUT_FIELDS):
            raise CorpusError(f"{where}: fields must be {', '.join(HELDOUT_FIELDS)}")
        if not SLUG_RE.match(row["id"]) or row["kind"] not in KINDS or row["source"] not in sources:
            raise CorpusError(f"{where}: bad id, kind or source")
        rows.append(row)
    if len({row["id"] for row in rows}) != len(rows):
        raise CorpusError(f"{HELDOUT_PATH.name}: an id is used twice")
    return sources, rows


def command_real(args):
    if not 1 <= len(args) <= 2:
        raise CorpusError("usage: corpus.py real DIR [PATH]")
    base = Path(args[0])
    sources, rows = load_heldout()
    try:
        fetched = json.loads((base / "sources.json").read_text(encoding="utf-8")).get("sources", [])
    except OSError as error:
        raise CorpusError(f"{base}: {error.strerror or error} (fill it with scripts/realtext.py fetch)") from None
    files = {(s["id"], d["name"]): d["file"] for s in fetched for d in s["documents"]}
    lines = []
    for row in rows:
        file = files.get((row["source"], row["document"]))
        if file is None:
            raise CorpusError(f"{row['id']}: its document is not in {base}")
        data = (base / file).read_bytes()[row["start"] : row["end"]]
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise CorpusError(f"{row['id']}: not the pinned text")
        item = dict.fromkeys(FIELDS)
        item |= {"id": row["id"], "kind": row["kind"], "label": "not-secret"}
        source = sources[row["source"]]
        # `text` stays last, as in the generated items.
        text = data.decode("utf-8")
        del item["text"]
        item |= {"repo": source["repo"], "commit": row["document"], "text": text}
        lines.append(json.dumps(item, ensure_ascii=True, separators=(",", ":")) + "\n")
    out = "".join(lines).encode("ascii")
    if len(args) == 2:
        Path(args[1]).write_bytes(out)
    else:
        sys.stdout.buffer.write(out)
    return 0


# The Python files that write tot's training data, and its committed training examples.
TOT_GENERATORS = ("gen_secret_real_text.py", "gen_secret_train.py", "gen_secret_vs_not.py")
TOT_SOURCES = "datasets/secret-real-text/sources.tsv"
TOT_EXAMPLES = "datasets/secret-vs-not/examples.jsonl"
# Text before a value that is too short to be anyone's template: `id: `, `= "`.
SHORT_LEAD = 8


def lead_of(line):
    """The text before a value on its line, without indent, diff marker or JSON escapes."""
    return re.sub(r"\\.", " ", line).lstrip(" +-\t").rstrip()


def tot_leads(tot):
    """What stands before the value in each line tot trains on: from its examples and from every
    string in its generators, read as syntax and never run."""
    leads = set()
    for line in (tot / TOT_EXAMPLES).read_text(encoding="utf-8").split("\n"):
        if line:
            leads.add(lead_of(json.loads(line).get("meta", {}).get("prefix", "")))
    for name in TOT_GENERATORS:
        tree = ast.parse((tot / "tools" / "datasets" / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                leads.update(lead_of(line.split("{v}")[0]) for line in node.value.splitlines())
    return {lead for lead in leads if len(lead) >= SHORT_LEAD}


def command_split(args):
    if len(args) != 1:
        raise CorpusError("usage: corpus.py split TOT")
    tot = Path(args[0])
    problems = []
    try:
        rows = [line.split("\t") for line in (tot / TOT_SOURCES).read_text(encoding="utf-8").splitlines() if line and line[0] != "#"]
        values = {json.loads(line)["input"] for line in (tot / TOT_EXAMPLES).read_text(encoding="utf-8").split("\n") if line}
        leads = tot_leads(tot)
    except OSError as error:
        raise CorpusError(f"{error.filename}: {error.strerror} (is TOT a checkout of tinkworks/tot?)") from None
    # GitHub's names ignore case.
    trained = {row[0].lower() for row in rows if row[3] == "read"}
    if not trained or not values or not leads:
        raise CorpusError(f"{tot}: found no training sources, values or lines to compare with")
    sources, _ = load_heldout()
    repos = sorted({source["repo"] for source in sources.values()})
    problems += [f"{repo}: tot trains on it" for repo in repos if repo.lower() in trained]
    families = set()
    for spec in (json.loads(line) for line in SPEC_PATH.read_text(encoding="utf-8").splitlines() if line.strip()):
        marker = "{secret}" if spec["label"] == "secret" else "{value}"
        if spec["secret_kind"] not in (None, "high-entropy") or marker not in spec["template"]:
            continue
        families.add(spec["id"])
        # A line of a JSON string inside a transcript ends at an escaped newline.
        line = re.split(r"\n|\\n", spec["template"].split(marker)[0])[-1]
        if lead_of(line) in leads:
            problems.append(f"{spec['id']}: its line starts as one of tot's training lines")
    for item, expected in generate_corpus():
        if item["label"] == "secret" and expected.decode("ascii") in values:
            problems.append(f"{item['id']}: its secret is a training value")
        elif any(value in item["text"] for value in values if len(value) >= 16):
            problems.append(f"{item['id']}: its text holds a training value")
    if problems:
        raise CorpusError("shared with tot's training data: " + "; ".join(problems))
    print(
        f"corpus: split ok ({len(repos)} repositories against {len(trained)}, {len(families)} families against "
        f"{len(leads)} lines, and {len(values)} values)"
    )
    return 0


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print("usage: corpus.py generate [PATH] | check [PATH] | size [PATH] | tokens | real DIR [PATH] | split TOT")
        return 0 if len(argv) >= 2 else 2
    command = argv[1]
    args = argv[2:]
    try:
        if command == "generate":
            return command_generate(args)
        if command == "check":
            return command_check(args)
        if command == "size":
            return command_size(args)
        if command == "tokens":
            return command_tokens(args)
        if command == "real":
            return command_real(args)
        if command == "split":
            return command_split(args)
        raise CorpusError(f"unknown command {command!r}")
    except CorpusError as error:
        print(f"corpus: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
