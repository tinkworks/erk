//! Which CI checks a change to a path needs: the rules of `ci-verdict.toml`.
//!
//! `ci-verdict.toml` is the one list `scripts/ci/verdict.sh` (each CI job's first step),
//! `scripts/prepush.sh` and this crate read. Its checks are additive: each check names the paths
//! (and contents) that need it, a path nothing covers is refused by `strict` (and would run every
//! check), and a change to the config itself runs every check.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The config path, from the repository root.
pub const CONFIG_TOML: &str = "ci-verdict.toml";

/// Every check name `ci-verdict.toml` may define.
pub const CHECKS: &[&str] = &["cargo", "deny", "desktop", "kani", "loom", "prepush", "release", "rust", "tla", "types", "unsafe", "web"];

/// One `[[replay]]` entry: a job `ci-verdict explain` may rerun and the job-level env it may set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaySettings {
    pub job: String,
    #[serde(default)]
    pub copy: Vec<String>,
    #[serde(default)]
    pub ignore: Vec<String>,
}

/// One `[check.<name>]` table.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSettings {
    #[serde(default)]
    pub always: bool,
    #[serde(default)]
    pub kani: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub crates: Vec<String>,
    #[serde(default)]
    pub contains: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    full: Vec<String>,
    #[serde(default)]
    nothing: Vec<String>,
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    workflow_readers: Vec<String>,
    #[serde(default)]
    replay: Vec<ReplaySettings>,
    #[serde(default)]
    check: BTreeMap<String, CheckSettings>,
}

/// The rules of `ci-verdict.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    pub full: Vec<String>,
    pub nothing: Vec<String>,
    pub checks: BTreeMap<String, CheckSettings>,
    strict: bool,
    workflow_readers: Vec<String>,
    replay: Vec<ReplaySettings>,
}

impl Rules {
    /// Parses `ci-verdict.toml`'s text. Rejects unknown checks and unsupported glob patterns, and
    /// checks the same shape `ci-verdict` does: a check is either `always` or names paths,
    /// contents or `kani`.
    pub fn parse(text: &str) -> Result<Rules, String> {
        let config: ConfigFile = toml::from_str(text).map_err(|e| format!("{CONFIG_TOML}: {e}"))?;
        for pattern in config.full.iter().chain(&config.nothing) {
            check_pattern(pattern)?;
        }
        for (name, check) in &config.check {
            if !CHECKS.contains(&name.as_str()) {
                return Err(format!("{CONFIG_TOML}: unknown check `{name}` (known: {})", CHECKS.join(", ")));
            }
            if !check.crates.is_empty() {
                return Err(format!("{CONFIG_TOML}: check `{name}` uses `crates`, which erk-classify doesn't work out"));
            }
            let has_rule = !check.paths.is_empty() || !check.contains.is_empty() || check.kani;
            if check.always == has_rule {
                return Err(format!("{CONFIG_TOML}: check `{name}` must set either `paths`, `contains`/`kani`, or `always = true`"));
            }
            for pattern in &check.paths {
                check_pattern(pattern)?;
            }
            if check.contains.iter().any(String::is_empty) {
                return Err(format!("{CONFIG_TOML}: check `{name}` has an empty `contains` string"));
            }
        }
        let mut jobs = BTreeSet::new();
        for entry in &config.replay {
            if entry.job.is_empty() {
                return Err(format!("{CONFIG_TOML}: a `replay` entry has an empty `job`"));
            }
            if !jobs.insert(entry.job.as_str()) {
                return Err(format!("{CONFIG_TOML}: `replay` job `{}` is given twice", entry.job));
            }
        }
        Ok(Rules {
            full: config.full,
            nothing: config.nothing,
            checks: config.check,
            strict: config.strict,
            workflow_readers: config.workflow_readers,
            replay: config.replay,
        })
    }

    /// The rules of the checkout at `root`.
    pub fn load(root: &Path) -> Result<Rules, String> {
        let path = root.join(CONFIG_TOML);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{e} ({})", path.display()))
    }

    /// Whether the config is strict (a file no rule covers is refused by ci-verdict).
    pub fn strict(&self) -> bool {
        self.strict
    }

    /// Jobs that read workflow files themselves.
    pub fn workflow_readers(&self) -> &[String] {
        &self.workflow_readers
    }

    /// The `[[replay]]` entries.
    pub fn replay(&self) -> &[ReplaySettings] {
        &self.replay
    }

    fn matches_any(patterns: &[String], path: &str) -> bool {
        patterns.iter().any(|p| glob(p, path))
    }

    /// Whether a rule (a path pattern) covers `path`; a check that `always` runs is not a rule.
    pub fn covers(&self, path: &str) -> bool {
        Self::matches_any(&self.full, path)
            || Self::matches_any(&self.nothing, path)
            || self.checks.values().any(|c| Self::matches_any(&c.paths, path))
    }

    /// The checks a change to `path` needs, from its path alone. A path nothing covers runs
    /// every check (in doubt, everything runs; a strict config refuses it first).
    pub fn needs(&self, path: &str) -> Vec<String> {
        if !self.covers(path) || Self::matches_any(&self.full, path) {
            return self.checks.keys().cloned().collect();
        }
        self.checks.iter().filter(|(_, c)| c.always || Self::matches_any(&c.paths, path)).map(|(name, _)| name.clone()).collect()
    }

    /// Whether a change to `path` can skip the Rust jobs a PR runs (lint, cross, test).
    pub fn not_rust(&self, path: &str) -> bool {
        !self.needs(path).iter().any(|c| c == "rust")
    }

    /// Whether a change to `path` reruns the e2e release-script tests on a pull request.
    pub fn release_tests(&self, path: &str) -> bool {
        self.needs(path).iter().any(|c| c == "release")
    }

    /// Whether a changed file's text holds one of the literals of a `contains` check. An
    /// unreadable or missing file may hold one: unknown never proves absence.
    fn contains_hit(root: &Path, path: &str, needles: &[String]) -> bool {
        if needles.is_empty() {
            return false;
        }
        let Ok(bytes) = std::fs::read(root.join(path)) else {
            return true;
        };
        let text = String::from_utf8_lossy(&bytes);
        needles.iter().any(|needle| !needle.is_empty() && text.contains(needle.as_str()))
    }

    /// The formal checks a change to `path` reruns: those its checks name (or its contents call
    /// for), then the Kani harness crate of a source file that belongs to one.
    pub fn formal(&self, root: &Path, path: &str) -> Vec<Formal> {
        let needs = self.needs(path);
        let mut out = Vec::new();
        if needs.iter().any(|c| c == "tla") {
            out.push(Formal::Tla);
        }
        let mut loom = needs.iter().any(|c| c == "loom");
        if !loom && let Some(check) = self.checks.get("loom") {
            loom = Self::contains_hit(root, path, &check.contains);
        }
        if loom {
            out.push(Formal::Loom);
        }
        let harnesses = kani_crates(root);
        let trigger_all = self.checks.values().any(|c| c.kani && Self::matches_any(&c.paths, path));
        if trigger_all {
            out.extend(harnesses.iter().cloned().map(Formal::Kani));
        }
        if let Some(name) = source_crate(path)
            && harnesses.iter().any(|c| c == name)
        {
            let kani = Formal::Kani(name.to_owned());
            if !out.contains(&kani) {
                out.push(kani);
            }
        }
        out
    }

    /// Classifies changed `paths` against the checkout at `root`. Empty paths are ignored.
    pub fn classify<'a>(&self, root: &Path, paths: impl IntoIterator<Item = &'a str>) -> Outcome {
        let mut out = Outcome::default();
        for path in paths.into_iter().filter(|p| !p.is_empty()) {
            let needs = self.needs(path);
            out.rust |= needs.iter().any(|c| c == "rust");
            out.release |= needs.iter().any(|c| c == "release");
            for f in self.formal(root, path) {
                match f {
                    Formal::Tla => out.tla = true,
                    Formal::Loom => out.loom = true,
                    Formal::Kani(name) => {
                        if !out.kani.contains(&name) {
                            out.kani.push(name);
                        }
                    }
                }
            }
        }
        out
    }
}

/// Classifies changed `paths` with the rules of the checkout at `root`.
pub fn classify<'a>(root: &Path, paths: impl IntoIterator<Item = &'a str>) -> Result<Outcome, String> {
    Ok(Rules::load(root)?.classify(root, paths))
}

/// The rules of this checkout, for tests.
#[cfg(test)]
pub(crate) fn checkout_rules() -> Rules {
    // Run time, not `env!`: see docs/development.md, "Baked paths".
    let dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    Rules::load(&Path::new(&dir).join("../..")).unwrap_or_else(|e| panic!("{e}"))
}

fn check_pattern(pattern: &str) -> Result<(), String> {
    if pattern.contains(['?', '[', ']', '\\', '{', '}', '#']) {
        return Err(format!("{CONFIG_TOML}: pattern `{pattern}` uses a wildcard erk-classify doesn't support (only `*` and `**`)"));
    }
    Ok(())
}

/// Whether `pattern` matches all of `path`: `*` matches any run of characters within one path
/// component, and a `**` component matches zero or more components (ci-verdict's globs).
pub fn glob(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    segments_match(&pattern, &path)
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.first() {
        None => path.is_empty(),
        Some(&"**") => segments_match(&pattern[1..], path) || (!path.is_empty() && segments_match(pattern, &path[1..])),
        Some(segment) => !path.is_empty() && segment_match(segment, path[0]) && segments_match(&pattern[1..], &path[1..]),
    }
}

fn segment_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if p.get(pi) == Some(&b'*') {
            star = Some((pi, ti));
            pi += 1;
        } else if p.get(pi) == Some(&t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// A formal check a path change reruns (docs/verification.md).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Formal {
    Tla,
    Loom,
    /// The Kani harnesses of this crate.
    Kani(String),
}

/// Whether `line` holds a `cfg(` whose rest names `word` as a whole word (grep `cfg\(.*\bword\b`).
fn cfg_names(line: &str, word: &str) -> bool {
    let Some(at) = line.find("cfg(") else { return false };
    let rest = &line[at + "cfg(".len()..];
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    rest.match_indices(word).any(|(i, _)| {
        let before = rest[..i].chars().next_back().is_none_or(|c| !is_word(c));
        let after = rest[i + word.len()..].chars().next().is_none_or(|c| !is_word(c));
        before && after
    })
}

fn file_has(path: &Path, word: &str) -> bool {
    std::fs::read(path).is_ok_and(|b| String::from_utf8_lossy(&b).lines().any(|l| cfg_names(l, word)))
}

/// Whether any file under `dir` (recursively) has a Kani `cfg`.
fn dir_has_kani(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    entries.flatten().any(|e| {
        let path = e.path();
        if path.is_dir() { dir_has_kani(&path) } else { file_has(&path, "kani") }
    })
}

/// Every crate with Kani harnesses (`crates/*` then `apps/*`, sorted): what a change to the tool
/// or its runner must re-check.
pub fn kani_crates(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for parent in ["crates", "apps"] {
        let Ok(entries) = std::fs::read_dir(root.join(parent)) else { continue };
        let mut names: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        for name in names {
            if dir_has_kani(&root.join(parent).join(&name).join("src")) {
                out.push(name);
            }
        }
    }
    out
}

/// The crate name of a path under `crates/<name>/src/` or `apps/<name>/src/`.
fn source_crate(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("crates/").or_else(|| path.strip_prefix("apps/"))?;
    let (name, after) = rest.split_once('/')?;
    (!name.is_empty() && after.starts_with("src/")).then_some(name)
}

/// What a set of changed paths needs, in the order and format `erk-classify classify` prints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub rust: bool,
    pub tla: bool,
    pub loom: bool,
    /// Crates whose Kani harnesses to run, in first-seen order.
    pub kani: Vec<String>,
    /// The e2e release-script tests.
    pub release: bool,
}

impl Outcome {
    /// Everything but Kani, which `kani` names.
    pub fn everything(kani: Vec<String>) -> Outcome {
        Outcome { rust: true, tla: true, loom: true, kani, release: true }
    }

    /// `rust=…`, `tla=…`, `loom=…`, `kani=…`, `release=…` lines.
    pub fn render(&self) -> String {
        format!("rust={}\ntla={}\nloom={}\nkani={}\nrelease={}\n", self.rust, self.tla, self.loom, self.kani.join(" "), self.release)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git;

    fn root() -> std::path::PathBuf {
        // Run time, not `env!`: see docs/development.md, "Baked paths".
        let dir = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
        Path::new(&dir).join("../..")
    }

    /// The rules of this checkout.
    fn rules() -> Rules {
        Rules::load(&root()).unwrap_or_else(|e| panic!("{e}"))
    }

    /// A checkout for the golden rows: the real `ci-verdict.toml`, and the files whose contents
    /// decide formal checks (loom), so the rows read no file of the real repository. Paths a row
    /// names that are not copied are made empty first: a missing file would count as maybe holding
    /// a `contains` needle.
    fn golden_root() -> erk_testkit::Scratch {
        let dir = erk_testkit::Scratch::new("classify-rows");
        for path in ["ci-verdict.toml", "crates/erk-core/src/quota.rs", "crates/erk-core/Cargo.toml", "Cargo.toml"] {
            let text = std::fs::read(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            let at = dir.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
            std::fs::write(at, text).expect("write");
        }
        // Cargo.lock is a path rule (loom by path), so its contents need not be real.
        let lock = dir.path().join("Cargo.lock");
        std::fs::write(lock, "").expect("write Cargo.lock");
        dir
    }

    /// The rows of the old changes.test.sh, with `scripts/ci/changes.sh` replaced by its
    /// replacement `scripts/ci/verdict.sh`. The empty-path row differs from ci-verdict's command
    /// (which runs everything on an empty list); the classifier keeps nothing-needed for it.
    #[test]
    fn the_rows_of_changes_test_sh() {
        let dir = golden_root();
        let root = dir.path();
        let check = |want: &str, paths: &[&str]| {
            for path in paths {
                let at = root.join(path);
                if !at.exists() {
                    std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
                    std::fs::write(at, "").expect("write");
                }
            }
            let got = classify(root, paths.iter().copied()).unwrap_or_else(|e| panic!("{e}")).render();
            let key = want.split_once('=').expect("key=value").0;
            let line = got.lines().find(|l| l.starts_with(&format!("{key}="))).expect("a line per key");
            assert_eq!(line, want, "{paths:?}");
        };
        check("rust=false", &["docs/diagram.svg"]);
        check("rust=true", &["docs/evals.md", "docs/verification/JobLease.md"]); // the eval reads every docs markdown file
        check("rust=false", &["CHANGELOG.md", "LICENSE-MIT"]);
        check("rust=true", &["CONTRIBUTING.md"]);
        check("rust=true", &["SECURITY.md"]); // the eval reads it as ordinary text
        check("rust=false", &[".github/workflows/audit.yml", ".github/workflows/new.yml"]);
        check("rust=true", &[".github/workflows/release.yml"]);
        check("rust=false", &["scripts/ci/vm.py", "scripts/ci/vm.test.sh", "ci/vm/provision.sh"]);
        check("rust=false", &["scripts/prepush.sh", ".githooks/pre-push", "Makefile", "repo-rules.toml"]);
        check("rust=true", &["scripts/ci/ci-setup.sh"]);
        check("rust=true", &["scripts/release/version.sh"]);
        check("rust=true", &["scripts/ci/vm.py", "crates/erk-core/src/lib.rs"]);
        check("rust=false", &[".github/ISSUE_TEMPLATE/bug.yml", ".github/pull_request_template.md"]);
        check("rust=false", &["fuzz/fuzz_targets/token_verify.rs", ".github/workflows/fuzz.yml"]); // strip:fuzz
        check("rust=true", &["fuzz/Cargo.toml"]); // strip:fuzz
        check("rust=false", &[".github/workflows/hosts.yml", "changelog.d/x.fixed.md"]);
        check("rust=false", &["_typos.toml", ".shellcheckrc"]);
        check("rust=false", &[".bazelrc", "bazel/crate.bzl", ".github/workflows/bazel.yml"]); // strip:bazel
        check("rust=false", &["scripts/template/init.py", "scripts/template/update.sh"]);
        check("rust=false", &["scripts/repo/labels.sh", ".github/labels.tsv", ".github/home-repository"]);
        check("rust=true", &["ci/tools.txt"]);
        check("rust=true", &["docs/benchmarks.md"]);
        check("rust=true", &["README.md"]);
        check("rust=true", &["AGENTS.md"]);
        check("rust=true", &["crates/erk-core/README.md"]);
        check("rust=true", &["Cargo.lock"]);
        check("rust=true", &["rust-toolchain.toml"]);
        check("rust=true", &[".cargo/config.toml"]);
        check("rust=true", &[".github/workflows/ci.yml"]);
        check("rust=true", &["scripts/ci/verdict.sh"]);
        check("rust=true", &["docs/ci.md", "crates/erk-core/src/lib.rs"]);
        check("rust=false", &[]);
        check("tla=true", &["docs/verification/JobLease.cfg"]);
        check("tla=true", &["scripts/verify.sh"]);
        check("tla=false", &["docs/ci.md", "crates/erk-core/src/kv.rs"]);
        check("loom=true", &["crates/erk-core/src/quota.rs"]);
        check("loom=true", &["Cargo.lock"]);
        check("loom=false", &["crates/erk-core/src/retry.rs", "docs/verification/JobLease.tla"]);
        check("loom=true", &["crates/erk-core/Cargo.toml"]);
        check("kani=", &[]);
        check("release=false", &["apps/erk/src/main.rs", "crates/erk-core/src/lib.rs"]);
        check("release=false", &["docs/ci.md", "README.md"]);
        check("release=true", &["scripts/release/notes.sh"]);
        check("release=true", &["apps/erk/src/main.rs", "scripts/release/set-version.sh"]);
        check("release=true", &[".github/workflows/release.yml"]);
        check("release=false", &["changelog.d/x.fixed.md"]);
        check("release=false", &["CHANGELOG.md"]);
        check("release=true", &["Cargo.toml"]);
        check("release=true", &["crates/erk-core/Cargo.toml"]);
        check("release=true", &["Cargo.lock"]);
        check("release=true", &["apps/erk/tests/e2e.rs"]);
        check("release=true", &["crates/erk-testkit/src/lib.rs"]);
        check("release=true", &[".github/workflows/ci.yml"]);
        check("release=true", &["scripts/leak-check.sh"]);
        check("release=true", &["scripts/ci/verdict.sh"]);
        check("release=true", &["ci/tools.txt"]);
        check("release=false", &[]);
    }

    #[test]
    fn cfg_names_matches_whole_words_after_cfg() {
        const CFG: &str = concat!("cf", "g(");
        assert!(cfg_names(&format!("#[{CFG}kani)]"), "kani"));
        assert!(cfg_names(&format!("#[{CFG}all(test, not(loom)))]"), "loom"));
        assert!(!cfg_names(&format!("#[{CFG}kanine)]"), "kani"));
        assert!(!cfg_names("kani::any(); // no cfg", "kani"));
        assert!(!cfg_names("loom cfg(test)", "loom"));
    }

    #[test]
    fn source_crate_is_the_crate_of_a_source_file() {
        assert_eq!(source_crate("crates/erk-core/src/lib.rs"), Some("erk-core"));
        assert_eq!(source_crate("apps/erk/src/cmd/x.rs"), Some("erk"));
        assert_eq!(source_crate("crates/erk-core/tests/x.rs"), None);
        assert_eq!(source_crate("tools/x/src/main.rs"), None);
    }

    #[test]
    fn glob_star_stops_at_slash_and_double_star_spans() {
        assert!(glob("docs/**", "docs/a/b.md"));
        assert!(glob("docs/**", "docs/a.md"));
        assert!(glob("docs/**/x.md", "docs/x.md"));
        assert!(glob("**/Cargo.toml", "a/b/Cargo.toml"));
        assert!(glob("**/Cargo.toml", "Cargo.toml"));
        assert!(glob("crates/*/Cargo.toml", "crates/x/Cargo.toml"));
        assert!(!glob("crates/*/Cargo.toml", "crates/x/y/Cargo.toml"));
        assert!(!glob("*.md", "a/b.md"));
        assert!(glob("LICENSE*", "LICENSE"));
        assert!(glob("Makefile", "Makefile"));
        assert!(!glob("Makefile", "Makefile.in"));
        assert!(!glob("*/Cargo.toml", "Cargo.toml"));
        assert!(!glob("docs/*", "docs"));
        assert!(!glob("*.rs", "a.rs.bak"));
        assert!(!glob("", "a"));
    }

    #[test]
    fn parse_reads_checks_contains_replay_and_strict() {
        let text = r#"
strict = true
workflow_readers = ["static"]

nothing = ["docs/**"]

[check.rust]
paths = ["**/*.rs", "Cargo.toml"]

[check.loom]
paths = ["Cargo.lock"]
contains = ["cfg(loom)"]

[check.kani]
kani = true
paths = ["scripts/verify.sh"]

[[replay]]
job = "ci/test"
copy = ["PBT_SEED"]
ignore = ["EVENT"]
"#;
        let rules = Rules::parse(text).unwrap_or_else(|e| panic!("{e}"));
        assert!(rules.strict());
        assert_eq!(rules.workflow_readers(), ["static"]);
        assert_eq!(rules.replay().len(), 1);
        assert_eq!(rules.replay()[0].job, "ci/test");
        assert_eq!(rules.replay()[0].copy, ["PBT_SEED"]);
        assert_eq!(rules.replay()[0].ignore, ["EVENT"]);
        assert_eq!(rules.needs("a.rs"), ["rust".to_owned()]);
        assert_eq!(rules.needs("docs/a.md"), [] as [String; 0]);
        assert_eq!(rules.needs("Cargo.lock"), ["loom".to_owned()]);
        assert!(!rules.not_rust("Cargo.toml"));
        assert!(rules.not_rust("docs/a.md"));
        // A path no rule covers runs everything; strict refuses it at the command.
        assert_eq!(rules.needs("uncovered.bin"), ["kani", "loom", "rust"]);
    }

    #[test]
    fn parse_refuses_unknown_checks_and_bad_shapes() {
        for bad in [
            "[check.mystery]\npaths = ['x']\n",
            "[check.rust]\n",
            "[check.rust]\nalways = true\npaths = ['x']\n",
            "[check.rust]\npaths = ['a?b']\n",
            "[check.rust]\npaths = ['a']\ncontains = ['']\n",
            "[check.rust]\npaths = ['a']\n[[replay]]\njob = ''\n",
            "[check.rust]\npaths = ['a']\n[[replay]]\njob = 'ci/test'\n[[replay]]\njob = 'ci/test'\n",
            "[check.rust]\npaths = ['a']\ncrates = ['erk-core']\n",
            "strict = 'yes'\n[check.rust]\npaths = ['a']\n",
        ] {
            assert!(Rules::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// Every check is known, every wildcard is one we match, and `strict` covers every tracked
    /// file (the config itself runs everything by ci-verdict's rule).
    #[test]
    fn config_is_strict_and_covers_every_tracked_path() {
        let root = root();
        let rules = rules();
        assert!(rules.strict());
        assert_eq!(rules.checks.keys().map(String::as_str).collect::<Vec<_>>(), CHECKS);
        for check in rules.checks.values() {
            for pattern in &check.paths {
                check_pattern(pattern).unwrap_or_else(|e| panic!("{e}"));
            }
        }
        for pattern in rules.full.iter().chain(&rules.nothing) {
            check_pattern(pattern).unwrap_or_else(|e| panic!("{e}"));
        }
        let mut tracked = git::tracked(&root).unwrap_or_else(|e| panic!("{e}"));
        for extra in [CONFIG_TOML, "scripts/ci/verdict.sh", "scripts/ci/verdict.test.sh"] {
            if !tracked.iter().any(|p| p == extra) {
                tracked.push(extra.to_owned());
            }
        }
        for path in tracked {
            // No existence check: `tracked` is what the index lists, and a stat of every file would
            // make this test read the whole checkout (the Reads trace). A file deleted in an
            // uncommitted change is still tracked at HEAD, where it had its rule.
            if path == CONFIG_TOML {
                assert_eq!(rules.needs(&path), CHECKS, "the config runs every check");
                continue;
            }
            assert!(rules.covers(&path), "{path} has no rule in {CONFIG_TOML}");
        }
        assert_eq!(rules.workflow_readers(), ["static", "test"]);
        let replay = rules.replay();
        assert_eq!(replay.iter().map(|r| r.job.as_str()).collect::<Vec<_>>(), ["ci/static", "ci/test"]);
        assert!(replay[0].copy.is_empty() && replay[0].ignore == ["EVENT", "TLA"]);
        assert_eq!(replay[1].copy, ["PBT_FAILURE_DIR", "PBT_SEED"]);
        assert_eq!(replay[1].ignore, ["EVENT", "RELEASE"]);
    }

    /// `contains` is a content trigger across paths: the loom tests' own files and a doc that
    /// holds a `cfg(loom)` example rerun loom; an ordinary source file does not.
    #[test]
    fn contains_triggers_loom_on_file_contents() {
        let root = root();
        let rules = rules();
        let formal = |path: &str| rules.formal(&root, path);
        assert!(formal("crates/erk-core/src/quota.rs").contains(&Formal::Loom));
        assert!(formal("crates/erk-core/Cargo.toml").contains(&Formal::Loom));
        assert!(!formal("crates/erk-core/src/retry.rs").contains(&Formal::Loom));
        assert!(formal("docs/verification.md").contains(&Formal::Loom), "a doc mentioning cfg(loom) reruns loom");
    }

    mod props {
        use super::super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// A set of changes needs the Rust jobs exactly when one of its paths does, in any order:
        /// the per-job input sets (`inputs`) rely on it.
        #[test]
        fn rust_of_a_set_is_any_of_its_paths() {
            let part = gens::constant_from(vec![
                "docs/",
                ".github/",
                "crates/x/",
                "",
                "README",
                ".md",
                "LICENSE",
                "a/",
                "changelog.d/",
                "scripts/template/",
            ]);
            let path = gens::vec(part, 0..=4).map(|parts: Vec<&str>| parts.concat());
            let rules = Rules::load(&super::root()).unwrap_or_else(|e| panic!("{e}"));
            property(gens::vec(path, 0..=5), |_cx, paths: Vec<String>| {
                let root = Path::new("/nonexistent");
                let all = rules.classify(root, paths.iter().map(String::as_str));
                let any = paths.iter().any(|p| !p.is_empty() && !rules.not_rust(p));
                prop_assert_eq!(all.rust, any);
                let reversed = rules.classify(root, paths.iter().rev().map(String::as_str));
                prop_assert_eq!(reversed.rust, all.rust);
            })
            .check();
        }
    }
}
