//! End-to-end: the built binary, the repository's scripts and its docs. One test binary for the
//! whole suite (each `tests/*.rs` file links its own binary, so they're kept together).
#![expect(clippy::disallowed_methods, reason = "end-to-end tests drive the built binary and the scripts as child processes")]

// docs/benchmarks.md is the one source of published numbers (AGENTS.md, "Benchmarks and public
// docs"): every measured row is dated, names a known machine and a command, and the README only
// quotes rows that exist.
fn repo_file(path: &str) -> String {
    let full = repo_root().join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

/// The checkout this test runs in, read at run time. A path baked in with `env!` names the
/// checkout that compiled the binary, which a reused or seeded worktree can leave stale
/// (docs/development.md, "Working in several worktrees").
fn repo_root() -> std::path::PathBuf {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    // Absolute: Bazel sets a path relative to the test's directory, and the release tests change it.
    std::path::absolute(&manifest).expect("an absolute manifest dir").join("../..")
}

fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && name != "node_modules" {
                rust_sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") && name != "build.rs" {
            out.push(path);
        }
    }
}

// strip:bazel begin
/// The Bazel build (docs/bazel.md) names every crate and the toolchain a second time.
#[test]
fn bazel_names_every_crate_and_the_pinned_toolchain() {
    let module = repo_file("MODULE.bazel");
    let root = repo_file("BUILD.bazel");
    let mut crates = vec!["apps/erk".to_string()];
    for entry in std::fs::read_dir(repo_root().join("crates")).expect("read crates/").flatten() {
        if entry.path().join("Cargo.toml").is_file() {
            crates.push(format!("crates/{}", entry.file_name().to_string_lossy()));
        }
    }
    for krate in crates {
        assert!(module.contains(&format!("\"//{krate}:Cargo.toml\"")), "MODULE.bazel: no manifest for {krate}");
        assert!(root.contains(&format!("\"//{krate}:repo_files\"")), "BUILD.bazel: no repo_files for {krate}");
    }
    let toolchain = repo_file("rust-toolchain.toml");
    let channel = toolchain.lines().find(|l| l.starts_with("channel")).and_then(|l| l.split('"').nth(1)).expect("a channel");
    assert!(module.contains(&format!("versions = [\"{channel}\"]")), "MODULE.bazel: toolchain isn't {channel}");
}
// strip:bazel end

/// Lines in `source` (at `depth` directories below its crate root) whose `include_str!` or
/// `include_bytes!` path climbs out of the crate. `cargo package` leaves such files out, so the
/// crate can't be published (README "Releases → crates.io").
fn includes_outside_crate(source: &str, depth: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    for (i, line) in source.lines().enumerate() {
        for mac in ["include_str!(", "include_bytes!("] {
            let Some(path) = line.split(mac).nth(1).and_then(|r| r.split('"').nth(1)) else { continue };
            let mut level = depth;
            for part in path.split('/') {
                match part {
                    ".." => {
                        let Some(up) = level.checked_sub(1) else {
                            hits.push(i + 1);
                            break;
                        };
                        level = up;
                    }
                    "" | "." => {}
                    _ => level += 1,
                }
            }
        }
    }
    hits
}

#[test]
fn no_crate_embeds_files_from_outside_its_directory() {
    let root = repo_root();
    let mut hits = Vec::new();
    let mut crates = 0;
    for group in ["apps", "crates"] {
        for entry in std::fs::read_dir(root.join(group)).expect("read crate dir").flatten() {
            let krate = entry.path();
            if !krate.join("Cargo.toml").is_file() {
                continue;
            }
            crates += 1;
            let mut files = Vec::new();
            rust_sources(&krate.join("src"), &mut files);
            for f in files {
                let depth = f.parent().and_then(|p| p.strip_prefix(&krate).ok()).map_or(0, |p| p.components().count());
                let src = std::fs::read_to_string(&f).unwrap_or_default();
                hits.extend(includes_outside_crate(&src, depth).into_iter().map(|n| format!("{}:{n}", f.display())));
            }
        }
    }
    assert!(crates > 5, "found only {crates} crates");
    assert!(hits.is_empty(), "embed files from inside the crate so it packages for crates.io: {hits:?}");
}

#[test]
fn include_outside_crate_is_found() {
    let src = "let a = include_str!(\"../sql/x.sql\");\nlet b = include_bytes!(concat!(\"../../../sql/\", $f));\n";
    assert_eq!(includes_outside_crate(src, 1), vec![2]);
    assert_eq!(includes_outside_crate(src, 0), vec![1, 2]);
    assert_eq!(includes_outside_crate("include_str!(concat!(\"../migrations/\", $file))", 1), Vec::<usize>::new());
}

fn cells(line: &str) -> Option<Vec<&str>> {
    let inner = line.trim().strip_prefix('|')?.strip_suffix('|')?;
    Some(inner.split('|').map(str::trim).collect())
}

fn is_row_id(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_uppercase()) && s.len() > 1 && c.all(|d| d.is_ascii_digit())
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn slug(heading: &str) -> String {
    heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

/// Row ids, the machine ids they may name, and the heading anchors of a benchmarks file.
fn benchmark_rows(doc: &str) -> (Vec<String>, Vec<String>) {
    let mut machines = Vec::new();
    let mut ids = Vec::new();
    let mut header: Option<Vec<String>> = None;
    for line in doc.lines() {
        let Some(row) = cells(line) else {
            header = None;
            continue;
        };
        let Some(h) = &header else {
            header = Some(row.iter().map(std::string::ToString::to_string).collect());
            continue;
        };
        if row.iter().all(|c| c.chars().all(|ch| ch == '-')) {
            continue;
        }
        if h[0] == "Id" {
            machines.push(row[0].to_string());
            continue;
        }
        assert_eq!(h[0], "Row", "unknown table: {line}");
        assert!(is_row_id(row[0]), "row id {:?}: {line}", row[0]);
        assert_eq!(row.len(), h.len(), "cell count: {line}");
        let col = |name: &str| row[h.iter().position(|c| c == name).unwrap_or_else(|| panic!("no {name} column: {line}"))];
        for name in ["Measure", "Value", "Runs (range)", "Command"] {
            if h.iter().any(|c| c == name) {
                assert!(!col(name).is_empty(), "{} has no {name}", row[0]);
            }
        }
        assert!(is_date(col("Date")), "{} date {:?}", row[0], col("Date"));
        assert!(machines.iter().any(|m| m == col("Machine")), "{} machine {:?} isn't in Machines", row[0], col("Machine"));
        assert!(!ids.contains(&row[0].to_string()), "duplicate row {}", row[0]);
        ids.push(row[0].to_string());
    }
    let anchors = doc.lines().filter_map(|l| l.strip_prefix("## ")).map(slug).collect();
    (ids, anchors)
}

/// Every `docs/benchmarks.md` link: the anchor must exist, and so must each row id in its text.
fn check_readme_links(readme: &str, ids: &[String], anchors: &[String]) -> usize {
    let mut links = 0;
    for (at, _) in readme.match_indices("](docs/benchmarks.md") {
        let text = &readme[readme[..at].rfind('[').expect("link text") + 1..at];
        let rest = &readme[at + "](docs/benchmarks.md".len()..];
        let target = &rest[..rest.find(')').expect("link end")];
        if let Some(anchor) = target.strip_prefix('#') {
            assert!(anchors.iter().any(|a| a == anchor), "README links #{anchor}, which docs/benchmarks.md lacks");
        }
        for id in text.split([',', ' ']).filter(|t| is_row_id(t)) {
            assert!(ids.iter().any(|r| r == id), "README cites row {id}, which docs/benchmarks.md lacks");
        }
        links += 1;
    }
    links
}

#[test]
fn benchmarks_doc_rows_are_complete_and_readme_quotes_only_its_rows() {
    let (ids, anchors) = benchmark_rows(&repo_file("docs/benchmarks.md"));
    let readme = repo_file("README.md");
    // erk's README quotes no number yet; any row it does link must resolve.
    check_readme_links(&readme, &ids, &anchors);
    // "~170 MB" is an estimate: published numbers are measured, and quoted from a row.
    assert!(!readme.contains('~'), "README has an approximate number; measure it into docs/benchmarks.md");
}

#[test]
#[should_panic(expected = "machine")]
fn benchmark_rows_need_a_known_machine() {
    benchmark_rows(
        "| Id | Machine |\n| --- | --- |\n| `a` | x |\n\n| Row | Measure | Value | Date | Machine | Command |\n| --- | --- | --- | --- | --- | --- |\n| B1 | m | 1 s | 2026-12-10 | `b` | c |\n",
    );
}

#[test]
#[should_panic(expected = "date")]
fn benchmark_rows_need_a_date() {
    benchmark_rows(
        "| Row | Measure | Value | Date | Machine | Command |\n| --- | --- | --- | --- | --- | --- |\n| B1 | m | 1 s | recently | `a` | c |\n",
    );
}

#[test]
#[should_panic(expected = "cites row B9")]
fn readme_cannot_cite_a_missing_row() {
    check_readme_links("fast ([B9](docs/benchmarks.md#build-loop))", &["B1".into()], &["build-loop".into()]);
}

#[test]
#[should_panic(expected = "#sizes")]
fn readme_cannot_link_a_missing_section() {
    check_readme_links("[S1](docs/benchmarks.md#sizes)", &["S1".into()], &["build-loop".into()]);
}

/// The name prefixes CI's `test` job skips on a pull request that changes none of the release
/// tests' inputs (`.github/workflows/ci.yml`, the `release` check in ci-verdict.toml).
const RELEASE_TEST_PREFIXES: &[&str] = &["first_publish_", "release_", "set_version_"];

/// What a release-script test calls: the helpers that run a script under scripts/release.
const RELEASE_HARNESS: &[&str] = &["release_script(", "script("];

/// The `#[test]` functions of `source` whose name a prefix matches but whose body calls no
/// release-script helper (directly or through a setup helper that wraps one).
fn release_named_tests_without_harness(source: &str) -> Vec<String> {
    // A setup helper counts when its own body reaches the harness (checked one level deep).
    let mut bodies: Vec<(String, bool, String)> = Vec::new();
    let (mut name, mut is_test, mut body, mut test_attr) = (None::<String>, false, String::new(), false);
    for line in source.lines() {
        if line == "#[test]" || line.starts_with("#[tokio::test") {
            test_attr = true;
        }
        if let Some(rest) = line.strip_prefix("fn ").or_else(|| line.strip_prefix("async fn ")) {
            name = rest.split('(').next().map(str::to_string);
            is_test = test_attr;
            test_attr = false;
            body.clear();
        }
        if name.is_some() {
            body.push_str(line);
            body.push('\n');
        }
        if line == "}"
            && let Some(n) = name.take()
        {
            bodies.push((n, is_test, std::mem::take(&mut body)));
        }
    }
    let uses_harness = |text: &str| RELEASE_HARNESS.iter().any(|h| text.contains(h));
    let wrappers: Vec<&str> = bodies.iter().filter(|(_, t, b)| !t && uses_harness(b)).map(|(n, _, _)| n.as_str()).collect();
    bodies
        .iter()
        .filter(|(n, t, _)| *t && RELEASE_TEST_PREFIXES.iter().any(|p| n.starts_with(p)))
        .filter(|(_, _, b)| !uses_harness(b) && !wrappers.iter().any(|w| b.contains(&format!("{w}("))))
        .map(|(n, _, _)| n.clone())
        .collect()
}

#[test]
fn only_release_script_tests_take_a_name_the_pull_request_filter_skips() {
    let stray = release_named_tests_without_harness(include_str!("e2e.rs"));
    assert!(
        stray.is_empty(),
        "{stray:?} take a release-script test name (skipped on a PR that changes none of their inputs) but run no script under scripts/release: rename them"
    );
    let ci = repo_file(".github/workflows/ci.yml");
    let filter = format!("test(/^({})/)", RELEASE_TEST_PREFIXES.join("|"));
    assert!(ci.contains(&filter), "ci.yml's release-test filter no longer matches RELEASE_TEST_PREFIXES ({filter})");
}

#[test]
fn a_test_named_like_a_release_test_without_the_harness_is_found() {
    let source = "#[test]\nfn release_wire_format_is_stable() {\n    assert!(true);\n}\n#[test]\nfn release_ok() {\n    release_script(a, b, c, d);\n}\n\
         #[tokio::test(flavor = \"multi_thread\")]\nasync fn release_drains_connections() {\n    assert!(true);\n}\n";
    assert_eq!(
        release_named_tests_without_harness(source),
        vec!["release_wire_format_is_stable".to_string(), "release_drains_connections".to_string()]
    );
}

// scripts/release's wrappers around release-plan (crates.io publishing and the changelog, README
// "Releases → crates.io"), run against throwaway repositories with a stand-in for release-plan:
// no network. What release-plan itself decides is tested in its own repository.
// CI's `test` job skips the tests named `first_publish_`, `release_` and `set_version_` on a pull
// request that changes none of their inputs (the `release` check in ci-verdict.toml): a
// release-script test takes one of those names, and no other test does.
/// A fresh directory for one test, removed when it drops, on a failed assertion too (erk-testkit).
fn scratch(name: &str) -> erk_testkit::Scratch {
    erk_testkit::Scratch::new(&format!("e2e-{name}"))
}

/// A source file name with quote and backslash characters where the platform allows them, so the
/// JSON summary's source escaping is exercised on Unix; Windows forbids both in a file name, and
/// its absolute path already carries backslashes.
fn json_source_path(dir: &std::path::Path, ext: &str) -> std::path::PathBuf {
    let name = if cfg!(windows) { format!("a b.{ext}") } else { format!("a\"b\\c.{ext}") };
    dir.join(name)
}

#[cfg(unix)]
fn write(path: &std::path::Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("path has a parent")).expect("create parent dir");
    std::fs::write(path, text).expect("write file");
}

#[cfg(unix)]
fn script(name: &str) -> std::path::PathBuf {
    repo_root().join("scripts/release").join(name)
}

/// A stand-in binary named `name` in `dir`, running `body`. Returns its path.
#[cfg(unix)]
fn stand_in(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    write(&path, body);
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).expect("chmod stand-in");
    path
}

/// Runs preflight.sh at `level` in `ws`, with a release-plan stand-in that lists three
/// publishable crates and prints `unpublished`, and a gh stand-in that answers 404 for the
/// environments in `missing` and 200 for the rest. Returns (success, stdout).
#[cfg(unix)]
fn preflight_sh(ws: &std::path::Path, level: &str, missing: &[&str], unpublished: &str) -> (bool, String) {
    let bin = ws.join("bin");
    let plan = stand_in(
        &bin,
        "release-plan",
        "#!/bin/sh\ncase \"$1 $2\" in\n  'publish list') printf 'ab 0.2.0\\nabc 0.2.0\\nbeta 0.2.0\\n' ;;\n  'publish unpublished') printf '%s' \"$FAKE_UNPUBLISHED\" ;;\n  *) echo \"release-plan stand-in: $*\" >&2; exit 2 ;;\nesac\n",
    );
    let mut gh = String::from("#!/bin/sh\ncase \"$2\" in\n");
    for env in missing {
        gh.push_str(&format!("  */environments/{env}) echo 'gh: Not Found (HTTP 404)' >&2; exit 1 ;;\n"));
    }
    gh.push_str("esac\nexit 0\n");
    stand_in(&bin, "gh", &gh);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let out = std::process::Command::new("bash")
        .arg(script("preflight.sh"))
        .arg(level)
        .current_dir(ws)
        .env("PATH", path)
        .env("RELEASE_PLAN", plan)
        .env("FAKE_UNPUBLISHED", unpublished)
        .env("GITHUB_REPOSITORY", "owner/repo")
        .output()
        .expect("run preflight.sh");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
#[cfg(unix)]
fn release_preflight_fails_on_unpublished_crates_and_warns_on_missing_environments() {
    let ws = scratch("preflight");

    let (ok, out) = preflight_sh(&ws, "error", &["crates-io"], "beta\n");
    assert!(!ok, "a release fails in its first job:\n{out}");
    assert!(out.contains("::error::crates never published: beta "), "{out}");
    assert!(out.contains("::warning::environment 'crates-io' is missing"), "a missing environment only warns: {out}");
    assert!(!out.contains("'release' is missing"), "{out}");

    let (ok, out) = preflight_sh(&ws, "warning", &["crates-io"], "beta\n");
    assert!(ok, "a dry run only warns:\n{out}");
    assert!(out.contains("::warning::crates never published: beta "), "{out}");

    let (ok, out) = preflight_sh(&ws, "error", &[], "");
    assert!(ok, "{out}");
    assert!(out.starts_with("release setup: ok (release crates-io;"), "{out}");

    let (ok, out) = preflight_sh(&ws, "Error", &[], "");
    assert!(!ok && out.is_empty(), "an unknown level is a usage error, not a silent pass: {out}");
}

#[test]
#[cfg(unix)]
fn first_publish_publishes_only_crates_the_index_has_never_seen() {
    let ws = scratch("first-publish");
    let calls = ws.join("calls");
    let cargo = stand_in(&ws, "cargo", &format!("#!/bin/sh\necho \"$*\" >> '{}'\n", calls.display()));
    let plan = stand_in(
        &ws,
        "release-plan",
        "#!/bin/sh\ncase \"$1 $2\" in\n  'publish unpublished') printf '%s' \"$FAKE_UNPUBLISHED\" ;;\n  'publish list') printf 'ab 0.2.0\\nabc 0.2.0\\nbeta 0.2.0\\n' ;;\nesac\n",
    );
    let run = |unpublished: &str| {
        let _ = std::fs::remove_file(&calls);
        let (code, out, err) = release_script(
            &ws,
            "first-publish.sh",
            &[],
            &[
                ("CARGO", cargo.to_str().expect("utf-8")),
                ("RELEASE_PLAN", plan.to_str().expect("utf-8")),
                ("GITHUB_REPOSITORY", "owner/repo"),
                ("FAKE_UNPUBLISHED", unpublished),
            ],
        );
        (code, out, err, std::fs::read_to_string(&calls).unwrap_or_default())
    };

    // `ab` and `abc` already have a release: only beta, which the index has never seen, goes up
    // with the personal token.
    let (code, out, err, calls) = run("beta\n");
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(calls, "publish --locked -p beta\n");
    assert!(out.contains("Never published (1): beta "), "{out}");
    assert!(out.contains("https://crates.io/crates/beta/settings/new-trusted-publisher"), "{out}");
    assert!(out.contains("Repository owner: owner   Repository name: repo"), "{out}");

    // Nothing new: no publish at all.
    let (code, out, err, calls) = run("");
    assert_eq!(code, Some(0), "{err}");
    assert!(calls.is_empty(), "{calls}");
    assert!(out.contains("Every publishable crate is already on crates.io."), "{out}");
}

#[test]
#[cfg(unix)]
fn set_version_rewrites_the_workspace_version_and_internal_pins() {
    let dir = scratch("set-version");
    write(&dir.join("Cargo.toml"), &repo_file("Cargo.toml"));
    let run = |v: &str| {
        std::process::Command::new("bash").arg(script("set-version.sh")).arg(v).current_dir(&dir).output().expect("run set-version.sh")
    };

    let out = run("1.2.3-rc.1");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let root = std::fs::read_to_string(dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(root.contains("[workspace.package]\nversion = \"1.2.3-rc.1\"\n"));
    let pins: Vec<&str> = root.lines().filter(|l| l.starts_with("erk-") && l.contains("path = ")).collect();
    assert!(pins.len() >= 2, "internal deps not found: {pins:?}");
    for pin in pins {
        assert!(pin.ends_with(", version = \"=1.2.3-rc.1\" }"), "pin not rewritten: {pin}");
    }

    assert_eq!(run("1.2").status.code(), Some(2), "a malformed version is refused");
}

// The release-PR flow (README "Releases"): release.sh and notes.sh,
// run against throwaway git repositories with a local bare origin and stand-ins for cargo, gh and
// release-plan.

/// Runs `git args` in `dir` with a fixed identity; panics on failure. Returns stdout.
#[cfg(unix)]
fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=erk-e2e",
            "-c",
            "user.email=erk-e2e@example.invalid",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Runs a release script in `dir` with `env`; returns (exit code, stdout, stderr).
#[cfg(unix)]
fn release_script(dir: &std::path::Path, name: &str, args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    let out = std::process::Command::new("bash")
        .arg(script(name))
        .args(args)
        .current_dir(dir)
        .envs(env.iter().copied())
        .env("GIT_AUTHOR_NAME", "erk-e2e")
        .env("GIT_AUTHOR_EMAIL", "erk-e2e@example.invalid")
        .env("GIT_COMMITTER_NAME", "erk-e2e")
        .env("GIT_COMMITTER_EMAIL", "erk-e2e@example.invalid")
        .output()
        .unwrap_or_else(|e| panic!("run {name}: {e}"));
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[cfg(unix)]
const CHANGELOG: &str = "# Changelog\n\n## [Unreleased]\n\n### Fixed\n\n- the thing\n\n## [0.1.0] - 2026-01-01\n\n- first\n";

/// A repository holding this checkout's Cargo.toml plus `changelog`, with
/// one commit on `main`.
#[cfg(unix)]
fn release_repo(name: &str, changelog: &str) -> erk_testkit::Scratch {
    let dir = scratch(name);
    write(&dir.join("Cargo.toml"), &repo_file("Cargo.toml"));
    write(&dir.join("CHANGELOG.md"), changelog);
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-qm", "init"]);
    dir
}

/// AGENTS.md is read on every agent turn, so its size is a cost on every turn: it keeps its
/// sections in order and within a byte budget (issue #36). Grow the rules by moving detail into
/// docs/, not by raising the budget.
#[test]
fn agents_md_keeps_its_sections_and_size_budget() {
    let agents = repo_file("AGENTS.md");
    let sections: Vec<&str> = agents.lines().filter_map(|l| l.strip_prefix("## ")).collect();
    assert_eq!(
        sections,
        [
            "Purpose",
            "Properties that must never break",
            "Next",
            "Working rules",
            "Layout",
            "Benchmarks and public docs",
            "CI",
            "Build & validate",
            "Unsafe boundaries",
            "Map",
        ],
        "AGENTS.md sections changed: update this list and docs/development.md together"
    );
    let map = agents.find("\n## Map\n").expect("a Map section");
    let (rules, map) = agents.split_at(map);
    // Measured with the template's names: a renamed copy's longer prefix (erk_core -> acme_core) isn't
    // growth, and the budget would otherwise depend on the name chosen in init.py.
    let (rules_len, map_len) = (len_as_template(rules), len_as_template(map));
    assert!(rules_len <= 10_500, "AGENTS.md rules are {rules_len} bytes (as the template), over the 10,500 budget");
    assert!(map_len <= 3_000, "AGENTS.md Map is {map_len} bytes (as the template), over the 3,000 budget: one line per crate");
    assert!(!agents.contains("Push directly to `main`"), "branch and PR, never push to main");
}

/// `text`'s length in bytes with the names init.py gave this copy (`.template.toml`'s `name` and
/// `bin`) counted as the template's `erk`; the plain length in the template itself.
fn len_as_template(text: &str) -> usize {
    let Ok(origin) = std::fs::read_to_string(repo_root().join(".template.toml")) else { return text.len() };
    let field = |key: &str| {
        origin.lines().find_map(|l| l.strip_prefix(&format!("{key} = \"")).and_then(|v| v.strip_suffix('"')).map(str::to_owned))
    };
    let (Some(name), Some(bin)) = (field("name"), field("bin")) else { return text.len() };
    let upper = name.to_uppercase();
    let prefixes = [format!("{name}-"), format!("{name}_"), format!("{upper}_")];
    let extra = |word: &str| word.len().saturating_sub(2);
    let growth: usize = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .map(|token| {
            if token == bin {
                extra(&bin)
            } else if prefixes.iter().any(|p| token.starts_with(p.as_str())) {
                extra(&name)
            } else {
                0
            }
        })
        .sum();
    text.len().saturating_sub(growth)
}

/// The rows of the README table under `heading`: each row's first cell.
fn readme_table_keys(heading: &str) -> Vec<String> {
    let readme = repo_file("README.md");
    let at = readme.find(&format!("\n{heading}\n")).unwrap_or_else(|| panic!("README has no {heading}"));
    let body = &readme[at + heading.len() + 2..];
    let body = &body[..body.find("\n#").unwrap_or(body.len())];
    body.lines()
        .filter(|l| l.starts_with("| `"))
        .map(|l| l.trim_start_matches("| ").split(" |").next().unwrap_or_default().to_owned())
        .collect()
}

/// README "Commands" names every `erk` subcommand and no other: a hand-kept table that mirrors the
/// code drifts unless something checks it (AGENTS.md, "Layout").
#[test]
fn readme_command_table_matches_the_cli() {
    // erk's README documents no commands yet (the template's are leftovers); check once it lists some.
    if !repo_file("README.md").contains("### Commands") {
        return;
    }
    let help = std::process::Command::new(env!("CARGO_BIN_EXE_erk")).arg("--help").output().expect("erk --help");
    let help = String::from_utf8_lossy(&help.stdout);
    let commands = help.split("Commands:\n").nth(1).expect("erk --help lists commands");
    let mut cli: Vec<&str> =
        commands.lines().take_while(|l| l.starts_with("  ")).filter_map(|l| l.split_whitespace().next()).filter(|c| *c != "help").collect();
    let mut readme: Vec<String> = readme_table_keys("### Commands")
        .iter()
        .flat_map(|cell| cell.split("`erk ").skip(1).map(|c| c.split([' ', '`']).next().unwrap_or_default().to_owned()).collect::<Vec<_>>())
        .collect();
    cli.sort_unstable();
    readme.sort();
    assert_eq!(readme, cli, "README \"### Commands\" and `erk --help` list different subcommands");
}

/// apps/erk/Cargo.toml's `cargo binstall` templates name the archive package-cli.sh builds and the
/// binary inside it; a template that drifts from the archive layout fails the check.
#[test]
#[cfg(unix)]
fn binstall_metadata_names_the_packaged_archive() {
    let dir = scratch("binstall");
    let target = "x86_64-unknown-linux-gnu";
    write(&dir.join(format!("target/{target}/dist/erk")), "rb");
    write(&dir.join("README.md"), "readme");
    write(&dir.join("LICENSE-MIT"), "license");
    write(&dir.join("LICENSE-APACHE"), "license");
    let (code, _, err) = release_script(&dir, "package-cli.sh", &["0.2.0", target], &[]);
    assert_eq!(code, Some(0), "{err}");

    let manifest = repo_root().join("apps/erk/Cargo.toml");
    let manifest = manifest.to_str().expect("utf-8 path");
    let env = [("MANIFEST", manifest), ("TARGETS", target)];
    let (code, out, err) = release_script(&dir, "check-binstall.sh", &["dist", "0.2.0"], &env);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(&format!("erk-0.2.0-{target}.tar.gz → erk-0.2.0-{target}/erk")), "{out}");

    // A `v` in the archive's directory (the tag has one, the archive doesn't) is caught.
    let drifted = dir.join("drifted.toml");
    write(&drifted, &repo_file("apps/erk/Cargo.toml").replace("bin-dir = \"erk-", "bin-dir = \"erk-v"));
    let env = [("MANIFEST", drifted.to_str().expect("utf-8 path")), ("TARGETS", target)];
    let (code, _, err) = release_script(&dir, "check-binstall.sh", &["dist", "0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains(&format!("bin-dir erk-v0.2.0-{target}/erk is not in")), "{err}");

    // A target with no archive in dist is caught too.
    let env = [("MANIFEST", manifest), ("TARGETS", "aarch64-apple-darwin")];
    let (code, _, err) = release_script(&dir, "check-binstall.sh", &["dist", "0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains("erk-0.2.0-aarch64-apple-darwin.tar.gz, which is not in dist"), "{err}");
}

/// The license is chosen once, in root Cargo.toml (`scripts/template/init.py --license` switches
/// it): every manifest that names one, the license files and every crate's links to them, the
/// README's License section, CONTRIBUTING, `deny.toml`'s allow list and the release metadata
/// (`license.sh`) must all say the same.
#[test]
#[cfg(unix)]
fn license_is_one_choice_everywhere() {
    let root = repo_root();
    let manifest_license =
        |text: &str| text.lines().find_map(|l| l.strip_prefix("license = \"").and_then(|l| l.strip_suffix('"')).map(str::to_owned));
    let spdx = manifest_license(&repo_file("Cargo.toml")).expect("root Cargo.toml sets license");
    let files: Vec<&str> = match spdx.as_str() {
        "MIT OR Apache-2.0" => vec!["LICENSE-MIT", "LICENSE-APACHE"],
        "MIT" => vec!["LICENSE-MIT"],
        "Apache-2.0" => vec!["LICENSE-APACHE"],
        "FSL-1.1-ALv2" => vec!["LICENSE-FSL.md"],
        other => panic!("license {other:?}: this test knows MIT, Apache-2.0, MIT OR Apache-2.0 and FSL-1.1-ALv2"),
    };

    let tracked = git(&root, &["ls-files"]);
    let mut crate_dirs = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    for path in tracked.lines() {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        if name == "Cargo.toml" {
            if let Some(own) = manifest_license(&repo_file(path)) {
                assert_eq!(own, spdx, "{path}: license differs from root Cargo.toml's");
            }
        } else if name.starts_with("LICENSE") {
            assert!(files.contains(&name), "{path}: {spdx} has no {name}; init.py --license removes it");
            crate_dirs.entry(dir).or_default().push(name);
        }
    }
    for (dir, mut have) in crate_dirs {
        have.sort_unstable();
        let mut want = files.clone();
        want.sort_unstable();
        assert_eq!(have, want, "{dir:?}: license files");
    }

    let readme = repo_file("README.md");
    let section = readme.split("\n## License\n").nth(1).expect("README has a License section");
    let section = section.split("\n## ").next().unwrap_or(section);
    for name in ["LICENSE-MIT", "LICENSE-APACHE", "LICENSE-FSL.md"] {
        let linked = section.contains(&format!("]({name})"));
        assert_eq!(linked, files.contains(&name), "README's License section and {name} for {spdx}");
    }
    let contributing = repo_file("CONTRIBUTING.md").replace('\n', " ");
    assert!(contributing.contains(&format!("licensed under {spdx}, as in")), "CONTRIBUTING.md names {spdx}");
    let deny = repo_file("deny.toml");
    // FSL-1.1-ALv2 is never an allowed dependency license: erk's own crates are private to cargo-deny.
    let allowed = if spdx == "FSL-1.1-ALv2" { vec![] } else { spdx.split(" OR ").collect() };
    for id in allowed {
        assert!(deny.contains(&format!("\"{id}\",")), "deny.toml's license allow list lacks {id}");
    }

    let (code, out, err) = release_script(&root, "license.sh", &[], &[]);
    assert_eq!((code, out.trim()), (Some(0), spdx.as_str()), "{err}");
}

/// A repo (`release_repo`) pushed to a local bare origin, and stand-ins for cargo, gh and
/// release-plan that record their arguments (gh also keeps the PR body; release-plan appends a
/// heading on `changelog cut`, fails it with `FAKE_CUT_FAIL`, and prints a section) in the
/// origin's directory as `calls`. Returns (repo, origin, env).
#[cfg(unix)]
fn release_pr_setup(name: &str, changelog: &str) -> (erk_testkit::Scratch, erk_testkit::Scratch, Vec<(String, String)>) {
    let dir = release_repo(name, changelog);
    let origin = scratch(&format!("{name}-origin"));
    git(&dir, &["init", "-q", "--bare", origin.to_str().expect("utf-8 path")]);
    git(&dir, &["remote", "add", "origin", origin.to_str().expect("utf-8 path")]);
    git(&dir, &["push", "-q", "origin", "HEAD:refs/heads/main"]);
    let calls = origin.join("calls");
    let mut env = vec![("RELEASE_DATE".to_owned(), "2026-12-11".to_owned())];
    let stand_ins = [
        ("cargo".to_owned(), format!("#!/bin/sh\necho \"cargo $*\" >> '{}'\n", calls.display())),
        (
            "gh".to_owned(),
            format!(
                "#!/bin/sh\necho \"gh $*\" >> '{0}'\nwhile [ $# -gt 0 ]; do [ \"$1\" = --body-file ] && cat \"$2\" >> '{0}'; shift; done\n",
                calls.display()
            ),
        ),
        (
            "release-plan".to_owned(),
            format!(
                "#!/bin/sh\necho \"release-plan $*\" >> '{0}'\ncase \"$1 $2\" in\n  'changelog cut')\n    if [ \"${{FAKE_CUT_FAIL:-0}}\" = 1 ]; then\n      echo \"release-plan: nothing under '## [Unreleased]' in CHANGELOG.md and no fragments in changelog.d/: add the user-visible changes first\" >&2\n      exit 1\n    fi\n    echo \"## [$3] - $4\" >> CHANGELOG.md ;;\n  'changelog section') printf '### Fixed\\n\\n- the thing\\n' ;;\nesac\n",
                calls.display()
            ),
        ),
    ];
    for (tool, body) in stand_ins {
        let fake = origin.join(&tool);
        write(&fake, &body);
        std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).expect("chmod fake");
        env.push((tool.to_uppercase().replace('-', "_"), fake.display().to_string()));
    }
    (dir, origin, env)
}

#[test]
#[cfg(unix)]
fn release_opens_a_pr_from_a_release_branch_and_never_tags() {
    let (dir, origin, env) = release_pr_setup("release-pr", CHANGELOG);
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    write(&dir.join("changelog.d/api.added.md"), "- a new API\n");
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-qm", "a change with a fragment"]);
    git(&dir, &["push", "-q", "origin", "HEAD:refs/heads/main"]);
    let (code, _, err) = release_script(&dir, "release.sh", &["0.2.0"], &env);
    assert_eq!(code, Some(0), "{err}");

    // The branch is on origin with the version and the pins moved; no tag anywhere.
    let branch = git(&origin, &["rev-parse", "refs/heads/release/v0.2.0"]);
    assert_eq!(git(&origin, &["log", "-1", "--format=%s", &branch]), "Release v0.2.0");
    let toml = git(&origin, &["show", &format!("{branch}:Cargo.toml")]);
    assert!(toml.contains("[workspace.package]\nversion = \"0.2.0\"\n") && toml.contains("version = \"=0.2.0\""));
    assert_eq!(git(&origin, &["tag", "-l"]), "", "the release workflow makes the tag, not release.sh");
    assert_eq!(git(&dir, &["tag", "-l"]), "");

    let calls = std::fs::read_to_string(origin.join("calls")).expect("read calls");
    assert!(calls.contains("cargo update --workspace --offline\n"), "{calls}");
    assert!(calls.contains("release-plan changelog cut 0.2.0 2026-12-11\n"), "{calls}");
    assert!(calls.contains("release-plan changelog section 0.2.0\n"), "{calls}");
    assert!(
        calls.contains("gh pr create --base main --head release/v0.2.0 --title Release v0.2.0 --body-file ")
            && calls.ends_with(
                "### Fixed\n\n- the thing\n\n---\n\nMerge once the Release workflow's dry run on this PR passes: merging publishes v0.2.0.\n"
            ),
        "the PR body is the changelog section and when to merge: {calls}"
    );

    // Again: the branch is already on origin.
    git(&dir, &["switch", "-q", "--detach", "origin/main"]);
    let (code, _, err) = release_script(&dir, "release.sh", &["0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains("already on origin"), "{err}");
}

#[test]
#[cfg(unix)]
fn release_refuses_a_dirty_tree_an_existing_tag_or_an_empty_changelog() {
    let (dir, _origin, env) = release_pr_setup("release-refuse", CHANGELOG);
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let pushed = |dir: &std::path::Path| git(dir, &["ls-remote", "--heads", "origin", "release/*"]);

    write(&dir.join("stray"), "x");
    let (code, _, err) = release_script(&dir, "release.sh", &["0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains("not clean"), "{err}");
    std::fs::remove_file(dir.join("stray")).expect("remove stray");

    // The tag only on origin (made by an earlier release) still counts.
    git(&dir, &["tag", "v0.2.0"]);
    git(&dir, &["push", "-q", "origin", "v0.2.0"]);
    git(&dir, &["tag", "-d", "v0.2.0"]);
    let (code, _, err) = release_script(&dir, "release.sh", &["0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains("v0.2.0 exists"), "{err}");

    let (code, _, _) = release_script(&dir, "release.sh", &["0.2"], &env);
    assert_eq!(code, Some(2), "a malformed version is refused");
    assert_eq!(pushed(&dir), "");

    // release-plan refuses a cut with nothing to release; release.sh stops there and pushes nothing.
    let (dir, _origin, mut env) =
        release_pr_setup("release-empty", "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n\n- first\n");
    env.push(("FAKE_CUT_FAIL".to_owned(), "1".to_owned()));
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let (code, _, err) = release_script(&dir, "release.sh", &["0.2.0"], &env);
    assert_eq!(code, Some(1));
    assert!(err.contains("nothing under"), "{err}");
    assert_eq!(pushed(&dir), "", "nothing is pushed for an empty release");
}

#[test]
#[cfg(unix)]
fn notes_cover_an_untagged_commit() {
    // The release job writes notes before the tag exists, from the commit.
    let dir = release_repo("notes", CHANGELOG);
    git(&dir, &["tag", "v0.1.0"]);
    write(&dir.join("CHANGELOG.md"), &CHANGELOG.replace("## [Unreleased]\n", "## [Unreleased]\n\n## [0.2.0] - 2026-12-11\n"));
    git(&dir, &["commit", "-qam", "fix the thing"]);
    let head = git(&dir, &["rev-parse", "HEAD"]);
    let plan = stand_in(&dir, "release-plan", "#!/bin/sh\nprintf '### Fixed\\n\\n- the thing\\n'\n");
    let plan = plan.to_str().expect("utf-8 path");
    let (code, out, err) = release_script(&dir, "notes.sh", &["v0.2.0", &head], &[("GITHUB_REPOSITORY", "o/r"), ("RELEASE_PLAN", plan)]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("### Fixed\n\n- the thing\n\n## Changes since v0.1.0\n\n- fix the thing ("), "{out}");
    assert!(out.contains("https://github.com/o/r/releases/download/v0.2.0/"));

    // A repo without a CHANGELOG.md asks for no section (release-plan's section exits 2 there).
    std::fs::remove_file(dir.join("CHANGELOG.md")).expect("remove CHANGELOG.md");
    let (code, out, err) = release_script(&dir, "notes.sh", &["v0.2.0", &head], &[("GITHUB_REPOSITORY", "o/r"), ("RELEASE_PLAN", plan)]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("## Changes since v0.1.0"), "{out}");
}

/// `scripts/leak-check.sh <cmd>` with its own temp dir, so the entries these checks plant never
/// reach the real one and other tests' scratch dirs never count.
#[cfg(target_os = "linux")]
fn leak_check(tmp: &std::path::Path, script: &str) -> (Option<i32>, String) {
    leak_check_in(tmp, tmp, script)
}

/// `leak_check` with `dirs` as the directory it searches and `tmp` as the command's `TMPDIR`.
#[cfg(target_os = "linux")]
fn leak_check_in(tmp: &std::path::Path, dirs: &std::path::Path, script: &str) -> (Option<i32>, String) {
    let out = std::process::Command::new(repo_root().join("scripts/leak-check.sh"))
        .args(["sh", "-c", script])
        .env("TMPDIR", tmp)
        .env("LEAK_CHECK_DIRS", dirs)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run leak-check.sh");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
#[cfg(target_os = "linux")]
fn leak_check_fails_a_run_that_leaves_a_dir_or_a_process() {
    let tmp = scratch("leak-check");
    let (code, err) = leak_check(&tmp, "mkdir \"$TMPDIR/erk-test-made-and-removed\"; rmdir \"$TMPDIR/erk-test-made-and-removed\"");
    assert_eq!(code, Some(0), "{err}");

    let (code, err) = leak_check(&tmp, "exit 7");
    assert_eq!(code, Some(7), "the command's own failure wins: {err}");

    let (code, err) = leak_check(&tmp, "mkdir \"$TMPDIR/erk-test-left-behind\" \"$TMPDIR/other\"");
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("erk-test-left-behind") && !err.contains("other"), "only `erk-test-` entries count: {err}");

    // A directory given as a symlink is searched too: macOS's /tmp is one (-> private/tmp).
    let real = tmp.join("real");
    let link = tmp.join("link");
    std::fs::create_dir(&real).expect("mkdir real");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let (code, err) = leak_check_in(&real, &link, "mkdir \"$TMPDIR/erk-test-behind-a-link\"");
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("erk-test-behind-a-link"), "{err}");

    // The bug behind #69: a shell stopped by pid orphans its child, which let go of the output,
    // so nextest's leak-timeout can't see it. The sweep lists the `sleep` and kills it.
    let (code, err) = leak_check(&tmp, "sleep 600 >/dev/null 2>&1 & exit 0");
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("sleep 600"), "{err}");
}

/// Runs the built `erk` with `args`, feeding `stdin`; returns (exit code, stdout, stderr).
/// A child that exits before reading stdin (an error exit, say) closes the pipe: that is not a
/// failure to write the test's input.
fn run_erk(args: &[&str], stdin: &[u8]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    run_erk_env(args, stdin, &[])
}

/// Like [`run_erk`], with `env` set for the child. The child still inherits the host environment
/// otherwise, but its state directory is always a fresh [`erk_testkit::Scratch`] so no test reads
/// or writes the developer's known-secret store; explicit `env` overrides apply after that.
fn run_erk_env(args: &[&str], stdin: &[u8], env: &[(&str, &str)]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    run_erk_env_removed(args, stdin, env, &[])
}

/// Like [`run_erk_env`], with `remove`d variables unset in the child after the scratch state
/// directory and explicit `env` overrides are applied. The classifier variables are cleared from
/// the inherited host environment first, so a developer's configuration cannot change a test;
/// explicit `env` entries set them again. The scratch stays alive until the child is waited on.
fn run_erk_env_removed(args: &[&str], stdin: &[u8], env: &[(&str, &str)], remove: &[&str]) -> (Option<i32>, Vec<u8>, Vec<u8>) {
    use std::io::Write as _;
    let state = erk_testkit::Scratch::new("e2e-state");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_erk"));
    command.args(args).env("XDG_DATA_HOME", state.path()).env("HOME", state.path());
    #[cfg(windows)]
    command.env("APPDATA", state.path());
    command.env_remove("ERK_CLASSIFIER_MODEL").env_remove("ERK_CLASSIFIER_PIN");
    command.envs(env.iter().copied());
    for name in remove {
        command.env_remove(name);
    }
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn erk");
    if let Err(err) = child.stdin.as_mut().expect("stdin").write_all(stdin)
        && err.kind() != std::io::ErrorKind::BrokenPipe
    {
        panic!("write stdin: {err}");
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("erk output");
    drop(state);
    (out.status.code(), out.stdout, out.stderr)
}

fn github_token() -> String {
    format!("ghp_{}", "aB3".repeat(12))
}

/// A runtime-built mixed-case alphanumeric token the default scanner flags as `high-entropy`.
/// Made at run time so the source holds no secret-shaped literal.
fn entropy_token(seed: u64) -> String {
    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for attempt in 0..1000u64 {
        let mut rng = seed.wrapping_add(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1);
        let mut candidate = String::with_capacity(32);
        for _ in 0..32usize {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let at = usize::try_from(rng.checked_rem(ALNUM.len() as u64).unwrap_or(0)).unwrap_or(0);
            candidate.push(char::from(ALNUM[at]));
        }
        let mixed = candidate.bytes().any(|b| b.is_ascii_digit())
            && candidate.bytes().any(|b| b.is_ascii_lowercase())
            && candidate.bytes().any(|b| b.is_ascii_uppercase());
        if !mixed {
            continue;
        }
        let text = format!("deploy with {candidate} today");
        if erk_scan::Scanner::default()
            .scan(text.as_bytes())
            .expect("scans")
            .report
            .findings()
            .iter()
            .any(|finding| finding.kind().name() == "high-entropy")
        {
            return candidate;
        }
    }
    panic!("no entropy-shaped fixture token found");
}

/// `bytes` with each placeholder's digest dropped: every process draws a fresh scanner key, so
/// two runs agree on everything but the digest.
fn without_placeholder_digests(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes.get(at..at + 5) == Some(b"[ERK:")
            && let Some(close) = bytes.get(at..).unwrap_or_default().iter().position(|&b| b == b']')
        {
            let inner = &bytes[at + 5..at + close];
            if let Some(colon) = inner.iter().position(|&b| b == b':') {
                let digest = &inner[colon + 1..];
                if digest.len() == 8 && digest.iter().all(u8::is_ascii_hexdigit) {
                    out.extend_from_slice(&bytes[at..at + 5 + colon]);
                    out.push(b']');
                    at += close + 1;
                    continue;
                }
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    out
}

#[test]
fn redact_stdin_replaces_a_secret_and_a_second_redact_is_a_no_op() {
    let secret = github_token();
    let input = format!("token {secret} end\n");
    let (code, out, err) = run_erk(&["redact"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("[ERK:github-pat:"), "placeholder: {text}");
    assert!(text.contains("token ") && text.contains(" end\n"), "context kept: {text}");
    assert!(!text.contains(&secret), "secret leaked: {text}");
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));

    let (code, again, _) = run_erk(&["redact"], &out);
    assert_eq!(code, Some(0));
    assert_eq!(again, out, "redacting redacted text changes nothing");
}

/// A Mailgun key (`key-` and 32 lowercase hex digits) fits in a placeholder's kind. erk did not
/// write `[ERK:key-…]`, so the key in it is redacted, with `--log` too, and a second redact changes
/// nothing.
#[test]
fn redact_a_key_inside_a_placeholder_erk_did_not_write() {
    let hex: String = (0..32).map(|i| char::from(b"0123456789abcdef"[(i * 7 + 3) % 16])).collect();
    let key = format!("key-{hex}");
    for args in [&["redact"][..], &["redact", "--log"][..]] {
        for shape in ["x [ERK:KEY] y\n", "x [ERK:KEY:0123abcd] y\n"] {
            let input = shape.replace("KEY", &key);
            let (code, out, err) = run_erk(args, input.as_bytes());
            assert_eq!(code, Some(1), "{args:?} {input:?}: stderr {}", String::from_utf8_lossy(&err));
            assert_no_secret_in_output(&out, &err, &key, "redact");
            let (code, again, _) = run_erk(args, &out);
            assert_eq!(code, Some(0), "{args:?}: {}", String::from_utf8_lossy(&out));
            assert_eq!(again, out, "{args:?}: redacting redacted text changes nothing");
        }
    }
}

#[test]
fn redact_is_binary_safe() {
    let secret = github_token();
    let mut input = vec![0xff, 0xfe, b' '];
    input.extend_from_slice(secret.as_bytes());
    input.extend_from_slice(b" \x00\xff\n");
    let (code, out, _) = run_erk(&["redact"], &input);
    assert_eq!(code, Some(1));
    assert!(out.starts_with(&[0xff, 0xfe, b' ']), "{out:?}");
    assert!(out.windows(b"[ERK:github-pat:".len()).any(|w| w == b"[ERK:github-pat:"), "{out:?}");
    assert!(out.ends_with(b" \x00\xff\n"), "{out:?}");
    assert!(!out.windows(secret.len()).any(|w| w == secret.as_bytes()), "secret leaked");
}

#[test]
#[cfg(unix)]
fn redact_a_clean_file_is_byte_for_byte_identical() {
    let dir = scratch("redact-clean");
    let path = dir.join("clean.txt");
    let input: &[u8] = b"nothing secret here\nsecond line\n";
    std::fs::write(&path, input).expect("write clean file");
    let (code, out, err) = run_erk(&["redact", path.to_str().expect("utf-8 path")], b"");
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, input);
}

#[test]
#[cfg(unix)]
fn scan_a_file_reports_kind_and_placeholder_never_the_secret() {
    let secret = github_token();
    let dir = scratch("scan-file");
    let path = dir.join("log.txt");
    // Secret starts on line 2 at byte column 7 ("token " is six bytes).
    std::fs::write(&path, format!("hello\ntoken {secret} end\n")).expect("write log");
    let (code, out, err) = run_erk(&["scan", path.to_str().expect("utf-8 path")], b"");
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains(&format!("{}:2:7 github-pat [ERK:github-pat:", path.display())), "scan line: {text}");
    assert!(!text.contains(&secret), "secret leaked: {text}");
}

#[test]
fn scan_clean_stdin_exits_zero_with_empty_output() {
    let (code, out, err) = run_erk(&["scan"], b"plain text, nothing to find\n");
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "clean scan prints nothing: {}", String::from_utf8_lossy(&out));
}

#[test]
fn json_output_on_both_commands_has_the_documented_shape() {
    let secret = github_token();
    let input = format!("k={secret}\n");
    let start = 2usize;
    let end = start + secret.len();
    for command in ["redact", "scan"] {
        let (code, out, _) = run_erk(&[command, "--json"], input.as_bytes());
        assert_eq!(code, Some(1), "{command} --json");
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("{\"version\":1,\"source\":null,"), "{command} json: {text}");
        assert!(text.contains("\"kind\":\"github-pat\""), "{command} json: {text}");
        assert!(text.contains("\"placeholder\":\"[ERK:github-pat:"), "{command} json: {text}");
        assert!(text.contains(&format!("\"start\":{start},\"end\":{end}")), "{command} json: {text}");
        assert!(text.contains("\"count\":1"), "{command} json: {text}");
        assert!(!text.contains(&secret), "{command} json leaked the secret: {text}");
    }
}

#[test]
#[cfg(unix)]
fn json_output_escapes_the_source_path() {
    let dir = scratch("scan-json-escape");
    let path = dir.join("a\"b\\c.txt");
    std::fs::write(&path, "clean\n").expect("write file");
    let (code, out, _) = run_erk(&["scan", "--json", path.to_str().expect("utf-8 path")], b"");
    assert_eq!(code, Some(0));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("a\\\"b\\\\c.txt"), "escaped source in: {text}");
    assert!(text.contains("\"count\":0"), "{text}");
}

fn matches_json_type(expected: &str, instance: &serde_json::Value) -> bool {
    match expected {
        "object" => instance.is_object(),
        "array" => instance.is_array(),
        "string" => instance.is_string(),
        "integer" => instance.is_i64() || instance.is_u64(),
        "number" => instance.is_number(),
        "boolean" => instance.is_boolean(),
        "null" => instance.is_null(),
        _ => false,
    }
}

/// The subset of JSON Schema that docs/report.schema.json uses: `$ref`, `oneOf`, `type`, `enum`,
/// `minimum`, `required`, `properties`, `additionalProperties: false` and `items`. A dependency-free
/// check that every CLI `--json` output validates against the documented schema.
fn validate_report_schema(
    schema: &serde_json::Value,
    instance: &serde_json::Value,
    root: &serde_json::Value,
    path: &str,
) -> Result<(), String> {
    if let Some(reference) = schema.get("$ref").and_then(serde_json::Value::as_str) {
        let name = reference.strip_prefix("#/$defs/").ok_or_else(|| format!("{path}: unsupported $ref {reference}"))?;
        let target = root.get("$defs").and_then(|defs| defs.get(name)).ok_or_else(|| format!("{path}: missing $def {name}"))?;
        return validate_report_schema(target, instance, root, path);
    }
    if let Some(branches) = schema.get("oneOf").and_then(serde_json::Value::as_array) {
        let matching = branches.iter().filter(|branch| validate_report_schema(branch, instance, root, path).is_ok()).count();
        if matching != 1 {
            return Err(format!("{path}: {instance} matches {matching} oneOf branches, expected 1"));
        }
        return Ok(());
    }
    if let Some(allowed) = schema.get("enum").and_then(serde_json::Value::as_array)
        && !allowed.contains(instance)
    {
        return Err(format!("{path}: {instance} is not one of {allowed:?}"));
    }
    if let Some(expected_type) = schema.get("type") {
        let types: Vec<&str> = match expected_type {
            serde_json::Value::String(name) => vec![name.as_str()],
            serde_json::Value::Array(names) => names.iter().filter_map(serde_json::Value::as_str).collect(),
            other => return Err(format!("{path}: unsupported type keyword {other}")),
        };
        if !types.iter().any(|name| matches_json_type(name, instance)) {
            return Err(format!("{path}: {instance} is not of type {types:?}"));
        }
    }
    if let Some(minimum) = schema.get("minimum").and_then(serde_json::Value::as_f64) {
        let Some(number) = instance.as_f64() else {
            return Err(format!("{path}: {instance} cannot be compared with minimum {minimum}"));
        };
        if number < minimum {
            return Err(format!("{path}: {number} is below minimum {minimum}"));
        }
    }
    if let Some(object) = instance.as_object() {
        if let Some(required) = schema.get("required").and_then(serde_json::Value::as_array) {
            for key in required.iter().filter_map(serde_json::Value::as_str) {
                if !object.contains_key(key) {
                    return Err(format!("{path}: missing required property {key:?}"));
                }
            }
        }
        let properties = schema.get("properties").and_then(serde_json::Value::as_object);
        let fail_extra = schema.get("additionalProperties") == Some(&serde_json::Value::Bool(false));
        for (key, value) in object {
            if let Some(property_schema) = properties.and_then(|props| props.get(key)) {
                validate_report_schema(property_schema, value, root, &format!("{path}.{key}"))?;
            } else if fail_extra {
                return Err(format!("{path}: unexpected property {key:?}"));
            }
        }
    }
    if let Some(items) = instance.as_array()
        && let Some(item_schema) = schema.get("items")
    {
        for (index, item) in items.iter().enumerate() {
            validate_report_schema(item_schema, item, root, &format!("{path}[{index}]"))?;
        }
    }
    Ok(())
}

fn report_schema() -> serde_json::Value {
    serde_json::from_str(&repo_file("docs/report.schema.json")).expect("docs/report.schema.json is valid JSON")
}

/// Asserts that `output` is one compact JSON summary starting with `"version":1` and validates it
/// against docs/report.schema.json, returning the parsed value.
fn assert_report_schema(output: &[u8], what: &str) -> serde_json::Value {
    let text = String::from_utf8_lossy(output);
    assert!(output.starts_with(b"{\"version\":1,"), "{what}: summary must start with version 1: {text}");
    let value: serde_json::Value = serde_json::from_slice(output).unwrap_or_else(|err| panic!("{what}: invalid JSON: {err}: {text}"));
    let schema = report_schema();
    if let Err(err) = validate_report_schema(&schema, &value, &schema, "$") {
        panic!("{what} does not validate against docs/report.schema.json: {err}: {text}");
    }
    // The shared reader takes every shape the CLI writes, and writes it back unchanged.
    let doc = erk_scan::ReportDoc::parse(output).unwrap_or_else(|err| panic!("{what}: ReportDoc cannot read it: {err}: {text}"));
    assert_eq!(doc.to_json().as_bytes(), output.strip_suffix(b"\n").unwrap_or(output), "{what}: ReportDoc round trip");
    value
}

#[test]
fn report_schema_validation_rejects_wrong_versions_and_unknown_fields() {
    let schema = report_schema();
    let mut report = serde_json::json!({"version": 1, "source": null, "findings": [], "count": 0});
    assert_eq!(validate_report_schema(&schema, &report, &schema, "$"), Ok(()));
    report["version"] = serde_json::json!(2);
    assert!(validate_report_schema(&schema, &report, &schema, "$").is_err(), "version 2 must not validate");
    report["version"] = serde_json::json!(1);
    report["extra"] = serde_json::json!(true);
    assert!(validate_report_schema(&schema, &report, &schema, "$").is_err(), "an extra top-level field must not validate");
    let malformed = serde_json::json!({
        "version": 1,
        "source": null,
        "findings": [{"kind": "known", "placeholder": "[ERK:known:0123abcd]"}],
        "count": 1,
    });
    assert!(validate_report_schema(&schema, &malformed, &schema, "$").is_err(), "a finding with no position shape must not validate");
    let bad_line = serde_json::json!({
        "version": 1,
        "source": null,
        "findings": [{"line": 0, "field": "x", "kind": "known", "placeholder": "[ERK:known:0123abcd]"}],
        "count": 1,
    });
    assert!(validate_report_schema(&schema, &bad_line, &schema, "$").is_err(), "a zero transcript line must not validate");
}

#[test]
fn whole_input_json_summaries_and_the_library_report_validate_against_the_schema() {
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--json"], b"clean text\n");
        assert_eq!(code, Some(0), "{command} clean json: {}", String::from_utf8_lossy(&err));
        let summary = assert_report_schema(&out, &format!("{command} clean whole json"));
        assert_eq!(summary["source"], serde_json::Value::Null);
        assert_eq!(summary["findings"], serde_json::json!([]));

        let secret = github_token();
        let input = format!("k={secret}\n");
        let (code, out, err) = run_erk(&[command, "--json"], input.as_bytes());
        assert_eq!(code, Some(1), "{command} found json: {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, "schema whole json");
        let summary = assert_report_schema(&out, &format!("{command} found whole json"));
        assert_eq!(summary["count"], 1);
        assert_eq!(summary["findings"][0]["kind"], "github-pat");
    }

    // A file source, a built-in finding and a known label all fit the whole-input variant.
    let dir = known_scratch("report-schema");
    let state = dir.to_str().expect("utf-8 path");
    let known_secret = known_phrase("rs");
    let label = r#"schema "label"\name"#;
    let env = [("ERK_E2E_KNOWN_SCHEMA", known_secret.as_str())];
    let (code, _, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_SCHEMA", "--label", label], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let input = format!("token {known_secret} end\n");
    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state, "--json"], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "known json: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &known_secret, "schema known json");
    let summary = assert_report_schema(&out, "known whole json");
    assert_eq!(summary["findings"][0]["kind"], "known");
    assert_eq!(summary["findings"][0]["label"], label);

    let path = dir.join("input.txt");
    let secret = github_token();
    let input = format!("token {secret}\n");
    std::fs::write(&path, &input).expect("write input");
    let path_str = path.to_str().expect("utf-8 path");
    let scan = erk_scan::Scanner::default().scan(input.as_bytes()).expect("library scan");
    let library = scan.report.to_json(Some(path_str));
    assert_report_schema(library.as_bytes(), "library report json");
    assert!(!library.contains(&secret), "library report JSON leaked the secret: {library}");
    let (code, out, err) = run_erk(&["scan", "--json", path_str], b"");
    assert_eq!(code, Some(1), "cli json: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        without_placeholder_digests(&out),
        without_placeholder_digests(format!("{library}\n").as_bytes()),
        "CLI and library JSON agree apart from the per-process digest"
    );
}

/// A 5,000-byte JSON key or file name in the input must not make erk write a report its own reader
/// refuses: the string is cut and marked, and the report says so.
#[test]
fn a_report_of_an_over_long_field_or_path_is_cut_marked_and_read_back() {
    let token = structured_token("sC8");
    let key = "k".repeat(5000);
    let transcript = format!("{{\"{key}\":\"{token}\"}}\n");
    let (code, out, err) = run_erk(&["scan", "--transcript", "--json"], transcript.as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    let doc = erk_scan::ReportDoc::parse(&out).expect("the CLI's own report is read");
    assert!(doc.truncated);
    let erk_scan::Position::Field { field, .. } = &doc.findings[0].position else { panic!("a transcript field") };
    assert!(field.len() <= erk_scan::MAX_TEXT_BYTES && field.ends_with(erk_scan::CUT_MARK), "{field}");
    assert!(!String::from_utf8_lossy(&out).contains(&token));

    let path = "d".repeat(5000);
    let diff = format!("--- a/{path}\n+++ b/{path}\n@@ -0,0 +1 @@\n+value {token}\n");
    let (code, out, err) = run_erk(&["scan", "--diff", "--json"], diff.as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    let doc = erk_scan::ReportDoc::parse(&out).expect("the CLI's own diff report is read");
    assert!(doc.truncated);
}

/// A secret in JSON held in a transcript string, escaped as a tool's result is, is found and its
/// string redacted whole; text escaped more than erk decodes fails closed, naming only the line
/// (#135).
#[test]
fn transcript_finds_a_secret_in_json_inside_a_string_and_fails_closed_when_too_deep() {
    let token = structured_token("aB4");
    let held = serde_json::to_string(&serde_json::json!({"stdout": format!("token {token}\n")})).expect("encode");
    let line = serde_json::to_string(&serde_json::json!({"toolUseResult": held.replace('a', "\\u0061")})).expect("encode");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript"], format!("{{\"ok\":1}}\n{line}\n").as_bytes());
        assert_eq!(code, Some(1), "{command}: {}", String::from_utf8_lossy(&err));
        let report = String::from_utf8_lossy(if command == "scan" { &out } else { &err }).into_owned();
        assert!(report.starts_with("-:2:toolUseResult github-pat [ERK:github-pat:"), "{command}: {report}");
        if command == "redact" {
            let lines: Vec<serde_json::Value> =
                out.split(|&b| b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).expect("JSON line")).collect();
            let redacted = lines[1]["toolUseResult"].as_str().expect("a string");
            assert!(redacted.starts_with("[ERK:github-pat:") && !redacted.contains("stdout"), "redacted whole: {redacted}");
        }
    }

    // One backslash escaped again and again, at 5 bytes a level.
    let too_deep = format!("\\{}n", "u005c".repeat(24));
    let input = format!("{{\"ok\":1}}\n{{\"text\":{}}}\n", serde_json::to_string(&too_deep).expect("encode"));
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript"], input.as_bytes());
        assert_eq!(code, Some(2), "{command}");
        assert!(out.is_empty(), "{command}: nothing on stdout");
        assert_eq!(
            String::from_utf8_lossy(&err),
            "erk: -: line 2: a string holds text escaped more than 24 times over, too deep to be scanned\n"
        );
    }
}

/// A line of JSON whose secrets only the names give away has the same hits in every mode, and none leaves
/// `redact`.
#[test]
fn a_secret_that_only_its_name_gives_away_is_found_in_every_mode() {
    let made_up = format!("Zq{}", "x7Lm".repeat(3));
    let [password, header] = ["password", "Authorization"];
    let line = serde_json::json!({"tool_input": {
        (password): made_up, (header): [format!("Bearer {made_up}")], "tokens": [made_up, "the"],
        "env": [{"name": "DB_PASSWORD", "value": made_up}], "token": 1234, "max_tokens": 4096,
    }})
    .to_string();
    let diff = format!("--- a/x.json\n+++ b/x.json\n@@ -0,0 +1 @@\n+{line}\n");
    let line = format!("{line}\n");
    for (mode, input) in [("-", &line), ("--log", &line), ("--diff", &diff), ("--transcript", &line)] {
        let (code, out, err) = run_erk(&["scan", mode], input.as_bytes());
        assert_eq!(code, Some(1), "{mode}: {}", String::from_utf8_lossy(&err));
        let report = String::from_utf8_lossy(&out).into_owned();
        let of = |kind: &str| report.lines().filter(|line| line.contains(&format!(" {kind} [ERK:{kind}:"))).count();
        assert_eq!((of("json-secret"), of("authorization-header"), report.lines().count()), (3, 1, 4), "{mode}: {report}");
        let (code, out, _) = run_erk(&["redact", mode], input.as_bytes());
        assert_eq!(code, Some(1), "{mode}");
        let redacted = String::from_utf8(out).expect("UTF-8");
        assert!(!redacted.contains(&made_up) && redacted.contains("DB_PASSWORD"), "{mode}: {redacted}");
        let json = redacted.lines().last().expect("a line").trim_start_matches('+');
        serde_json::from_str::<serde_json::Value>(json).expect("still JSON");
        let (code, again, _) = run_erk(&["redact", mode], redacted.as_bytes());
        assert_eq!((code, String::from_utf8_lossy(&again).into_owned()), (Some(0), redacted), "{mode}: twice");
    }
}

/// A path too long to scan is not in the report, not even in part: a secret in it could be cut. Its
/// finding is reported and redacted, and the JSON report says that it is not complete.
#[test]
fn a_path_too_long_to_scan_is_reported_as_unscanned_and_its_finding_is_redacted() {
    let token = structured_token("sC7");
    let long = format!("{}{token}", "k ".repeat(50_000));
    let transcript = format!("{{\"{long}\":\"value {token}\"}}\n");
    let diff = format!("--- a/{long}\n+++ b/{long}\n@@ -0,0 +1 @@\n+value {token}\n");
    for (mode, input, findings) in [("--transcript", &transcript, 2), ("--diff", &diff, 1)] {
        let (code, out, err) = run_erk(&["scan", mode], input.as_bytes());
        assert_eq!(code, Some(1), "{mode}: {}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text.lines().count(), findings, "{mode}: {text}");
        assert!(text.lines().all(|line| line.contains(":[erk:unscanned]") && line.contains("[ERK:")), "{mode}: {text}");
        let (code, out, _) = run_erk(&["scan", mode, "--json"], input.as_bytes());
        assert_eq!(code, Some(1), "{mode}");
        let doc = erk_scan::ReportDoc::parse(&out).expect("the CLI's own report is read");
        assert_eq!((doc.findings.len(), doc.truncated), (findings, true), "{mode}");
        assert!(!String::from_utf8_lossy(&out).contains("k k"), "{mode}: a part of the path");
        let (code, out, _) = run_erk(&["redact", mode], input.as_bytes());
        assert_eq!(code, Some(1), "{mode}");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("value [ERK:") && !text.contains(&format!("value {token}")), "{mode}");
    }
}

/// `a/` is taken off once: the directory is named `a`.
#[test]
fn a_diff_finding_in_a_directory_named_a_keeps_its_path() {
    let token = structured_token("sC6");
    let diff = format!("diff --git a/a/x b/a/x\n--- a/a/x\n+++ b/a/x\n@@ -1 +1 @@\n-old {token}\n+new {token}\n");
    let (code, out, err) = run_erk(&["scan", "--diff"], diff.as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.lines().filter(|line| line.starts_with("-:a/x:1:5 ")).count(), 2, "{text}");
}

/// A secret in a name (a diff path, a transcript key, a file name) is redacted in the report too.
#[test]
fn a_secret_in_a_name_is_not_in_the_report() {
    let token = structured_token("sC9");
    let diff = format!("--- a/{token}\n+++ b/{token}\n@@ -0,0 +1 @@\n+value {token}\n");
    let (code, out, err) = run_erk(&["scan", "--diff", "--json"], diff.as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains(&token) && !text.contains(&token[..8]), "diff path leaked: {text}");
    assert!(text.contains("[ERK:"), "{text}");
    erk_scan::ReportDoc::parse(&out).expect("reads");

    let transcript = format!("{{\"{token}\":\"{token}\"}}\n");
    let (code, out, err) = run_erk(&["scan", "--transcript", "--json"], transcript.as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    assert!(!String::from_utf8_lossy(&out).contains(&token[..8]), "transcript key leaked: {}", String::from_utf8_lossy(&out));

    let dir = erk_testkit::Scratch::new("e2e-name-leak");
    let path = dir.join(format!("{token}.txt"));
    std::fs::write(&path, format!("value {token}\n")).expect("write");
    let (code, out, err) = run_erk(&["scan", "--json", path.to_str().expect("utf-8")], b"");
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    assert!(!String::from_utf8_lossy(&out).contains(&token[..8]), "source leaked: {}", String::from_utf8_lossy(&out));
}

#[test]
fn transcript_and_structured_json_summaries_validate_against_the_schema() {
    let sample = transcript_sample();
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript", "--json"], sample.input.as_bytes());
        assert_eq!(code, Some(1), "{command} transcript json: {}", String::from_utf8_lossy(&err));
        let summary = assert_report_schema(&out, &format!("{command} transcript json"));
        assert_eq!(summary["count"], 4);
        let (code, out, err) = run_erk(&[command, "--transcript", "--json"], b"{\"ok\":true}\n");
        assert_eq!(code, Some(0), "{command} clean transcript json: {}", String::from_utf8_lossy(&err));
        let summary = assert_report_schema(&out, &format!("{command} clean transcript json"));
        assert_eq!(summary["count"], 0);
    }

    let token = structured_token("sC7");
    let log = format!("one\nvalue {token}\n");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--log", "--json"], log.as_bytes());
        assert_eq!(code, Some(1), "{command} log json: {}", String::from_utf8_lossy(&err));
        let summary = assert_report_schema(&out, &format!("{command} log json"));
        assert_eq!(summary["count"], 1);
        assert_eq!(summary["findings"][0]["path"], serde_json::Value::Null);
        let (code, out, err) = run_erk(&[command, "--log", "--json"], b"clean\n");
        assert_eq!(code, Some(0), "{command} clean log json: {}", String::from_utf8_lossy(&err));
        assert_report_schema(&out, &format!("{command} clean log json"));
    }

    let (diff, secrets) = sample_multi_file_diff();
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--diff", "--json"], diff.as_bytes());
        assert_eq!(code, Some(1), "{command} diff json: {}", String::from_utf8_lossy(&err));
        for secret in &secrets {
            assert_no_secret_in_output(&out, &err, secret, "schema diff json");
        }
        let summary = assert_report_schema(&out, &format!("{command} diff json"));
        assert_eq!(summary["count"], 6);
        assert!(summary["findings"][0]["path"].is_string());
        let clean = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n old\n";
        let (code, out, err) = run_erk(&[command, "--diff", "--json"], clean.as_bytes());
        assert_eq!(code, Some(0), "{command} clean diff json: {}", String::from_utf8_lossy(&err));
        assert_report_schema(&out, &format!("{command} clean diff json"));
    }
}

#[test]
#[cfg(unix)]
fn missing_file_exits_two_with_nothing_on_stdout() {
    let dir = scratch("missing-file");
    let missing = dir.join("does-not-exist.txt");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, missing.to_str().expect("utf-8 path")], b"ignored stdin");
        assert_eq!(code, Some(2), "{command} on a missing file");
        assert!(out.is_empty(), "{command} wrote to stdout on error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{command} said nothing on stderr");
    }
}

#[test]
fn dash_reads_stdin_identically_to_omitting_the_file() {
    let secret = github_token();
    let input = format!("token {secret}\n");
    for command in ["redact", "scan"] {
        for extra in [&[][..], &["--json"][..]] {
            let mut omitted: Vec<&str> = vec![command];
            omitted.extend(extra);
            let mut dashed: Vec<&str> = vec![command];
            dashed.extend(extra);
            dashed.push("-");
            let a = run_erk(&omitted, input.as_bytes());
            let b = run_erk(&dashed, input.as_bytes());
            assert_eq!(
                (a.0, without_placeholder_digests(&a.1), &a.2),
                (b.0, without_placeholder_digests(&b.1), &b.2),
                "{command} {extra:?}: '-' differs from omitted stdin (apart from the per-process digest)"
            );
        }
    }
}

#[test]
fn scan_and_redact_help_document_exit_codes_and_the_best_effort_limit() {
    for command in ["scan", "redact"] {
        let (code, out, _) = run_erk(&[command, "--help"], b"");
        assert_eq!(code, Some(0), "{command} --help");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("best effort, not a guarantee"), "{command} --help: {text}");
        assert!(text.contains('0') && text.contains('1') && text.contains('2'), "{command} --help exit codes: {text}");
    }
}

#[test]
fn state_dir_help_names_every_file_that_can_stop_a_scan() {
    for command in ["scan", "redact", "hook"] {
        let (code, out, _) = run_erk(&[command, "--help"], b"");
        assert_eq!(code, Some(0), "{command} --help");
        let text = String::from_utf8_lossy(&out);
        let state_dir = text.split("--state-dir <DIR>").nth(1).expect("--state-dir in the help");
        for file in ["`known.json`", "`harmless.json`", "`key`"] {
            assert!(state_dir.contains(file), "{command} --help doesn't name {file}: {text}");
        }
    }
}

#[test]
fn scan_redact_and_hook_descriptions_name_both_stores() {
    for command in ["scan", "redact", "hook"] {
        let (code, out, _) = run_erk(&[command, "--help"], b"");
        assert_eq!(code, Some(0), "{command} --help");
        let text = String::from_utf8_lossy(&out);
        // The description, before the options; its line breaks depend on the terminal.
        let description = text.split("Usage:").next().unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ");
        for part in ["enrolled known secrets", "strings marked as harmless", "either store is malformed"] {
            assert!(description.contains(part), "{command} --help doesn't say {part:?}: {text}");
        }
    }
}

/// A runtime-built value that looks nothing like a source literal, so `make eval` never sees it.
fn known_secret(tag: &str) -> String {
    format!("{}{}", tag.repeat(8), "q7Z".repeat(4))
}

/// Neither the full secret nor any 8-byte window of it appears in `haystack`.
fn assert_no_secret_in(haystack: &[u8], secret: &str, where_: &str) {
    let needle = secret.as_bytes();
    assert!(!haystack.windows(needle.len()).any(|w| w == needle), "{where_} contains the secret");
    for window in needle.windows(8) {
        assert!(!haystack.windows(8).any(|w| w == window), "{where_} contains an 8-byte window of the secret");
    }
}

fn assert_no_secret_in_output(out: &[u8], err: &[u8], secret: &str, context: &str) {
    let mut printed = out.to_vec();
    printed.extend_from_slice(err);
    assert_no_secret_in(&printed, secret, &format!("{context} output"));
}

fn assert_store_has_no_secret(dir: &std::path::Path, secret: &str, context: &str) {
    let store = std::fs::read(dir.join("known.json")).unwrap_or_else(|e| panic!("{context}: read known.json: {e}"));
    let key = std::fs::read(dir.join("key")).unwrap_or_else(|e| panic!("{context}: read key: {e}"));
    assert_no_secret_in(&store, secret, &format!("{context} store file"));
    assert_no_secret_in(&key, secret, &format!("{context} key file"));
}

/// A random-looking value made at run time, which `erk` flags as `high-entropy`.
fn random_looking(tag: &str) -> String {
    format!("Xk7{tag}Qw9Zt3Lm5Rv8Bn2Hj6")
}

#[test]
fn a_string_marked_as_harmless_is_not_flagged_again_by_any_command() {
    let dir = erk_testkit::Scratch::new("e2e-harmless");
    let state = dir.join("state");
    let state = state.to_str().expect("utf-8 path");
    let (marked, other) = (random_looking("aB3"), random_looking("cD4"));
    let file = dir.join("text.txt");
    std::fs::write(&file, format!("first\nbuild {marked} and {other}\n")).expect("write text");
    let file = file.to_str().expect("utf-8 path");
    let erk = |args: &[&str], stdin: &[u8]| {
        let (code, out, err) = run_erk_env(args, stdin, &[]);
        assert_no_secret_in_output(b"", &err, &marked, "stderr");
        (code, String::from_utf8(out).expect("utf-8"), String::from_utf8(err).expect("utf-8"))
    };

    // Reading makes no state, and a line with two findings needs a column.
    assert_eq!(erk(&["harmless", "--state-dir", state, "list"], b""), (Some(0), String::new(), String::new()));
    assert_eq!(erk(&["harmless", "--state-dir", state, "remove", "item-1"], b"").0, Some(1));
    assert!(!std::path::Path::new(state).exists());
    for at in [&["--at", "2"][..], &[]] {
        let (code, out, err) = erk(&[&["harmless", "--state-dir", state, "add", file], at].concat(), b"");
        assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
        assert!(err.contains("more than one"), "{err}");
    }
    let (code, _, err) = erk(&["harmless", "--state-dir", state, "add", file, "--at", "1"], b"");
    assert_eq!(code, Some(2), "{err}");
    assert!(!std::path::Path::new(state).exists());

    assert_eq!(erk(&["harmless", "--state-dir", state, "add", file, "--at", "2:7"], b"").1, "marked item-1\n");
    assert_eq!(erk(&["harmless", "list", "--state-dir", state], b"").1, "item-1\n");
    for name in ["harmless.json", "key"] {
        assert_no_secret_in(&std::fs::read(dir.join("state").join(name)).expect("read state"), &marked, name);
    }

    // Every way to scan heeds it, in other text too, and still finds the other string.
    let diff = format!("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-{marked}\n+see {marked}\n");
    let line = format!("{{\"a\":\"see {marked}\"}}\n");
    let hook = format!("{{\"hook_event_name\":\"PreToolUse\",\"tool_input\":{{\"command\":\"echo {marked}\"}}}}");
    for (args, text) in [
        (&["scan"][..], format!("elsewhere {marked}")),
        (&["scan", "--log"], format!("elsewhere {marked}")),
        (&["scan", "--diff"], diff.clone()),
        (&["scan", "--transcript"], line.clone()),
        (&["hook"], hook.clone()),
    ] {
        let run = |text: &str| erk(&[args, &["--state-dir", state]].concat(), text.as_bytes());
        assert_eq!(run(&text), (Some(0), String::new(), String::new()), "{args:?}");
        assert_ne!(run(&text.replace(&marked, &other)).1, "", "{args:?}");
    }
    let (code, out, _) = erk(&["redact", "--state-dir", state, file], b"");
    assert_eq!(code, Some(1));
    assert!(out.contains(&marked) && !out.contains(&other));

    // Removed, it is flagged again.
    assert_eq!(erk(&["harmless", "--state-dir", state, "remove", "item-1"], b"").1, "removed item-1\n");
    assert_eq!(erk(&["scan", "--state-dir", state], format!("elsewhere {marked}").as_bytes()).0, Some(1));
}

#[test]
fn only_what_the_entropy_detector_alone_finds_can_be_marked_as_harmless() {
    let dir = erk_testkit::Scratch::new("e2e-harmless-refused");
    let state = dir.to_str().expect("utf-8 path");
    let add = |text: &str, extra: &[&str]| {
        let (code, out, err) = run_erk_env(&[&["harmless", "--state-dir", state, "add"], extra].concat(), text.as_bytes(), &[]);
        (code, String::from_utf8(out).expect("utf-8"), String::from_utf8(err).expect("utf-8"))
    };
    let value = random_looking("eF5");

    // The value of a secret-like name.
    let (code, out, err) = add(&["pass", "word=", &value].concat(), &[]);
    assert_eq!((code, out.as_str()), (Some(2), ""));
    assert!(err.contains("only a `high-entropy` one"), "{err}");
    // Nothing flagged.
    assert_eq!(add("plain text", &[]).0, Some(2));
    // A known secret, which stays one: nothing is added.
    let (code, _, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_H"], b"", &[("ERK_E2E_H", &value)]);
    assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&err));
    let (code, out, err) = add(&format!("see {value} here"), &[]);
    assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("`known`"), "{err}");
    // Nor inside a longer finding, which has a kind of its own.
    let (code, out, err) = add(&["x7(!", &value, ",2@pL", ",9v#Zm4"].concat(), &[]);
    assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
    let (_, out, _) = run_erk_env(&["harmless", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(String::from_utf8_lossy(&out), "");

    // A value that a URL encodes is read differently on its own, and can be marked in its URL.
    let url = ["https://a.example/?q=", "Xk7kL8Qw9Z", "%2B", "tLm5Rv8Bn2H", "j6Pd4Ys1Gc0"].concat();
    assert_eq!(run_erk_env(&["scan", "--state-dir", state], url.as_bytes(), &[]).0, Some(1));
    assert_eq!(add(&url, &["--label", "query"]).1, "marked query\n");
    assert_eq!(run_erk_env(&["scan", "--state-dir", state], url.as_bytes(), &[]).0, Some(0));

    // A label is used once.
    let two = random_looking("gH6");
    assert_eq!(add(&two, &["--label", "build id"]).1, "marked build id\n");
    let (code, _, err) = add(&random_looking("iJ7"), &["--label", "build id"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("already exists"), "{err}");

    // Without its key the store matches nothing, so every command stops instead.
    std::fs::remove_file(dir.join("key")).expect("remove key");
    std::fs::remove_file(dir.join("known.json")).expect("remove known store");
    for args in [&["harmless", "list"][..], &["harmless", "add"], &["known", "list"], &["scan"], &["redact"]] {
        let (code, out, err) = run_erk_env(&[args, &["--state-dir", state]].concat(), two.as_bytes(), &[]);
        assert_eq!((code, out.len()), (Some(2), 0), "{args:?}");
        assert!(String::from_utf8_lossy(&err).contains("has no key file"), "{args:?}");
    }
    assert!(!dir.join("key").exists());
}

fn known_scratch(name: &str) -> erk_testkit::Scratch {
    erk_testkit::Scratch::new(&format!("e2e-known-{name}"))
}

#[test]
fn known_add_from_env_never_prints_or_stores_the_secret() {
    let dir = known_scratch("env");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_secret("aB3");
    let (code, out, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_SECRET_A"], b"", &[("ERK_E2E_SECRET_A", &secret)]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8_lossy(&out);
    assert!(stdout.contains("ERK_E2E_SECRET_A"), "added label: {stdout}");
    assert_no_secret_in_output(&out, &err, &secret, "add --from-env");
    assert_store_has_no_secret(&dir, &secret, "add --from-env");

    // The option works after the subcommand too, and `list` prints only labels, sorted.
    let (code, out, err) = run_erk_env(&["known", "list", "--state-dir", state], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(String::from_utf8_lossy(&out), "ERK_E2E_SECRET_A\n");
    assert_no_secret_in_output(&out, &err, &secret, "list");

    // `--label` overrides the variable name for a single variable.
    let other = known_secret("cD4");
    let (code, out, err) = run_erk_env(
        &["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_SECRET_B", "--label", "custom-label"],
        b"",
        &[("ERK_E2E_SECRET_B", &other)],
    );
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &other, "add --from-env --label");
    assert_store_has_no_secret(&dir, &other, "add --from-env --label");
    let (code, out, _) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0));
    assert_eq!(String::from_utf8_lossy(&out), "ERK_E2E_SECRET_A\ncustom-label\n");
    assert_no_secret_in_output(&out, b"", &secret, "list after second add");
    assert_no_secret_in_output(&out, b"", &other, "list after second add");
}

#[test]
fn known_add_from_file_parses_dotenv_and_never_leaks_values() {
    let dir = known_scratch("file");
    let state = dir.to_str().expect("utf-8 path");
    let env_file = dir.join("sample.env");
    let first = known_secret("aB3");
    let second = known_secret("cD4");
    let third = known_secret("eF5");
    let short = format!("{}{}", "ab".repeat(4), "cd");
    let content =
        format!("# a comment\n\n  # indented comment\nexport FIRST={first}\nSECOND = \"{second}\" \nTHIRD='{third}'\nSHORT={short}\n");
    std::fs::write(&env_file, &content).expect("write .env file");
    let env_path = env_file.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", env_path], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let stdout = String::from_utf8_lossy(&out);
    let stderr = String::from_utf8_lossy(&err);
    for label in ["FIRST", "SECOND", "THIRD"] {
        assert!(stdout.contains(label), "added {label}: {stdout}");
    }
    assert!(!stdout.contains("SHORT"), "short entry was not added: {stdout}");
    assert!(stderr.contains("skipped 1 value shorter than 16 bytes"), "stderr: {stderr}");
    for secret in [&first, &second, &third, &short] {
        assert_no_secret_in_output(&out, &err, secret, "add --from-file");
    }
    for secret in [&first, &second, &third] {
        assert_store_has_no_secret(&dir, secret, "add --from-file");
    }

    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(String::from_utf8_lossy(&out), "FIRST\nSECOND\nTHIRD\n");
    for secret in [&first, &second, &third, &short] {
        assert_no_secret_in_output(&out, &err, secret, "list after from-file");
    }

    // Adding the same file again fails on the first existing label, without a secret or output.
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", env_path], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains("FIRST"), "stderr: {}", String::from_utf8_lossy(&err));
    for secret in [&first, &second, &third, &short] {
        assert_no_secret_in_output(&out, &err, secret, "duplicate existing label");
    }
}

#[test]
fn known_add_from_file_skips_long_and_short_values_and_counts_them() {
    let dir = known_scratch("file-lengths");
    let state = dir.to_str().expect("utf-8 path");
    let env_file = dir.join("lengths.env");
    let exact = format!("{}{}x", "aB3".repeat(4), "q7Z");
    assert_eq!(exact.len(), 16);
    let short = format!("{}{}", "aB3".repeat(4), "q7Z");
    assert_eq!(short.len(), 15);
    let long = "Q".repeat(4097);
    std::fs::write(&env_file, format!("SHORT={short}\nLONG={long}\nEXACT16={exact}\n")).expect("write .env");
    let env_path = env_file.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", env_path], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let stderr = String::from_utf8_lossy(&err);
    assert!(stderr.contains("skipped 1 value shorter than 16 bytes"), "stderr: {stderr}");
    assert!(stderr.contains("skipped 1 value longer than 4096 bytes"), "stderr: {stderr}");
    assert!(String::from_utf8_lossy(&out).contains("EXACT16"));
    assert_no_secret_in_output(&out, &err, &exact, "length boundary");
    assert_no_secret_in_output(&out, &err, &short, "short skip");
    assert_store_has_no_secret(&dir, &exact, "length boundary");
    assert_no_secret_in(&std::fs::read(dir.join("known.json")).expect("read store"), &short, "store file has short value");
}

/// Writes a dotenv file of `count` made-up values, their keys starting with `prefix`.
fn write_values(path: &std::path::Path, prefix: &str, count: usize) {
    let lines: String = (0..count).map(|i| format!("{prefix}{i}={}{i}\n", known_secret("aB3"))).collect();
    std::fs::write(path, lines).expect("write values");
}

/// A file size limit of one block stops the save halfway: by a signal, or, where that is ignored, by
/// an error as a full disk gives. Both leave the store as it was, and the next run works.
#[cfg(unix)]
#[test]
fn issue_137_a_save_that_stops_halfway_leaves_the_old_store() {
    let dir = known_scratch("halfway");
    let state = dir.join("state");
    let state_arg = state.to_str().expect("utf-8 path");
    let (one, many) = (dir.join("one.env"), dir.join("many.env"));
    write_values(&one, "OLD", 1);
    write_values(&many, "NEW", 100);
    let add = |file: &std::path::Path| {
        let (code, _, err) =
            run_erk_env(&["known", "--state-dir", state_arg, "add", "--from-file", file.to_str().expect("utf-8 path")], b"", &[]);
        assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    };
    add(&one);
    let before = std::fs::read(state.join("known.json")).expect("read store");
    let files = || std::fs::read_dir(&state).expect("read the state directory").count();
    let whole = files();
    // An error first: it leaves no half-written file behind, as a killed run may.
    for (setup, code) in [("trap '' XFSZ; ulimit -f 1", Some(2)), ("ulimit -f 1", None)] {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &format!("{setup}; exec \"$@\""), "sh", env!("CARGO_BIN_EXE_erk"), "known", "--state-dir", state_arg])
            .args(["add", "--from-file"])
            .arg(&many)
            // Under `make coverage` erk writes a profile too: one that the limit cuts can't be merged.
            .env("LLVM_PROFILE_FILE", "/dev/null")
            .output()
            .expect("run sh");
        assert_eq!(out.status.code(), code, "{setup}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty(), "{setup}");
        assert_eq!(std::fs::read(state.join("known.json")).expect("read store"), before, "{setup}");
        assert!(code.is_none() || files() == whole, "{setup}: a file was left behind");
    }
    add(&many);
    let (_, out, _) = run_erk_env(&["known", "--state-dir", state_arg, "list"], b"", &[]);
    assert_eq!(out.split_inclusive(|&b| b == b'\n').count(), 101);
}

/// Runs that start together on a store that doesn't exist yet: they agree on one key, and each one's
/// values are kept.
#[test]
fn issue_137_runs_at_the_same_time_lose_nothing() {
    let dir = known_scratch("together");
    let state = dir.join("state");
    let state_arg = state.to_str().expect("utf-8 path");
    std::thread::scope(|scope| {
        for run in 0..6 {
            let file = dir.join(format!("{run}.env"));
            write_values(&file, &format!("R{run}_"), 20);
            scope.spawn(move || {
                let file = file.to_str().expect("utf-8 path");
                let (code, _, err) = run_erk_env(&["known", "--state-dir", state_arg, "add", "--from-file", file], b"", &[]);
                assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
            });
        }
    });
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state_arg, "list"], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out.split_inclusive(|&b| b == b'\n').count(), 120);
}

#[test]
fn known_from_file_label_override_and_error_cases() {
    let dir = known_scratch("file-errors");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_secret("aB3");
    let single = dir.join("single.env");
    std::fs::write(&single, format!("ONLY={secret}\n")).expect("write single.env");
    let single_path = single.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", single_path, "--label", "solo"], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "label override");
    let (_, out, _) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(String::from_utf8_lossy(&out), "solo\n");

    // --label with more than one entry is a usage error and names no value.
    let other = known_secret("cD4");
    let two = dir.join("two.env");
    std::fs::write(&two, format!("ONE={secret}\nTWO={other}\n")).expect("write two.env");
    let two_path = two.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", two_path, "--label", "x"], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    assert_no_secret_in_output(&out, &err, &secret, "--label multiple entries");
    assert_no_secret_in_output(&out, &err, &other, "--label multiple entries");

    // Malformed line: the error has the line number and nothing from the line.
    let bad = dir.join("bad.env");
    std::fs::write(&bad, format!("GOOD={secret}\nnot a pair\n")).expect("write bad.env");
    let bad_path = bad.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", bad_path], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    let stderr = String::from_utf8_lossy(&err);
    assert!(stderr.contains("line 2"), "line number: {stderr}");
    assert!(!stderr.contains("not a pair"), "line content leaked: {stderr}");
    assert_no_secret_in_output(&out, &err, &secret, "malformed line");

    // Duplicate key in the file names only the label, never a value.
    let dup = dir.join("dup.env");
    std::fs::write(&dup, format!("DUP={secret}\nDUP={other}\n")).expect("write dup.env");
    let dup_path = dup.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", dup_path], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains("DUP"), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "duplicate key");
    assert_no_secret_in_output(&out, &err, &other, "duplicate key");

    // Missing file: exit 2 with the path only.
    let missing = dir.join("missing.env");
    let missing_path = missing.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", missing_path], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains("missing.env"), "stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn known_list_remove_and_absent_exit_codes() {
    let dir = known_scratch("remove");
    let state = dir.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0), "empty list exits 0: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "empty list prints nothing: {}", String::from_utf8_lossy(&out));

    let first = known_secret("aB3");
    let second = known_secret("cD4");
    let env_file = dir.join("two.env");
    std::fs::write(&env_file, format!("ZETA={first}\nALPHA={second}\n")).expect("write .env");
    let env_path = env_file.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-file", env_path], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &first, "add two");
    assert_no_secret_in_output(&out, &err, &second, "add two");

    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0));
    assert_eq!(String::from_utf8_lossy(&out), "ALPHA\nZETA\n");
    assert_no_secret_in_output(&out, &err, &first, "list sorted");
    assert_no_secret_in_output(&out, &err, &second, "list sorted");

    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "remove", "ALPHA"], b"", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &second, "remove present");
    let (code, out, _) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0));
    assert_eq!(String::from_utf8_lossy(&out), "ZETA\n");

    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "remove", "ALPHA"], b"", &[]);
    assert_eq!(code, Some(1), "removing an absent label is exit 1");
    assert!(out.is_empty(), "stdout on absent: {}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains("ALPHA"), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &second, "remove absent");

    let (code, _, _) = run_erk_env(&["known", "--state-dir", state, "remove", "ZETA"], b"", &[]);
    assert_eq!(code, Some(0));
    let (code, out, _) = run_erk_env(&["known", "--state-dir", state, "list"], b"", &[]);
    assert_eq!(code, Some(0));
    assert!(out.is_empty(), "list after removing all: {}", String::from_utf8_lossy(&out));
}

#[test]
fn known_duplicate_missing_env_and_usage_errors_exit_two_without_secrets() {
    let dir = known_scratch("errors");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_secret("aB3");
    let secret2 = known_secret("cD4");
    let env = [("ERK_E2E_DUP", secret.as_str())];
    let (code, _, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_DUP"], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));

    let env2 = [("ERK_E2E_DUP", secret2.as_str())];
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_DUP"], b"", &env2);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    let stderr = String::from_utf8_lossy(&err);
    assert!(stderr.contains("ERK_E2E_DUP"), "names the label: {stderr}");
    assert_no_secret_in_output(&out, &err, &secret2, "duplicate add");
    assert_store_has_no_secret(&dir, &secret2, "duplicate add");

    let missing = "ERK_E2E_UNSET_VAR_11_XZ";
    let (code, out, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", missing], b"", &[]);
    assert_eq!(code, Some(2));
    assert!(out.is_empty(), "stdout on error: {}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains(missing), "stderr: {}", String::from_utf8_lossy(&err));

    for args in [
        &["known", "--state-dir", state, "--figure"][..],
        &["known", "--state-dir", state, "add"][..],
        &["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_DUP", "ERK_E2E_OTHER", "--label", "one"][..],
    ] {
        let (code, out, err) = run_erk_env(args, b"", &[]);
        assert_eq!(code, Some(2), "{args:?} stderr: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{args:?} stdout on usage error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{args:?} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "usage error");
    }
}

#[test]
fn known_help_mentions_the_best_effort_limit() {
    let (code, out, _) = run_erk(&["known", "--help"], b"");
    assert_eq!(code, Some(0));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("best effort, not a guarantee"), "known --help: {text}");
    assert!(text.contains("add") && text.contains("list") && text.contains("remove"), "known --help: {text}");
}

/// A runtime-built low-entropy phrase no format, context or entropy detector finds: only a known
/// matcher does. Never a secret literal, so `make eval` sees nothing secret-shaped in the source.
fn known_phrase(tag: &str) -> String {
    format!("{} phrase {} for matching", tag.repeat(3), tag.repeat(2))
}

#[test]
fn redact_matches_a_known_secret_from_the_store_and_is_idempotent() {
    let dir = known_scratch("redact");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("ab");
    let env = [("ERK_E2E_KNOWN_REDACT", secret.as_str())];
    let (code, out, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_REDACT", "--label", "my-label"], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "known add");

    let input = format!("before {secret} after\n");
    let (code, out, err) = run_erk_env(&["redact", "--state-dir", state], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("before [ERK:known:"), "redacted: {text}");
    assert!(text.ends_with(" after\n"), "context kept: {text}");
    assert!(text.ends_with("]\n") || text.contains("] after\n"), "placeholder closed: {text}");
    assert!(!text.contains("my-label"), "the label stays out of the redacted text: {text}");
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "redact known");

    let path = dir.join("input.txt");
    std::fs::write(&path, &input).expect("write input");
    let path_str = path.to_str().expect("utf-8 path");
    let (code, from_file, err) = run_erk_env(&["redact", "--state-dir", state, path_str], b"", &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(without_placeholder_digests(&from_file), without_placeholder_digests(&out), "file and stdin agree apart from the digest");
    assert_no_secret_in_output(&from_file, &err, &secret, "redact known from file");

    let (code, again, err) = run_erk_env(&["redact", "--state-dir", state], &out, &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(again, out, "redacting redacted text changes nothing");
}

#[test]
fn scan_reports_a_known_hit_with_kind_placeholder_and_label_and_never_the_secret() {
    let dir = known_scratch("scan");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("cd");
    let label = r#"my "label"\name"#;
    let env = [("ERK_E2E_KNOWN_SCAN", secret.as_str())];
    let (code, _, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_SCAN", "--label", label], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));

    let path = dir.join("log.txt");
    std::fs::write(&path, format!("hello\nvalue {secret} end\n")).expect("write log");
    let path_str = path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state, path_str], b"", &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    let prefix = format!("{path_str}:2:7 known [ERK:known:");
    assert!(text.starts_with(&prefix), "scan line: {text}");
    assert!(text.contains(&format!("] label {label}\n")), "label suffix: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "scan known line");

    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state, "--json", path_str], b"", &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\"kind\":\"known\""), "json kind: {text}");
    assert!(text.contains("\"placeholder\":\"[ERK:known:"), "json placeholder: {text}");
    assert!(text.contains(r#""label":"my \"label\"\\name""#), "json escaped label: {text}");
    assert!(text.contains("\"count\":1"), "json count: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "scan known json");

    // A finding of another kind has no label field.
    let format_secret = github_token();
    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state, "--json"], format!("leak {format_secret}\n").as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("\"kind\":\"github-pat\""), "json format kind: {text}");
    assert!(!text.contains("\"label\""), "a non-known finding has no label field: {text}");
}

#[test]
fn scan_and_redact_without_a_store_keep_existing_behavior_and_write_nothing() {
    let dir = known_scratch("no-store");
    let state_path = dir.join("absent-state");
    let state = state_path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state], b"plain text, nothing to find\n", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "clean scan prints nothing: {}", String::from_utf8_lossy(&out));
    let (code, out, err) = run_erk_env(&["redact", "--state-dir", state], b"plain text\n", &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"plain text\n");
    assert!(!state_path.exists(), "scan/redact must not create the state directory");

    let secret = github_token();
    let input = format!("token {secret}\n");
    let (code, out, err) = run_erk_env(&["scan", "--state-dir", state, "--json"], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8_lossy(&out).contains("\"kind\":\"github-pat\""), "scan: {}", String::from_utf8_lossy(&out));
    let (code, out, err) = run_erk_env(&["redact", "--state-dir", state], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.windows(b"[ERK:github-pat:".len()).any(|w| w == b"[ERK:github-pat:"), "redact: {out:?}");
    assert!(!state_path.exists(), "scan/redact must not create the state directory or key");
}

#[test]
fn scan_and_redact_without_a_state_dir_env_run_without_a_known_store() {
    let removed: &[&str] = &["HOME", "XDG_DATA_HOME", "APPDATA"];
    let (code, out, err) = run_erk_env_removed(&["scan"], b"plain text, nothing to find\n", &[], removed);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "clean scan prints nothing: {}", String::from_utf8_lossy(&out));
    let (code, out, err) = run_erk_env_removed(&["redact"], b"plain text\n", &[], removed);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"plain text\n");

    let secret = github_token();
    let input = format!("token {secret}\n");
    let (code, out, err) = run_erk_env_removed(&["scan", "--json"], input.as_bytes(), &[], removed);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8_lossy(&out).contains("\"kind\":\"github-pat\""), "scan: {}", String::from_utf8_lossy(&out));
    let (code, out, err) = run_erk_env_removed(&["redact"], input.as_bytes(), &[], removed);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.windows(b"[ERK:github-pat:".len()).any(|w| w == b"[ERK:github-pat:"), "redact: {out:?}");
}

#[test]
fn classifier_env_absent_and_partial_are_safe() {
    let candidate = entropy_token(401);
    let input = format!("deploy with {candidate}\n");
    let removed = ["ERK_CLASSIFIER_MODEL", "ERK_CLASSIFIER_PIN"];

    // Absent both: unchanged default scanner, the entropy candidate is still redacted.
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env_removed(&[command], input.as_bytes(), &[], &removed);
        assert_eq!(code, Some(1), "{command} absent env: stderr {}", String::from_utf8_lossy(&err));
        if command == "scan" {
            assert!(String::from_utf8_lossy(&out).contains("high-entropy"), "{command}: {}", String::from_utf8_lossy(&out));
        } else {
            assert!(out.windows(b"[ERK:high-entropy:".len()).any(|w| w == b"[ERK:high-entropy:"), "{command}: {out:?}");
        }
    }

    // Partial pair: exit 2, nothing on stdout, a safe message naming the variables.
    let model_dir = scratch("classifier-partial");
    let model_path = model_dir.join("model.json");
    let model = model_path.to_str().expect("utf-8 path");
    let pin = format!("sha256:{}", "0".repeat(64));
    for (env, remove) in [
        (vec![("ERK_CLASSIFIER_MODEL", model)], vec!["ERK_CLASSIFIER_PIN"]),
        (vec![("ERK_CLASSIFIER_PIN", pin.as_str())], vec!["ERK_CLASSIFIER_MODEL"]),
    ] {
        for command in ["scan", "redact"] {
            let (code, out, err) = run_erk_env_removed(&[command], input.as_bytes(), &env, &remove);
            assert_eq!(code, Some(2), "{command} partial env: stderr {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{command} partial env wrote stdout: {:?}", String::from_utf8_lossy(&out));
            assert!(
                String::from_utf8_lossy(&err).contains("ERK_CLASSIFIER"),
                "{command} partial env stderr: {}",
                String::from_utf8_lossy(&err)
            );
            assert_no_secret_in_output(&out, &err, &candidate, "partial classifier env");
        }
        let hook_input = serde_json::to_string(&hook_sample("UserPromptSubmit", &candidate)).expect("serialize hook input");
        let (code, out, err) = run_erk_env_removed(&["hook"], hook_input.as_bytes(), &env, &remove);
        assert_eq!(code, Some(2), "hook partial env: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "hook partial env wrote stdout: {:?}", String::from_utf8_lossy(&out));
        assert_no_secret_in_output(&out, &err, &candidate, "hook partial classifier env");
    }
}

#[test]
fn only_harmless_add_reads_the_classifier_env() {
    let candidate = entropy_token(403);
    let input = format!("deploy with {candidate}\n");
    let dir = scratch("classifier-harmless");
    let state = dir.join("state");
    let state = state.to_str().expect("utf-8 path");
    let harmless = |args: &[&str], env: &[(&str, &str)]| {
        let (code, out, err) = run_erk_env(&[&["harmless", "--state-dir", state], args].concat(), input.as_bytes(), env);
        assert_no_secret_in_output(&out, &err, &candidate, "harmless classifier env");
        (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    };
    // Half a pair: an error with the feature and without it.
    let bad = [("ERK_CLASSIFIER_MODEL", "model.json")];

    let (code, out, err) = harmless(&["add"], &bad);
    assert_eq!((code, out.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("ERK_CLASSIFIER"), "{err}");
    assert!(!std::path::Path::new(state).exists());

    assert_eq!(harmless(&["add"], &[]).1, "marked item-1\n");
    assert_eq!(harmless(&["list"], &bad), (Some(0), "item-1\n".to_owned(), String::new()));
    assert_eq!(harmless(&["remove", "item-1"], &bad), (Some(0), "removed item-1\n".to_owned(), String::new()));
}

#[cfg(not(feature = "tot-classifier"))]
#[test]
fn classifier_env_full_pair_without_feature_exits_two_safely() {
    let candidate = entropy_token(402);
    let input = format!("deploy with {candidate}\n");
    let model = scratch("classifier-no-feature");
    let model_path = model.join("model.json");
    std::fs::write(&model_path, b"{}").expect("write placeholder model");
    let path = model_path.to_str().expect("utf-8 path");
    let pin = format!("sha256:{}", "0".repeat(64));
    let env = [("ERK_CLASSIFIER_MODEL", path), ("ERK_CLASSIFIER_PIN", pin.as_str())];
    let (code, out, err) = run_erk_env(&["scan"], input.as_bytes(), &env);
    assert_eq!(code, Some(2), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "stdout: {:?}", String::from_utf8_lossy(&out));
    assert!(String::from_utf8_lossy(&err).contains("tot-classifier"), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &candidate, "classifier configured without feature");
}

#[cfg(feature = "tot-classifier")]
fn synthetic_model_json() -> String {
    const FEATURE_NAMES: &[&str] = &[
        "len_bytes",
        "len_truncated",
        "count_upper",
        "count_lower",
        "count_digit",
        "count_symbol",
        "count_space",
        "count_control",
        "count_non_ascii",
        "ratio_upper",
        "ratio_lower",
        "ratio_digit",
        "ratio_symbol",
        "ratio_space",
        "ratio_control",
        "ratio_non_ascii",
        "class_kinds",
        "utf8_valid",
        "entropy_bytes",
        "entropy_bytes_share",
        "entropy_hex",
        "entropy_hex_share",
        "entropy_base64",
        "entropy_base64_share",
        "bigram_distinct_ratio",
        "bigram_repeat_ratio",
        "bigram_sequential_ratio",
        "bigram_class_change_ratio",
        "vowel_ratio",
        "name_present",
        "name_secret_word",
        "name_key_word",
        "name_benign_word",
        "prefix_secret_word",
        "prefix_assignment",
        "prefix_auth_scheme",
        "prefix_quote",
        "surrounding_secret_word",
        "path_present",
        "file_env",
        "file_lock",
        "file_key",
        "file_config",
        "file_code",
        "file_doc",
        "file_test_path",
        "provider_prefix",
        "format_hex",
        "format_base64",
        "format_base64url",
        "format_jwt",
        "format_uuid",
        "format_pem",
        "format_pem_private",
    ];
    let names: Vec<String> = FEATURE_NAMES.iter().map(|name| format!("\"{name}\"")).collect();
    let weights: Vec<&str> = FEATURE_NAMES.iter().map(|_| "0.0").collect();
    format!(
        "{{\"format\":1,\"features\":{},\"input_precision\":\"f64\",\"feature_names\":[{}],\"margin_threshold\":0.0,\"meta\":{{\"features\":\"tot-string-features-v2\"}},\"model\":{{\"linear\":{{\"bias\":-5.0,\"weights\":[{}]}}}}}}",
        FEATURE_NAMES.len(),
        names.join(","),
        weights.join(",")
    )
}

#[cfg(feature = "tot-classifier")]
#[test]
fn classifier_env_loads_a_pinned_model_and_gates_entropy_only_in_cli_modes() {
    let dir = scratch("classifier-model");
    let model_path = dir.join("model.json");
    let model_json = synthetic_model_json();
    std::fs::write(&model_path, &model_json).expect("write model");
    let pin = erk_tot::model_id_of(model_json.as_bytes()).expect("model id");
    assert!(pin.starts_with("sha256:"), "{pin}");
    let model = model_path.to_str().expect("utf-8 path");

    let candidate = entropy_token(403);
    let input = format!("deploy with {candidate}\n");
    let env = [("ERK_CLASSIFIER_MODEL", model), ("ERK_CLASSIFIER_PIN", pin.as_str())];

    // The synthetic model has bias -5 and zero weights: a confident low score suppresses the
    // entropy candidate in every CLI mode that scans.
    let (code, out, err) = run_erk_env_removed(&["scan"], input.as_bytes(), &env, &[]);
    assert_eq!(code, Some(0), "scan with classifier: stderr {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "scan output: {:?}", String::from_utf8_lossy(&out));
    assert!(err.is_empty(), "scan stderr: {}", String::from_utf8_lossy(&err));

    let (code, out, err) = run_erk_env_removed(&["redact"], input.as_bytes(), &env, &[]);
    assert_eq!(code, Some(0), "redact with classifier: stderr {}", String::from_utf8_lossy(&err));
    assert_eq!(out, input.as_bytes());
    let (code, out, err) = run_erk_env_removed(&["scan", "--log"], input.as_bytes(), &env, &[]);
    assert_eq!(code, Some(0), "scan --log with classifier: stderr {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "scan --log output: {:?}", String::from_utf8_lossy(&out));
    let transcript = format!("{{\"message\":\"deploy with {candidate}\"}}\n");
    let (code, out, err) = run_erk_env_removed(&["scan", "--transcript"], transcript.as_bytes(), &env, &[]);
    assert_eq!(code, Some(0), "scan --transcript with classifier: stderr {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "scan --transcript output: {:?}", String::from_utf8_lossy(&out));
    let hook_input = serde_json::to_string(&hook_sample("UserPromptSubmit", &candidate)).expect("serialize hook input");
    let (code, out, err) = run_erk_env_removed(&["hook"], hook_input.as_bytes(), &env, &[]);
    assert_eq!(code, Some(0), "hook with classifier: stderr {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty() && err.is_empty(), "hook output {:?} stderr {:?}", String::from_utf8_lossy(&out), String::from_utf8_lossy(&err));

    // Format and context hits are never gated by the configured model.
    let secret = github_token();
    let header = format!("{name}: {scheme} {value}\n", name = "Authorization", scheme = "Bearer", value = "opaque-token");
    let other = format!("token {secret}\n{header}");
    let (code, out, err) = run_erk_env_removed(&["scan", "--json"], other.as_bytes(), &env, &[]);
    assert_eq!(code, Some(1), "scan format/context: stderr {}", String::from_utf8_lossy(&err));
    let json = String::from_utf8_lossy(&out);
    assert!(json.contains("\"kind\":\"github-pat\""), "{json}");
    assert!(json.contains("\"kind\":\"authorization-header\""), "{json}");
    assert_no_secret_in_output(&out, &err, &secret, "scan with classifier");

    // Missing, mismatched and invalid models fail closed (exit 2, empty stdout, static message).
    let wrong_pin = format!("sha256:{}", "0".repeat(64));
    for (bad_model, bad_pin, marker) in [
        (model, wrong_pin.as_str(), "ERK_CLASSIFIER_PIN"),
        (dir.join("absent.json").to_str().expect("utf-8 path"), pin.as_str(), "cannot be read"),
    ] {
        let bad_env = [("ERK_CLASSIFIER_MODEL", bad_model), ("ERK_CLASSIFIER_PIN", bad_pin)];
        let (code, out, err) = run_erk_env_removed(&["scan"], input.as_bytes(), &bad_env, &[]);
        assert_eq!(code, Some(2), "bad classifier env: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "bad classifier env wrote stdout: {:?}", String::from_utf8_lossy(&out));
        assert!(String::from_utf8_lossy(&err).contains(marker), "stderr: {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &candidate, "bad classifier env");
    }
    let invalid_marker = "not a model marker-xyz";
    let invalid_path = dir.join("invalid.json");
    std::fs::write(&invalid_path, invalid_marker).expect("write invalid model");
    let invalid_env = [("ERK_CLASSIFIER_MODEL", invalid_path.to_str().expect("utf-8 path")), ("ERK_CLASSIFIER_PIN", pin.as_str())];
    let (code, out, err) = run_erk_env_removed(&["scan"], input.as_bytes(), &invalid_env, &[]);
    assert_eq!(code, Some(2), "invalid model: stderr {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "invalid model wrote stdout");
    assert!(!String::from_utf8_lossy(&err).contains(invalid_marker), "stderr quoted model bytes: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &candidate, "invalid classifier model");
}

#[test]
fn scan_and_redact_fail_closed_when_the_store_key_is_missing_or_the_store_is_malformed() {
    let dir = known_scratch("broken-store");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("ef");
    let env = [("ERK_E2E_KNOWN_KEY", secret.as_str())];
    let (code, _, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_KEY"], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let key_path = dir.join("key");
    let key_bytes = std::fs::read(&key_path).expect("read key");
    std::fs::remove_file(&key_path).expect("remove key");

    let input = format!("value {secret}\n");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env(&[command, "--state-dir", state], input.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{command} without the key: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{command} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "missing key");
        assert!(!key_path.exists(), "{command} created a new key file instead of failing closed");
    }

    std::fs::write(&key_path, &key_bytes).expect("restore key");
    std::fs::write(dir.join("known.json"), b"not json").expect("write malformed store");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env(&[command, "--state-dir", state], input.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{command} on a malformed store: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{command} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "malformed store");
        assert!(!String::from_utf8_lossy(&err).contains("not json"), "stderr quoted the store: {}", String::from_utf8_lossy(&err));
    }
}

/// Runs `scripts/corpus.py` with `args` from the repository root.
#[cfg(unix)]
fn corpus_py(args: &[&str]) -> (Option<i32>, String, String) {
    let out = std::process::Command::new("python3")
        .arg(repo_root().join("scripts/corpus.py"))
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run scripts/corpus.py");
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A string field from the metadata prefix of a materialized corpus line.
#[cfg(unix)]
fn corpus_meta_str<'a>(meta: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("\"{key}\":\"");
    let start = meta.find(&marker)? + marker.len();
    let rest = &meta[start..];
    Some(&rest[..rest.find('"')?])
}

/// Decodes a JSON string literal from the corpus (only the escapes its generator emits).
#[cfg(unix)]
fn decode_json_string(literal: &str) -> Vec<u8> {
    let bytes = literal.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            match bytes.get(i).copied().unwrap_or_else(|| panic!("trailing escape in corpus text")) {
                b'"' => out.push(b'"'),
                b'\\' => out.push(b'\\'),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                other => panic!("unexpected escape in corpus text: {:?}", other as char),
            }
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    out
}

/// The #23 corpus negatives that are entropy false positives on purpose (#98, #28): realistic
/// random-looking non-secrets the entropy detector flags. The corpus test asserts each is flagged
/// and no other negative is.
#[cfg(unix)]
const ENTROPY_FP_SLICES: &[&str] = &[
    "config-deploy-nonce",
    "config-etag",
    "config-font-embed",
    "diff-react-data-id",
    "log-csp-nonce",
    "log-minified-bundle",
    "log-prometheus-scrape",
    "log-x-request-id",
    "transcript-cache-key-restore",
    "transcript-publishable-key-snippet",
];

/// Negatives are clean except the documented entropy false-positive slices, whose whole point is
/// to let the tot classifier's false-positive cut be measured (#98, #28). Each listed id must
/// still produce at least one high-entropy finding; any other negative must produce none.
#[cfg(unix)]
fn check_negative_findings(negatives: &[(String, Vec<u8>)]) {
    let mut flagged = Vec::new();
    for (id, body) in negatives {
        let scan = erk_scan::Scanner::default().scan(body).unwrap_or_else(|e| panic!("{id}: {e}"));
        let kinds: Vec<&str> = scan.report.findings().iter().map(|f| f.kind().name()).collect();
        if ENTROPY_FP_SLICES.contains(&id.as_str()) {
            assert!(kinds.contains(&"high-entropy"), "{id} should stay an entropy false positive: {kinds:?}");
            assert!(kinds.iter().all(|k| *k == "high-entropy"), "{id} should only be an entropy hit: {kinds:?}");
            flagged.push(id.as_str());
        } else {
            assert!(kinds.is_empty(), "{id} is a clean negative but the scanner found {kinds:?}");
        }
    }
    flagged.sort_unstable();
    let mut expected = ENTROPY_FP_SLICES.to_vec();
    expected.sort_unstable();
    assert_eq!(flagged, expected, "every documented entropy false-positive slice is flagged, and only those");
}

#[test]
#[cfg(unix)]
fn corpus_generates_checks_sizes_and_scans_as_expected() {
    let (code, out, err) = corpus_py(&["check"]);
    assert_eq!(code, Some(0), "corpus check: {err}");
    assert!(out.starts_with("corpus: ok ("), "check summary: {out}");

    let dir = scratch("corpus");
    let items = dir.join("items.jsonl");
    let items_path = items.to_str().expect("utf-8 path");
    let (code, _, err) = corpus_py(&["generate", items_path]);
    assert_eq!(code, Some(0), "corpus generate: {err}");
    let (code, out, err) = corpus_py(&["check", items_path]);
    assert_eq!(code, Some(0), "check materialized: {err}\n{out}");

    let (code, size_default, err) = corpus_py(&["size"]);
    assert_eq!(code, Some(0), "corpus size: {err}");
    let (code, size_file, err) = corpus_py(&["size", items_path]);
    assert_eq!(code, Some(0), "corpus size file: {err}");
    assert_eq!(size_default, size_file, "size default and on the materialized file agree");

    let text = std::fs::read_to_string(&items).expect("read materialized corpus");
    let mut counts = std::collections::BTreeMap::<String, (usize, usize, usize)>::new();
    let mut secret_kinds = std::collections::BTreeMap::<String, usize>::new();
    let mut scans = String::new();
    let mut negatives: Vec<(String, Vec<u8>)> = Vec::new();
    let mut secret_total = 0usize;
    let mut total_not = 0usize;
    let mut total_bytes = 0usize;
    for line in text.lines() {
        let (meta, rest) = line.split_once(",\"text\":").expect("text field is last");
        let escaped = rest.strip_prefix('"').and_then(|r| r.strip_suffix("\"}")).expect("text JSON string ends the object");
        let body = decode_json_string(escaped);
        let kind = corpus_meta_str(meta, "kind").expect("kind").to_owned();
        let label = corpus_meta_str(meta, "label").expect("label");
        let entry = counts.entry(kind).or_insert((0, 0, 0));
        if label == "secret" {
            entry.0 += 1;
            secret_total += 1;
            let secret_kind = corpus_meta_str(meta, "secret_kind").expect("secret_kind");
            *secret_kinds.entry(secret_kind.to_owned()).or_insert(0) += 1;
        } else {
            assert_eq!(label, "not-secret");
            entry.1 += 1;
            total_not += 1;
        }
        entry.2 += body.len();
        total_bytes += body.len();
        if label == "secret" {
            scans.push_str(&String::from_utf8(body).expect("corpus text is UTF-8"));
            scans.push_str("\n\n");
        } else {
            let id = corpus_meta_str(meta, "id").expect("id").to_owned();
            negatives.push((id, body));
        }
    }
    for kind in ["transcript", "diff", "log", "config"] {
        let (secret, not_secret, bytes) = counts.get(kind).copied().unwrap_or_else(|| panic!("no {kind} items"));
        assert!(secret > 0 && not_secret > 0, "{kind}: {secret} secret, {not_secret} not-secret");
        let expected = format!("{kind}: {} items (secret {secret}, not-secret {not_secret}), {bytes} bytes", secret + not_secret);
        assert!(size_file.lines().any(|l| l == expected), "size lacks {expected:?}: {size_file}");
    }
    let expected_total =
        format!("total: {} items (secret {secret_total}, not-secret {total_not}), {total_bytes} bytes", secret_total + total_not);
    assert!(size_file.lines().any(|l| l == expected_total), "size lacks total {expected_total:?}: {size_file}");

    let texts = dir.join("texts.txt");
    std::fs::write(&texts, &scans).expect("write decoded corpus texts");
    let (code, out, err) = run_erk(&["scan", "--json", texts.to_str().expect("utf-8 path")], b"");
    assert_eq!(code, Some(1), "scan decoded positives: {}", String::from_utf8_lossy(&err));
    let json = String::from_utf8_lossy(&out).into_owned();
    assert!(json.contains(&format!("\"count\":{secret_total}")), "scan count: {json}");
    assert_eq!(json.matches("\"kind\":\"").count(), secret_total, "one finding per positive: {json}");
    for (kind, want) in &secret_kinds {
        let got = json.matches(&format!("\"kind\":\"{kind}\"")).count();
        assert_eq!(got, *want, "{kind} findings in {json}");
    }

    check_negative_findings(&negatives);

    let corrupted = dir.join("corrupted.jsonl");
    let mut bytes = text.clone().into_bytes();
    let last_line = text.trim_end_matches('\n').rfind('\n').map_or(0, |at| at + 1);
    let id_at = text[last_line..].find("\"id\":\"").expect("id field") + last_line + "\"id\":\"".len();
    assert!(bytes[id_at].is_ascii_lowercase(), "id starts with a lowercase letter");
    bytes[id_at] = if bytes[id_at] == b'a' { b'b' } else { b'a' };
    std::fs::write(&corrupted, &bytes).expect("write corrupted corpus");
    let (code, _, err) = corpus_py(&["check", corrupted.to_str().expect("utf-8 path")]);
    assert!(matches!(code, Some(c) if c != 0), "a one-byte change must fail check: {err}");
    assert!(err.contains("differs from the regenerated corpus"), "{err}");
}

/// How erk answers a finding for each event, from the Claude Code hooks reference (fetched
/// 2026-12-15): `PreToolUse` denies through `hookSpecificOutput.permissionDecision`,
/// `PermissionRequest` denies through `hookSpecificOutput.decision`, blockable events use
/// top-level `decision`, and events with no decision control get a `systemMessage` warning.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HookResponse {
    PreToolUseDeny,
    PermissionDeny,
    Block,
    Warn,
}

fn hook_events() -> Vec<(&'static str, HookResponse)> {
    vec![
        ("PreToolUse", HookResponse::PreToolUseDeny),
        ("PostToolUse", HookResponse::Block),
        ("PermissionRequest", HookResponse::PermissionDeny),
        ("UserPromptSubmit", HookResponse::Block),
        ("UserPromptExpansion", HookResponse::Block),
        ("PreSkillShellCommand", HookResponse::Block),
        ("PostToolUseFailure", HookResponse::Block),
        ("PostToolBatch", HookResponse::Block),
        ("Stop", HookResponse::Block),
        ("SubagentStop", HookResponse::Block),
        ("TaskCreated", HookResponse::Block),
        ("TaskCompleted", HookResponse::Block),
        ("TeammateIdle", HookResponse::Block),
        ("ConfigChange", HookResponse::Block),
        ("PreCompact", HookResponse::Block),
        ("PreModelSwitch", HookResponse::Block),
        ("Elicitation", HookResponse::Block),
        ("ElicitationResult", HookResponse::Block),
        ("UnknownFutureEvent", HookResponse::Block),
        ("SessionStart", HookResponse::Warn),
        ("Setup", HookResponse::Warn),
        ("InstructionsLoaded", HookResponse::Warn),
        ("MessageDisplay", HookResponse::Warn),
        ("PermissionDenied", HookResponse::Warn),
        ("Notification", HookResponse::Warn),
        ("SubagentStart", HookResponse::Warn),
        ("StopFailure", HookResponse::Warn),
        ("Interrupt", HookResponse::Warn),
        ("CwdChanged", HookResponse::Warn),
        ("DirectoryAdded", HookResponse::Warn),
        ("FileChanged", HookResponse::Warn),
        ("WorktreeCreate", HookResponse::Warn),
        ("WorktreeRemove", HookResponse::Warn),
        ("PostCompact", HookResponse::Warn),
        ("PostModelSwitch", HookResponse::Warn),
        ("SessionEnd", HookResponse::Warn),
    ]
}

/// A sample hook input shaped after the Claude Code reference's example for `event`, with `payload`
/// in the event's text field (or a path field when the event carries no text).
#[expect(clippy::too_many_lines, reason = "one sample per documented hook event")]
fn hook_sample(event: &str, payload: &str) -> serde_json::Value {
    let mut input = serde_json::json!({
        "session_id": "abc123",
        "transcript_path": "/home/user/.claude/projects/demo/transcript.jsonl",
        "cwd": "/home/user/my-project",
        "permission_mode": "default",
        "hook_event_name": event,
    });
    match event {
        "PreToolUse" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({
                "command": format!("echo {payload}"),
                "description": "Run the test suite",
                "timeout": 120_000,
                "run_in_background": false,
            });
            input["tool_use_id"] = serde_json::json!("toolu_01ABC123");
        }
        "PostToolUse" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({"command": "npm test"});
            input["tool_response"] = serde_json::json!({
                "stdout": format!("token {payload}\n"),
                "stderr": "warning\n",
                "exitCode": 0,
                "interrupted": false,
            });
            input["tool_use_id"] = serde_json::json!("toolu_01ABC123");
            input["duration_ms"] = serde_json::json!(12);
        }
        "PermissionRequest" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({"command": format!("echo {payload}")});
            input["permission_suggestions"] = serde_json::json!([{
                "type": "addRules",
                "rules": [{"toolName": "Bash", "ruleContent": format!("echo {payload}")}],
                "behavior": "allow",
                "destination": "localSettings",
            }]);
        }
        "UserPromptSubmit" => {
            input["prompt"] = serde_json::json!(format!("Use the token {payload} to call the API"));
        }
        "UserPromptExpansion" => {
            input["expansion_type"] = serde_json::json!("slash_command");
            input["command_name"] = serde_json::json!("my-plugin:example-skill");
            input["command_args"] = serde_json::json!(format!("arg {payload}"));
            input["command_source"] = serde_json::json!("plugin");
            input["prompt"] = serde_json::json!(format!("/my-plugin:example-skill arg {payload}"));
        }
        "PreSkillShellCommand" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({"command": format!("echo {payload}")});
            input["tool_use_id"] = serde_json::json!("toolu_01ABC123");
            input["command_name"] = serde_json::json!("pr-summary");
            input["command_source"] = serde_json::json!("projectSettings");
            input["invoked_by"] = serde_json::json!("user");
        }
        "PostToolUseFailure" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({"command": "npm test"});
            input["tool_use_id"] = serde_json::json!("toolu_01ABC123");
            input["error"] = serde_json::json!(format!("Exit code 1\nError: token {payload}"));
            input["is_interrupt"] = serde_json::json!(false);
            input["duration_ms"] = serde_json::json!(4187);
        }
        "PostToolBatch" => {
            input["tool_calls"] = serde_json::json!([{
                "tool_name": "Read",
                "tool_input": {"file_path": "/tmp/accounts.py"},
                "tool_use_id": "toolu_01",
                "tool_response": format!("1\t{payload}"),
            }]);
        }
        "Stop" | "SubagentStop" => {
            input["stop_hook_active"] = serde_json::json!(event == "Stop");
            input["last_assistant_message"] = serde_json::json!(format!("Analysis complete: {payload}"));
            if event == "SubagentStop" {
                input["agent_id"] = serde_json::json!("def456");
                input["agent_type"] = serde_json::json!("Explore");
            }
        }
        "TaskCreated" | "TaskCompleted" => {
            input["task_id"] = serde_json::json!("1");
            input["task_subject"] = serde_json::json!("Implement authentication");
            input["task_description"] = serde_json::json!(format!("Add login endpoint for {payload}"));
            input["teammate_name"] = serde_json::json!("implementer");
            input["team_name"] = serde_json::json!("session-a1b2c3d4");
        }
        "TeammateIdle" => {
            input["teammate_name"] = serde_json::json!(format!("researcher-{payload}"));
            input["team_name"] = serde_json::json!("session-a1b2c3d4");
        }
        "ConfigChange" => {
            input["source"] = serde_json::json!("project_settings");
            input["file_path"] = serde_json::json!(format!("/home/user/my-project/{payload}/.claude/settings.json"));
        }
        "PreCompact" => {
            input["trigger"] = serde_json::json!("manual");
            input["custom_instructions"] = serde_json::json!(format!("keep {payload}"));
        }
        "PreModelSwitch" => {
            input["from_model"] = serde_json::json!("claude-sonnet-5");
            input["to_model"] = serde_json::json!("claude-opus-5");
            input["requested_model"] = serde_json::json!("opus");
            input["source"] = serde_json::json!("command");
            input["cwd"] = serde_json::json!(format!("/home/user/my-project/{payload}"));
        }
        "Elicitation" => {
            input["mcp_server_name"] = serde_json::json!("my-mcp-server");
            input["message"] = serde_json::json!(format!("Please provide {payload}"));
            input["mode"] = serde_json::json!("form");
            input["requested_schema"] = serde_json::json!({
                "type": "object",
                "properties": {"username": {"type": "string", "title": "Username"}},
            });
        }
        "ElicitationResult" => {
            input["mcp_server_name"] = serde_json::json!("my-mcp-server");
            input["action"] = serde_json::json!("accept");
            input["content"] = serde_json::json!({"username": format!("alice {payload}")});
            input["mode"] = serde_json::json!("form");
        }
        "SessionStart" => {
            input["source"] = serde_json::json!("resume");
            input["model"] = serde_json::json!("claude-opus-5");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "Setup" => {
            input["trigger"] = serde_json::json!("init");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "InstructionsLoaded" => {
            input["file_path"] = serde_json::json!(format!("/home/user/{payload}/CLAUDE.md"));
            input["memory_type"] = serde_json::json!("Project");
            input["load_reason"] = serde_json::json!("session_start");
        }
        "MessageDisplay" => {
            input["turn_id"] = serde_json::json!("0c9e6a2f-7d41-4f4e-9a15-3f4f7c2b8d10");
            input["message_id"] = serde_json::json!("5b2a9c8e-1f63-4d8a-b7c4-9e0d2a6f1c3b");
            input["index"] = serde_json::json!(0);
            input["final"] = serde_json::json!(false);
            input["delta"] = serde_json::json!(format!("Here is the plan: {payload}\n"));
        }
        "PermissionDenied" => {
            input["tool_name"] = serde_json::json!("Bash");
            input["tool_input"] = serde_json::json!({"command": format!("rm -rf {payload}")});
            input["tool_use_id"] = serde_json::json!("toolu_01ABC123");
            input["reason"] = serde_json::json!("[Irreversible Local Destruction]");
        }
        "Notification" => {
            input["message"] = serde_json::json!(format!("Claude needs your permission for {payload}"));
            input["notification_type"] = serde_json::json!("permission_prompt");
        }
        "SubagentStart" => {
            input["agent_id"] = serde_json::json!("agent-abc123");
            input["agent_type"] = serde_json::json!(format!("Explore {payload}"));
        }
        "StopFailure" => {
            input["error"] = serde_json::json!("rate_limit");
            input["error_details"] = serde_json::json!("429 Too Many Requests");
            input["last_assistant_message"] = serde_json::json!(format!("API error for {payload}"));
        }
        "Interrupt" => {
            input["source"] = serde_json::json!("user");
            input["reason"] = serde_json::json!("stop");
            input["via"] = serde_json::json!("terminal");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "CwdChanged" => {
            input["old_cwd"] = serde_json::json!("/home/user/my-project");
            input["new_cwd"] = serde_json::json!(format!("/home/user/my-project/{payload}"));
        }
        "DirectoryAdded" => {
            input["directory"] = serde_json::json!(format!("/home/user/{payload}"));
            input["source"] = serde_json::json!("slash_command");
        }
        "FileChanged" => {
            input["file_path"] = serde_json::json!(format!("/home/user/my-project/{payload}/.envrc"));
            input["event"] = serde_json::json!("change");
        }
        "WorktreeCreate" => {
            input["name"] = serde_json::json!("feature-auth");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "WorktreeRemove" => {
            input["worktree_path"] = serde_json::json!(format!("/home/user/my-project/.claude/worktrees/{payload}"));
        }
        "PostCompact" => {
            input["trigger"] = serde_json::json!("manual");
            input["compact_summary"] = serde_json::json!(format!("Summary of the conversation: {payload}"));
        }
        "PostModelSwitch" => {
            input["from_model"] = serde_json::json!("claude-sonnet-5");
            input["to_model"] = serde_json::json!("claude-opus-5");
            input["requested_model"] = serde_json::json!(null);
            input["source"] = serde_json::json!("auto");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "SessionEnd" => {
            input["reason"] = serde_json::json!("other");
            input["cwd"] = serde_json::json!(format!("/home/user/{payload}"));
        }
        "UnknownFutureEvent" => {
            input["detail"] = serde_json::json!(format!("future {payload}"));
        }
        other => panic!("no sample for hook event {other}"),
    }
    input
}

#[test]
fn hook_covers_every_documented_hook_event_with_valid_json_and_no_secret() {
    let secret = github_token();
    for (event, response) in hook_events() {
        let input = serde_json::to_string(&hook_sample(event, &secret)).expect("serialize sample");
        let (code, out, err) = run_erk(&["hook"], input.as_bytes());
        assert_eq!(code, Some(0), "{event}: stderr {}", String::from_utf8_lossy(&err));
        assert!(!out.is_empty(), "{event}: default hook printed nothing on a secret");
        let text = String::from_utf8_lossy(&out);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{event}: invalid JSON ({e}): {text}"));
        assert!(parsed.is_object(), "{event}: output is not a JSON object: {text}");
        assert!(err.is_empty(), "{event}: stderr {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, event);
        match response {
            HookResponse::PreToolUseDeny => {
                let ho = &parsed["hookSpecificOutput"];
                assert_eq!(ho["hookEventName"], "PreToolUse", "{event}: {text}");
                assert_eq!(ho["permissionDecision"], "deny", "{event}: {text}");
                let reason = ho["permissionDecisionReason"].as_str().expect("reason");
                assert!(reason.starts_with("erk: found 1 secret(s) (github-pat) in hook input"), "{event}: {reason}");
                assert!(reason.contains("blocked"), "{event}: {reason}");
            }
            HookResponse::PermissionDeny => {
                let ho = &parsed["hookSpecificOutput"];
                assert_eq!(ho["hookEventName"], "PermissionRequest", "{event}: {text}");
                assert_eq!(ho["decision"]["behavior"], "deny", "{event}: {text}");
                let message = ho["decision"]["message"].as_str().expect("message");
                assert!(message.starts_with("erk: found "), "{event}: {message}");
            }
            HookResponse::Block => {
                assert_eq!(parsed["decision"], "block", "{event}: {text}");
                let reason = parsed["reason"].as_str().expect("reason");
                assert!(reason.starts_with("erk: found "), "{event}: {reason}");
                assert!(reason.contains("secret(s)") && reason.contains("github-pat"), "{event}: {reason}");
                assert!(!reason.contains(&secret), "{event}: reason leaked the secret");
                if event == "UserPromptSubmit" {
                    assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit", "{event}: {text}");
                    assert_eq!(parsed["hookSpecificOutput"]["suppressOriginalPrompt"], true, "{event}: {text}");
                }
            }
            HookResponse::Warn => {
                let message = parsed["systemMessage"].as_str().unwrap_or_else(|| panic!("{event}: no systemMessage: {text}"));
                assert!(message.starts_with("erk: found 1 secret(s) (github-pat)"), "{event}: {message}");
                assert!(message.contains(&format!("in {event} input; not redacted")), "{event}: {message}");
                assert!(parsed.get("decision").is_none(), "{event}: unexpected decision: {text}");
            }
        }
    }
}

#[test]
fn hook_clean_input_prints_nothing_and_exits_zero_for_every_event() {
    for (event, _) in hook_events() {
        let input = serde_json::to_string(&hook_sample(event, "clean value")).expect("serialize sample");
        for extra in [&[][..], &["--redact"][..]] {
            let mut args = vec!["hook"];
            args.extend_from_slice(extra);
            let (code, out, err) = run_erk(&args, input.as_bytes());
            assert_eq!(code, Some(0), "{event} {extra:?}: stderr {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{event} {extra:?}: output {}", String::from_utf8_lossy(&out));
            assert!(err.is_empty(), "{event} {extra:?}: stderr {}", String::from_utf8_lossy(&err));
        }
    }
}

#[test]
fn hook_redact_pre_tool_use_returns_ask_with_redacted_updated_input() {
    let secret = github_token();
    let original = serde_json::json!({
        "session_id": "abc123",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {
            "command": format!("echo {secret}"),
            "description": "call the API",
            "timeout": 120_000,
            "run_in_background": false,
            "env": ["A", "B"],
            "nested": {"count": 3, "ratio": 1.5, "flag": true, "nothing": null},
        },
        "tool_use_id": "toolu_01ABC123",
    });
    let input = serde_json::to_string(&original).expect("serialize");
    let (code, out, err) = run_erk(&["hook", "--redact"], input.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "redact PreToolUse");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let ho = &parsed["hookSpecificOutput"];
    assert_eq!(ho["hookEventName"], "PreToolUse");
    assert_eq!(ho["permissionDecision"], "ask");
    let reason = ho["permissionDecisionReason"].as_str().expect("reason");
    assert!(reason.starts_with("erk: found 1 secret(s) (github-pat) in hook input"), "{reason}");
    let updated = &ho["updatedInput"];
    let command = updated["command"].as_str().expect("command");
    assert!(command.starts_with("echo [ERK:github-pat:") && command.ends_with(']'), "{command}");
    assert_eq!(updated["description"], "call the API");
    assert_eq!(updated["timeout"], 120_000);
    assert_eq!(updated["run_in_background"], false);
    assert_eq!(updated["env"], serde_json::json!(["A", "B"]));
    assert_eq!(updated["nested"], serde_json::json!({"count": 3, "ratio": 1.5, "flag": true, "nothing": null}));
    assert_eq!(parsed.as_object().expect("object").len(), 1, "only hookSpecificOutput is printed: {parsed}");
}

#[test]
fn hook_redact_covers_bash_write_edit_and_read_tool_inputs() {
    let secret = github_token();
    let cases = [
        (
            "Bash",
            serde_json::json!({
                "command": format!("curl -H 'X-Token: {secret}' https://example.invalid"),
                "description": "call the API",
                "timeout": 120_000,
                "run_in_background": false,
            }),
            "command",
        ),
        ("Write", serde_json::json!({"file_path": "/tmp/out.txt", "content": format!("LINE=1\ntoken {secret}\n")}), "content"),
        (
            "Edit",
            serde_json::json!({
                "file_path": "/tmp/out.txt",
                "old_string": format!("token {secret}"),
                "new_string": "token [ERK:github-pat:00000000]",
                "replace_all": false,
            }),
            "old_string",
        ),
        ("Read", serde_json::json!({"file_path": format!("/tmp/{secret}/notes.txt")}), "file_path"),
    ];
    for (tool, tool_input, redacted_field) in cases {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_use_id": "toolu_01",
        });
        let text = serde_json::to_string(&input).expect("serialize");

        let (code, out, err) = run_erk(&["hook"], text.as_bytes());
        assert_eq!(code, Some(0), "{tool} default: {}", String::from_utf8_lossy(&err));
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny", "{tool}: {parsed}");
        assert_no_secret_in_output(&out, &err, &secret, &format!("{tool} default"));

        let (code, out, err) = run_erk(&["hook", "--redact"], text.as_bytes());
        assert_eq!(code, Some(0), "{tool} --redact: {}", String::from_utf8_lossy(&err));
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        let updated = &parsed["hookSpecificOutput"]["updatedInput"];
        let field = updated[redacted_field].as_str().unwrap_or_else(|| panic!("{tool}: {parsed}"));
        assert!(field.contains("[ERK:github-pat:"), "{tool} {redacted_field}: {field}");
        assert!(!field.contains(&secret), "{tool}: secret in {field}");
        assert_no_secret_in_output(&out, &err, &secret, &format!("{tool} --redact"));
    }
}

#[test]
fn hook_redact_pre_tool_use_without_an_object_tool_input_falls_back_to_deny() {
    let secret = github_token();
    for tool_input in [serde_json::Value::Null, serde_json::json!(format!("echo {secret}"))] {
        let input = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": format!("/home/user/{secret}"),
            "tool_input": tool_input,
        });
        let text = serde_json::to_string(&input).expect("serialize");
        let (code, out, err) = run_erk(&["hook", "--redact"], text.as_bytes());
        assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        let ho = &parsed["hookSpecificOutput"];
        assert_eq!(ho["hookEventName"], "PreToolUse");
        assert_eq!(ho["permissionDecision"], "deny");
        assert!(ho.get("updatedInput").is_none(), "deny must not carry updatedInput: {parsed}");
        assert_no_secret_in_output(&out, &err, &secret, "fallback deny");
    }
}

#[test]
fn hook_redact_post_tool_use_rewrites_tool_response_preserving_shape() {
    let secret = github_token();
    let input = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "printenv"},
        "tool_response": {
            "stdout": format!("token {secret}\n"),
            "stderr": format!("warning: {secret}\n"),
            "exitCode": 0,
            "interrupted": false,
            "meta": {"lines": 1, "empty": null},
        },
        "tool_use_id": "toolu_01ABC123",
        "duration_ms": 12,
    });
    let text = serde_json::to_string(&input).expect("serialize");
    let (code, out, err) = run_erk(&["hook", "--redact"], text.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "redact PostToolUse");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let ho = &parsed["hookSpecificOutput"];
    assert_eq!(ho["hookEventName"], "PostToolUse");
    let response = &ho["updatedToolOutput"];
    let stdout = response["stdout"].as_str().expect("stdout");
    assert!(stdout.starts_with("token [ERK:github-pat:") && stdout.ends_with("]\n"), "{stdout}");
    let stderr = response["stderr"].as_str().expect("stderr");
    assert!(stderr.starts_with("warning: [ERK:github-pat:") && stderr.ends_with("]\n"), "{stderr}");
    assert_eq!(response["exitCode"], 0);
    assert_eq!(response["interrupted"], false);
    assert_eq!(response["meta"], serde_json::json!({"lines": 1, "empty": null}));
    let context = ho["additionalContext"].as_str().expect("additionalContext");
    assert!(context.starts_with("erk: found 2 secret(s) (github-pat) in hook input"), "{context}");
    assert!(parsed.get("decision").is_none(), "rewrite does not block: {parsed}");
    assert!(parsed.get("reason").is_none(), "no top-level reason: {parsed}");

    // No tool_response: fall back to the default block decision.
    let no_response = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": format!("echo {secret}")},
    });
    let text = serde_json::to_string(&no_response).expect("serialize");
    let (code, out, err) = run_erk(&["hook", "--redact"], text.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(parsed["decision"], "block");
    assert_no_secret_in_output(&out, &err, &secret, "PostToolUse fallback");
}

#[test]
fn hook_redact_events_without_rewrite_support_block_or_warn_with_valid_json() {
    let secret = github_token();
    for (event, response) in hook_events() {
        if matches!(event, "PreToolUse" | "PostToolUse") {
            continue;
        }
        let input = serde_json::to_string(&hook_sample(event, &secret)).expect("serialize sample");
        let (code, out, err) = run_erk(&["hook", "--redact"], input.as_bytes());
        assert_eq!(code, Some(0), "{event} --redact: stderr {}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{event}: invalid JSON ({e}): {text}"));
        assert!(err.is_empty(), "{event}: stderr {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, &format!("{event} --redact"));
        match response {
            HookResponse::PermissionDeny => {
                let ho = &parsed["hookSpecificOutput"];
                assert_eq!(ho["hookEventName"], "PermissionRequest", "{event}: {text}");
                assert_eq!(ho["decision"]["behavior"], "deny", "{event}: {text}");
            }
            HookResponse::Block => {
                assert_eq!(parsed["decision"], "block", "{event}: {text}");
                let reason = parsed["reason"].as_str().expect("reason");
                assert!(reason.starts_with("erk: found "), "{event}: {reason}");
            }
            HookResponse::Warn => {
                let message = parsed["systemMessage"].as_str().unwrap_or_else(|| panic!("{event}: {text}"));
                assert!(message.contains("not redacted"), "{event}: {message}");
            }
            HookResponse::PreToolUseDeny => unreachable!("filtered above"),
        }
    }
}

#[test]
fn hook_matches_known_secrets_with_state_dir_and_never_leaks_them() {
    let dir = known_scratch("hook-known");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("gh");
    let env = [("ERK_E2E_KNOWN_HOOK", secret.as_str())];
    let (code, _, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_HOOK", "--label", "hook-label"], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));

    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": format!("run {secret} now"), "timeout": 5000},
    });
    let text = serde_json::to_string(&input).expect("serialize");

    let (code, out, err) = run_erk_env(&["hook", "--state-dir", state], text.as_bytes(), &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(parsed["hookSpecificOutput"]["permissionDecisionReason"].as_str().is_some_and(|r| r.contains("(known)")));
    assert_no_secret_in_output(&out, &err, &secret, "hook known default");
    assert!(!String::from_utf8_lossy(&out).contains("hook-label"), "label stays out of the output");

    let (code, out, err) = run_erk_env(&["hook", "--redact", "--state-dir", state], text.as_bytes(), &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let ho = &parsed["hookSpecificOutput"];
    assert_eq!(ho["hookEventName"], "PreToolUse");
    assert_eq!(ho["permissionDecision"], "ask");
    let command = ho["updatedInput"]["command"].as_str().expect("command");
    assert!(command.starts_with("run [ERK:known:") && command.ends_with("] now"), "redacted: {command}");
    assert_eq!(ho["updatedInput"]["timeout"], 5000);
    assert_no_secret_in_output(&out, &err, &secret, "hook known redact");
    assert!(!String::from_utf8_lossy(&out).contains("hook-label"), "label stays out of redacted output");

    // An absent store directory behaves as builtins only and is never created.
    let absent = dir.join("absent-state");
    let absent_str = absent.to_str().expect("utf-8 path");
    let known_only = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": format!("please {secret}")});
    let known_text = serde_json::to_string(&known_only).expect("serialize");
    let (code, out, err) = run_erk_env(&["hook", "--state-dir", absent_str], known_text.as_bytes(), &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "known-only phrase must not match without the store: {}", String::from_utf8_lossy(&out));
    assert!(!absent.exists(), "hook must not create the state directory");

    let builtin = serde_json::json!({"hook_event_name": "UserPromptSubmit", "prompt": format!("token {}", github_token())});
    let builtin_text = serde_json::to_string(&builtin).expect("serialize");
    let (code, out, err) = run_erk_env(&["hook", "--state-dir", absent_str], builtin_text.as_bytes(), &[]);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(parsed["decision"], "block");
}

#[test]
fn hook_store_errors_fail_closed_with_exit_two_and_empty_stdout() {
    let dir = known_scratch("hook-store-errors");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("ij");
    let env = [("ERK_E2E_KNOWN_HOOK_ERR", secret.as_str())];
    let (code, _, err) = run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_HOOK_ERR"], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let key_path = dir.join("key");
    let key_bytes = std::fs::read(&key_path).expect("read key");
    std::fs::remove_file(&key_path).expect("remove key");

    let input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": format!("echo {secret}")},
    });
    let text = serde_json::to_string(&input).expect("serialize");
    for extra in [&[][..], &["--redact"][..]] {
        let mut args = vec!["hook", "--state-dir", state];
        args.extend_from_slice(extra);
        let (code, out, err) = run_erk_env(&args, text.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{extra:?} missing key: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{extra:?} wrote stdout on error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{extra:?} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "hook missing key");
        assert!(!key_path.exists(), "{extra:?} created a new key instead of failing closed");
    }

    std::fs::write(&key_path, &key_bytes).expect("restore key");
    std::fs::write(dir.join("known.json"), b"not json").expect("write malformed store");
    for extra in [&[][..], &["--redact"][..]] {
        let mut args = vec!["hook", "--state-dir", state];
        args.extend_from_slice(extra);
        let (code, out, err) = run_erk_env(&args, text.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{extra:?} malformed store: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{extra:?} wrote stdout on error: {}", String::from_utf8_lossy(&out));
        assert!(!err.is_empty(), "{extra:?} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "hook malformed store");
        assert!(!String::from_utf8_lossy(&err).contains("not json"), "stderr quoted the store: {}", String::from_utf8_lossy(&err));
    }
}

#[test]
fn hook_decodes_json_escapes_and_redacts_object_keys_keeping_valid_json() {
    let secret = github_token();
    let rest = &secret[1..];
    let escaped = format!("\\u0067{rest}");
    let raw = format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"echo {escaped} and \"quoted\"","timeout":7,"ok":true,"nothing":null,"items":[1,2.5,"{escaped}"]}}}}"#
    );

    let (code, out, err) = run_erk(&["hook"], raw.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_no_secret_in_output(&out, &err, &secret, "escaped default");
    assert!(!String::from_utf8_lossy(&out).contains("\\u0067"), "input echoed: {}", String::from_utf8_lossy(&out));

    let (code, out, err) = run_erk(&["hook", "--redact"], raw.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let updated = &parsed["hookSpecificOutput"]["updatedInput"];
    let command = updated["command"].as_str().expect("command");
    assert!(command.starts_with("echo [ERK:github-pat:"), "{command}");
    assert!(command.ends_with(" and \"quoted\""), "{command}");
    assert_eq!(updated["timeout"], 7);
    assert_eq!(updated["ok"], true);
    assert!(updated["nothing"].is_null());
    let items = updated["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    assert_eq!(items[0], 1);
    assert_eq!(items[1], 2.5);
    assert!(items[2].as_str().is_some_and(|s| s.starts_with("[ERK:github-pat:")));
    assert_no_secret_in_output(&out, &err, &secret, "escaped redact");

    // A secret in an object key is redacted and the object stays valid JSON with every field.
    let key_input = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {
            format!("env {secret}"): "value",
            "other": format!("token {secret}"),
            "count": 2,
        },
    });
    let text = serde_json::to_string(&key_input).expect("serialize");
    let (code, out, err) = run_erk(&["hook", "--redact"], text.as_bytes());
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let updated = parsed["hookSpecificOutput"]["updatedInput"].as_object().expect("object");
    assert_eq!(updated.len(), 3, "all fields kept: {updated:?}");
    assert_eq!(updated["count"], 2);
    assert!(updated["other"].as_str().is_some_and(|s| s.starts_with("token [ERK:github-pat:")));
    let mut redacted_key = false;
    for (key, value) in updated {
        assert!(!key.contains(&secret), "secret key leaked: {key}");
        if key.starts_with("env [ERK:github-pat:") && key.ends_with(']') {
            assert_eq!(value, "value");
            redacted_key = true;
        }
    }
    assert!(redacted_key, "redacted key missing: {updated:?}");
    assert_no_secret_in_output(&out, &err, &secret, "key redaction");
}

#[test]
fn hook_rejects_invalid_or_non_object_input_with_exit_two_and_no_input_in_errors() {
    let secret = github_token();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("whitespace", b"  \n".to_vec()),
        ("invalid json", format!("{{\"hook_event_name\": \"PreToolUse\" \"note\": \"{secret}\"").into_bytes()),
        ("array", b"[1, 2, 3]".to_vec()),
        ("string", format!("\"{secret}\"").into_bytes()),
        ("missing event", format!("{{\"tool_input\": {{\"command\": \"echo {secret}\"}}}}").into_bytes()),
        ("non-string event", format!("{{\"hook_event_name\": 7, \"cwd\": \"{secret}\"}}").into_bytes()),
    ];
    for (name, input) in &cases {
        for extra in [&[][..], &["--redact"][..]] {
            let mut args = vec!["hook"];
            args.extend_from_slice(extra);
            let (code, out, err) = run_erk(&args, input);
            assert_eq!(code, Some(2), "{name} {extra:?}: stderr {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{name} {extra:?}: stdout on error: {}", String::from_utf8_lossy(&out));
            assert!(!err.is_empty(), "{name} {extra:?}: said nothing on stderr");
            assert_no_secret_in_output(&out, &err, &secret, name);
            let stderr = String::from_utf8_lossy(&err);
            assert!(!stderr.contains("echo"), "{name}: stderr quoted the input: {stderr}");
        }
    }
}

#[test]
fn hook_help_documents_redact_exit_codes_and_the_best_effort_limit() {
    let (code, out, _) = run_erk(&["hook", "--help"], b"");
    assert_eq!(code, Some(0));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("best effort, not a guarantee"), "hook --help: {text}");
    assert!(text.contains("--redact"), "hook --help: {text}");
    assert!(text.contains('0') && text.contains('2'), "hook --help exit codes: {text}");
}

/// A runtime-built GitHub-shaped token with a distinct tag, never a source literal secret.
fn transcript_token(tag: &str) -> String {
    format!("ghp_{}", tag.repeat(12))
}

fn transcript_line(value: &serde_json::Value) -> String {
    serde_json::to_string(value).expect("serialize JSON line")
}

/// A real-shaped Claude Code transcript with four secrets in nested fields, one unusually spaced
/// clean line, one blank line and one clean summary line.
struct TranscriptSample {
    input: String,
    secrets: Vec<String>,
    fields: Vec<(usize, &'static str)>,
}

fn transcript_sample() -> TranscriptSample {
    let s1 = transcript_token("aB3");
    let s2 = transcript_token("cD4");
    let s3 = transcript_token("eF5");
    let s4 = transcript_token("gH6");
    let line1 = serde_json::json!({
        "type": "user",
        "uuid": "u1",
        "parentUuid": null,
        "sessionId": "sess-1",
        "timestamp": "2026-12-15T10:00:00.000Z",
        "cwd": "/home/user/project",
        "message": {
            "role": "user",
            "content": [{"type": "text", "text": format!("Deploy with {s1} today")}],
        },
    });
    let clean_system = r#"  { "type" : "system" , "subtype" : "init" , "count" : 3 , "ok" : true , "nothing" : null }  "#;
    let line4 = serde_json::json!({
        "type": "assistant",
        "uuid": "a1",
        "parentUuid": "u1",
        "sessionId": "sess-1",
        "timestamp": "2026-12-15T10:00:01.000Z",
        "cwd": "/home/user/project",
        "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": format!("Running deploy with {s2}")},
                {
                    "type": "tool_use",
                    "id": "toolu_01",
                    "name": "Bash",
                    "input": {
                        "command": format!("echo {s3} && ./deploy.sh"),
                        "timeout": 120_000,
                        "dry_run": false,
                        "args": [1, 2.5, null, true],
                    },
                },
            ],
        },
    });
    let line5 = serde_json::json!({
        "type": "user",
        "uuid": "u2",
        "parentUuid": "a1",
        "sessionId": "sess-1",
        "timestamp": "2026-12-15T10:00:02.000Z",
        "cwd": "/home/user/project",
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_01", "content": "deploy ok"}],
        },
        "toolUseResult": {
            "stdout": format!("result {s4}\nready"),
            "stderr": "warning: none\n",
            "exitCode": 0,
            "interrupted": false,
        },
    });
    let clean_summary = serde_json::json!({
        "type": "summary",
        "summary": "Nothing to redact in this summary",
        "leafUuid": "a1",
    });
    let lines = vec![
        transcript_line(&line1),
        clean_system.to_owned(),
        String::new(),
        transcript_line(&line4),
        transcript_line(&line5),
        transcript_line(&clean_summary),
    ];
    let mut input = String::new();
    for line in &lines {
        input.push_str(line);
        input.push('\n');
    }
    TranscriptSample {
        input,
        secrets: vec![s1, s2, s3, s4],
        fields: vec![
            (1, "message.content[0].text"),
            (4, "message.content[0].text"),
            (4, "message.content[1].input.command"),
            (5, "toolUseResult.stdout"),
        ],
    }
}

fn assert_no_transcript_secret(out: &[u8], err: &[u8], secrets: &[String], context: &str) {
    for secret in secrets {
        assert_no_secret_in_output(out, err, secret, context);
    }
}

#[test]
fn transcript_redact_redacts_nested_fields_keeps_structure_and_reports_line_and_field() {
    let sample = transcript_sample();
    let dir = scratch("transcript-redact");
    let path = dir.join("transcript.jsonl");
    std::fs::write(&path, &sample.input).expect("write transcript");
    let path_str = path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk(&["redact", "--transcript", path_str], b"");
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_transcript_secret(&out, &err, &sample.secrets, "redact transcript");

    let out_text = String::from_utf8(out.clone()).expect("redacted transcript is UTF-8");
    assert!(out_text.ends_with('\n'), "trailing newline kept");
    let in_chunks: Vec<&[u8]> = sample.input.as_bytes().split(|&b| b == b'\n').collect();
    let out_chunks: Vec<&[u8]> = out.split(|&b| b == b'\n').collect();
    assert_eq!(out_chunks.len(), in_chunks.len(), "same physical lines");
    assert_eq!(out_chunks[1], in_chunks[1], "clean line kept byte-identical");
    assert!(out_chunks[2].is_empty(), "blank line kept");
    assert_eq!(out_chunks[5], in_chunks[5], "clean summary line kept byte-identical");
    for chunk in &out_chunks {
        if !chunk.iter().all(u8::is_ascii_whitespace) {
            let _: serde_json::Value = serde_json::from_slice(chunk)
                .unwrap_or_else(|e| panic!("output line is not JSON ({e}): {}", String::from_utf8_lossy(chunk)));
        }
    }

    let v1: serde_json::Value = serde_json::from_slice(out_chunks[0]).expect("line 1 JSON");
    assert_eq!(v1["type"], "user");
    assert_eq!(v1["uuid"], "u1");
    assert_eq!(v1["parentUuid"], serde_json::Value::Null);
    assert_eq!(v1["message"]["role"], "user");
    let text = v1["message"]["content"][0]["text"].as_str().expect("text");
    assert!(text.starts_with("Deploy with [ERK:github-pat:") && text.ends_with(" today"), "{text}");

    let v4: serde_json::Value = serde_json::from_slice(out_chunks[3]).expect("line 4 JSON");
    let blocks = v4["message"]["content"].as_array().expect("content array");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[1]["type"], "tool_use");
    assert_eq!(blocks[1]["input"]["timeout"], 120_000);
    assert_eq!(blocks[1]["input"]["dry_run"], false);
    assert_eq!(blocks[1]["input"]["args"], serde_json::json!([1, 2.5, null, true]));
    let command = blocks[1]["input"]["command"].as_str().expect("command");
    assert!(command.starts_with("echo [ERK:github-pat:") && command.ends_with(" && ./deploy.sh"), "{command}");

    let v5: serde_json::Value = serde_json::from_slice(out_chunks[4]).expect("line 5 JSON");
    assert_eq!(v5["toolUseResult"]["stderr"], "warning: none\n");
    assert_eq!(v5["toolUseResult"]["exitCode"], 0);
    assert_eq!(v5["toolUseResult"]["interrupted"], false);
    let stdout = v5["toolUseResult"]["stdout"].as_str().expect("stdout");
    assert!(stdout.starts_with("result [ERK:github-pat:") && stdout.ends_with("\nready"), "{stdout}");
    assert!(out_text.contains("[ERK:github-pat:"), "placeholders present");

    let err_text = String::from_utf8_lossy(&err);
    let report: Vec<&str> = err_text.lines().collect();
    assert_eq!(report.len(), sample.fields.len(), "one stderr report line per hit: {err_text}");
    for (report_line, (line, field)) in report.iter().zip(&sample.fields) {
        let prefix = format!("{path_str}:{line}:{field} github-pat [ERK:github-pat:");
        assert!(report_line.starts_with(&prefix) && report_line.ends_with(']'), "report line {report_line:?} lacks {prefix:?}");
    }
}

#[test]
fn transcript_scan_reports_line_and_field_and_clean_transcript_is_silent() {
    let sample = transcript_sample();
    let dir = scratch("transcript-scan");
    let path = dir.join("transcript.jsonl");
    std::fs::write(&path, &sample.input).expect("write transcript");
    let path_str = path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk(&["scan", "--transcript", path_str], b"");
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_transcript_secret(&out, &err, &sample.secrets, "scan transcript");
    let out_text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = out_text.lines().collect();
    assert_eq!(lines.len(), sample.fields.len(), "scan report: {out_text}");
    for (report_line, (line, field)) in lines.iter().zip(&sample.fields) {
        let prefix = format!("{path_str}:{line}:{field} github-pat [ERK:github-pat:");
        assert!(report_line.starts_with(&prefix) && report_line.ends_with(']'), "scan line {report_line:?} lacks {prefix:?}");
    }

    let clean = "{\"type\":\"system\",\"ok\":true}\n   \n\n{\"type\":\"summary\",\"summary\":\"done\"}\n";
    let clean_path = dir.join("clean.jsonl");
    std::fs::write(&clean_path, clean).expect("write clean transcript");
    let clean_str = clean_path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk(&["scan", "--transcript", clean_str], b"");
    assert_eq!(code, Some(0), "clean scan: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "clean scan prints nothing: {}", String::from_utf8_lossy(&out));
    assert!(err.is_empty(), "clean scan stderr: {}", String::from_utf8_lossy(&err));
    let (code, out, err) = run_erk(&["redact", "--transcript", clean_str], b"");
    assert_eq!(code, Some(0), "clean redact: {}", String::from_utf8_lossy(&err));
    assert_eq!(out, clean.as_bytes(), "clean transcript stays byte-identical");
    assert!(err.is_empty(), "clean redact stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn transcript_stdin_dash_and_omitted_file_match_and_json_summary_has_documented_shape() {
    let sample = transcript_sample();
    for command in ["scan", "redact"] {
        let a = run_erk(&[command, "--transcript"], sample.input.as_bytes());
        let b = run_erk(&[command, "--transcript", "-"], sample.input.as_bytes());
        assert_eq!(a.0, Some(1), "{command} omitted: {}", String::from_utf8_lossy(&a.2));
        assert_eq!(b.0, Some(1), "{command} dash: {}", String::from_utf8_lossy(&b.2));
        assert_eq!(
            without_placeholder_digests(&a.1),
            without_placeholder_digests(&b.1),
            "{command} stdout differs between omitted file and '-'"
        );
        assert_eq!(
            without_placeholder_digests(&a.2),
            without_placeholder_digests(&b.2),
            "{command} stderr differs between omitted file and '-'"
        );
        assert_no_transcript_secret(&a.1, &a.2, &sample.secrets, command);
        assert_no_transcript_secret(&b.1, &b.2, &sample.secrets, command);
    }

    // Stdin scan reports source `-`; redact keeps the transcript on stdout and the report on stderr.
    let (code, out, err) = run_erk(&["scan", "--transcript"], sample.input.as_bytes());
    assert_eq!(code, Some(1));
    assert!(String::from_utf8_lossy(&out).starts_with("-:1:message.content[0].text github-pat [ERK:github-pat:"));
    assert!(err.is_empty(), "scan stdin stderr: {}", String::from_utf8_lossy(&err));
    let (code, out, err) = run_erk(&["redact", "--transcript"], sample.input.as_bytes());
    assert_eq!(code, Some(1));
    let _: serde_json::Value =
        serde_json::from_slice(out.split(|&b| b == b'\n').next().expect("first line")).expect("redacted stdout is JSONL");
    assert!(String::from_utf8_lossy(&err).starts_with("-:1:message.content[0].text github-pat [ERK:github-pat:"));

    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript", "--json"], sample.input.as_bytes());
        assert_eq!(code, Some(1), "{command} json: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty(), "{command} json stderr: {}", String::from_utf8_lossy(&err));
        assert_no_transcript_secret(&out, &err, &sample.secrets, "transcript json");
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("summary is valid JSON");
        assert_eq!(summary["version"], 1);
        assert_eq!(summary["source"], serde_json::Value::Null);
        assert_eq!(summary["count"], 4);
        let findings = summary["findings"].as_array().expect("findings array");
        assert_eq!(findings.len(), 4);
        for (finding, (line, field)) in findings.iter().zip(&sample.fields) {
            assert_eq!(finding["line"].as_u64(), Some(u64::try_from(*line).expect("line fits u64")));
            assert_eq!(finding["field"], *field);
            assert_eq!(finding["kind"], "github-pat");
            let placeholder = finding["placeholder"].as_str().expect("placeholder");
            assert!(placeholder.starts_with("[ERK:github-pat:") && placeholder.ends_with(']'), "{placeholder}");
            assert!(finding.get("label").is_none(), "builtin finding has no label");
            assert!(finding.get("start").is_none() && finding.get("end").is_none(), "transcript findings use line/field");
        }
    }

    // A file source is echoed escaped in the JSON summary, and a field path with quotes and
    // backslashes stays valid JSON.
    let dir = scratch("transcript-json");
    let path = json_source_path(&dir, "jsonl");
    let secret = transcript_token("jK8");
    std::fs::write(&path, sample.input.as_bytes()).expect("write transcript");
    let path_str = path.to_str().expect("utf-8 path");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript", "--json", path_str], b"");
        assert_eq!(code, Some(1), "{command}: {}", String::from_utf8_lossy(&err));
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("summary is valid JSON");
        assert_eq!(summary["source"], path_str);
    }
    let escaped_key = serde_json::json!({"weird\"key\\path": format!("token {secret}")});
    let escaped_input = format!("{}\n", transcript_line(&escaped_key));
    let (code, out, err) = run_erk(&["scan", "--transcript", "--json"], escaped_input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "escaped field path");
    let summary: serde_json::Value = serde_json::from_slice(&out).expect("summary is valid JSON");
    assert_eq!(summary["findings"][0]["field"], "weird\"key\\path");
    assert_eq!(summary["count"], 1);

    // Clean json summaries have count 0 and no findings, with exit 0.
    let clean = "{\"type\":\"summary\",\"summary\":\"nothing\"}\n";
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript", "--json"], clean.as_bytes());
        assert_eq!(code, Some(0), "{command} clean json: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty(), "{command} clean json stderr: {}", String::from_utf8_lossy(&err));
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("clean summary is valid JSON");
        assert_eq!(summary["version"], 1);
        assert_eq!(summary["source"], serde_json::Value::Null);
        assert_eq!(summary["count"], 0);
        assert_eq!(summary["findings"], serde_json::json!([]));
    }
}

#[test]
fn transcript_redaction_is_idempotent_and_second_scan_is_clean() {
    let sample = transcript_sample();
    let (code, once, err) = run_erk(&["redact", "--transcript"], sample.input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let (code, twice, err2) = run_erk(&["redact", "--transcript"], &once);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err2));
    assert_eq!(twice, once, "redacting redacted transcript changes nothing");
    assert!(err2.is_empty(), "second redact stderr: {}", String::from_utf8_lossy(&err2));
    let (code, out, err) = run_erk(&["scan", "--transcript"], &once);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "second scan is clean: {}", String::from_utf8_lossy(&out));
}

#[test]
fn transcript_errors_fail_closed_and_name_only_path_and_line() {
    let secret = transcript_token("lM9");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript"], b"");
        assert_eq!(code, Some(0), "{command} empty: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty() && err.is_empty(), "{command} empty wrote output");
        let (code, out, err) = run_erk(&[command, "--transcript", "--json"], b"");
        assert_eq!(code, Some(0), "{command} empty json: {}", String::from_utf8_lossy(&err));
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("empty summary is valid JSON");
        assert_eq!(summary["count"], 0);
        assert_eq!(summary["findings"], serde_json::json!([]));
        assert!(err.is_empty(), "{command} empty json stderr: {}", String::from_utf8_lossy(&err));
    }

    let marker = "not-a-secret-marker";
    let malformed = format!(
        "{{\"type\":\"user\",\"message\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{secret}\"}}]}}}}\n{{\"type\":\"assistant\",\"text\":\"{marker} {secret}\"\n{{\"type\":\"summary\",\"summary\":\"ok\"}}\n"
    );
    for command in ["scan", "redact"] {
        for extra in [&[][..], &["--json"][..]] {
            let mut args = vec![command, "--transcript"];
            args.extend_from_slice(extra);
            let (code, out, err) = run_erk(&args, malformed.as_bytes());
            assert_eq!(code, Some(2), "{command} {extra:?}: stderr {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{command} {extra:?}: stdout on parse error: {}", String::from_utf8_lossy(&out));
            let stderr = String::from_utf8_lossy(&err);
            assert!(stderr.contains("line 2"), "{command} {extra:?}: stderr names line 2: {stderr}");
            assert!(!stderr.contains(marker), "{command} {extra:?}: stderr quoted content: {stderr}");
            assert_no_secret_in_output(&out, &err, &secret, "malformed transcript");
        }
    }
    let dir = scratch("transcript-errors");
    let bad_path = dir.join("bad.jsonl");
    std::fs::write(&bad_path, &malformed).expect("write malformed transcript");
    let bad_str = bad_path.to_str().expect("utf-8 path");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript", bad_str], b"");
        assert_eq!(code, Some(2), "{command} file: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} file wrote stdout on error");
        let stderr = String::from_utf8_lossy(&err);
        assert!(stderr.contains(bad_str) && stderr.contains("line 2"), "{command} file error: {stderr}");
        assert!(!stderr.contains(marker), "{command} file error quoted content: {stderr}");
        assert_no_secret_in_output(&out, &err, &secret, "malformed transcript file");
    }

    let mut invalid_utf8 = format!("{{\"type\":\"user\",\"text\":\"{secret}\"}}\n{{\"type\":\"user\",\"text\":\"").into_bytes();
    invalid_utf8.extend_from_slice(secret.as_bytes());
    invalid_utf8.push(0xff);
    invalid_utf8.extend_from_slice(b"\"}\n");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--transcript"], &invalid_utf8);
        assert_eq!(code, Some(2), "{command} invalid UTF-8: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on invalid UTF-8: {}", String::from_utf8_lossy(&out));
        let stderr = String::from_utf8_lossy(&err);
        assert!(stderr.contains("line 2"), "{command} invalid UTF-8 names line 2: {stderr}");
        assert!(!stderr.contains("user") && !stderr.contains(secret.as_str()), "{command} invalid UTF-8 quoted content: {stderr}");
        assert_no_secret_in_output(&out, &err, &secret, "invalid UTF-8 transcript");
    }
}

#[test]
fn transcript_matches_known_secrets_with_state_dir_and_fails_closed_on_store_errors() {
    let dir = known_scratch("transcript-known");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("tx");
    let label = "transcript-label";
    let env = [("ERK_E2E_KNOWN_TRANSCRIPT", secret.as_str())];
    let (code, _, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_TRANSCRIPT", "--label", label], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&[], &err, &secret, "known add");

    let line = serde_json::json!({
        "type": "user",
        "message": {"role": "user", "content": [{"type": "text", "text": format!("use {secret} now")}]},
    });
    let input = format!("{}\n", transcript_line(&line));
    let field = "message.content[0].text";

    let (code, out, err) = run_erk_env(&["scan", "--transcript", "--state-dir", state], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    let prefix = format!("-:1:{field} known [ERK:known:");
    assert!(text.starts_with(&prefix), "scan known: {text}");
    assert!(text.contains(&format!("] label {label}\n")), "label in report: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "transcript scan known");

    let (code, out, err) = run_erk_env(&["redact", "--transcript", "--state-dir", state], input.as_bytes(), &[]);
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("redacted line is JSON");
    let redacted = parsed["message"]["content"][0]["text"].as_str().expect("text");
    assert!(redacted.starts_with("use [ERK:known:") && redacted.ends_with("] now"), "{redacted}");
    assert!(!String::from_utf8_lossy(&out).contains(label), "label stays out of redacted output");
    let err_text = String::from_utf8_lossy(&err);
    assert!(err_text.starts_with(&prefix), "redact known report: {err_text}");
    assert!(err_text.contains(&format!("] label {label}\n")), "label in stderr report: {err_text}");
    assert_no_secret_in_output(&out, &err, &secret, "transcript redact known");

    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env(&[command, "--transcript", "--json", "--state-dir", state], input.as_bytes(), &[]);
        assert_eq!(code, Some(1), "{command} known json: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty(), "{command} known json stderr: {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, "transcript known json");
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("summary is valid JSON");
        assert_eq!(summary["count"], 1);
        let finding = &summary["findings"][0];
        assert_eq!(finding["line"], 1);
        assert_eq!(finding["field"], field);
        assert_eq!(finding["kind"], "known");
        assert!(finding["placeholder"].as_str().is_some_and(|p| p.starts_with("[ERK:known:")));
        assert_eq!(finding["label"], label);
    }

    let absent = dir.join("absent-state");
    let absent_str = absent.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk_env(&["scan", "--transcript", "--state-dir", absent_str], input.as_bytes(), &[]);
    assert_eq!(code, Some(0), "known-only phrase without store: {}", String::from_utf8_lossy(&err));
    assert!(out.is_empty(), "no built-in hit without store: {}", String::from_utf8_lossy(&out));
    assert!(!absent.exists(), "transcript mode must not create the state directory");

    let key_path = dir.join("key");
    let key_bytes = std::fs::read(&key_path).expect("read key");
    std::fs::remove_file(&key_path).expect("remove key");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env(&[command, "--transcript", "--state-dir", state], input.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{command} missing key: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on for missing key");
        assert!(!err.is_empty(), "{command} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "transcript missing key");
        assert!(!key_path.exists(), "{command} created a new key instead of failing closed");
    }
    std::fs::write(&key_path, &key_bytes).expect("restore key");
    std::fs::write(dir.join("known.json"), b"not json").expect("write malformed store");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk_env(&[command, "--transcript", "--state-dir", state], input.as_bytes(), &[]);
        assert_eq!(code, Some(2), "{command} malformed store: stderr {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on malformed store");
        assert!(!err.is_empty(), "{command} said nothing on stderr");
        assert_no_secret_in_output(&out, &err, &secret, "transcript malformed store");
        assert!(!String::from_utf8_lossy(&err).contains("not json"), "stderr quoted the store");
    }
}

#[test]
fn transcript_redacts_object_keys_and_reports_safe_paths() {
    let secret = transcript_token("nP0");
    let line = serde_json::json!({format!("env {secret}"): "keep-me", "other": "plain"});
    let input = format!("{}\n", transcript_line(&line));
    let (code, out, err) = run_erk(&["redact", "--transcript"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "transcript key redaction");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("redacted key line is JSON");
    let object = parsed.as_object().expect("object");
    assert_eq!(object.len(), 2, "all fields kept: {object:?}");
    assert_eq!(object["other"], "plain");
    let mut redacted_key = false;
    for (key, value) in object {
        assert!(!key.contains(&secret), "secret leaked in key: {key}");
        if key.starts_with("env [ERK:github-pat:") && key.ends_with(']') {
            assert_eq!(value, "keep-me");
            redacted_key = true;
        }
    }
    assert!(redacted_key, "redacted key missing: {object:?}");

    let (code, out, err) = run_erk(&["scan", "--transcript"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("-:1:env [ERK:github-pat:") && text.contains(" github-pat [ERK:github-pat:"), "scan key: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "transcript key scan");

    // A literal placeholder-like key and a hit value keep every field in valid JSON.
    let literal = "[ERK:github-pat:0123abcd]";
    let line = serde_json::json!({literal: "literal", "value": format!("echo {secret}"), "count": 2});
    let input = format!("{}\n", transcript_line(&line));
    let (code, out, err) = run_erk(&["redact", "--transcript"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "transcript literal placeholder key");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("line is JSON");
    assert_eq!(parsed[literal], "literal");
    assert_eq!(parsed["count"], 2);
    assert!(parsed["value"].as_str().is_some_and(|v| v.starts_with("echo [ERK:github-pat:")));
}

#[test]
fn scan_and_redact_help_document_transcript_behavior_and_best_effort_limit() {
    for command in ["scan", "redact"] {
        let (code, out, _) = run_erk(&[command, "--help"], b"");
        assert_eq!(code, Some(0), "{command} --help");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("--transcript"), "{command} help mentions --transcript: {text}");
        assert!(text.contains("best effort, not a guarantee"), "{command} help best effort: {text}");
        assert!(text.contains('0') && text.contains('1') && text.contains('2'), "{command} help exit codes: {text}");
    }
}

/// A runtime-built GitHub-shaped token with a distinct tag, never a source literal secret.
fn structured_token(tag: &str) -> String {
    format!("ghp_{}", tag.repeat(12))
}

#[test]
fn log_scan_reports_line_and_column_and_redact_preserves_lines_crlf_and_long_lines() {
    let first = structured_token("aB1");
    let second = structured_token("cD2");
    let long_prefix = "x".repeat(300 * 1024);
    let input = format!("alpha\nbeta\r\ntoken {first} tail\r\n{long_prefix} {second}");
    let second_col = long_prefix.len() + 2;

    let (code, out, err) = run_erk(&["scan", "--log"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &first, "scan --log");
    assert_no_secret_in_output(&out, &err, &second, "scan --log");
    let text = String::from_utf8_lossy(&out);
    let report: Vec<&str> = text.lines().collect();
    assert_eq!(report.len(), 2, "one report line per hit: {text}");
    assert!(report[0].starts_with("-:3:7 github-pat [ERK:github-pat:"), "line 3 report: {}", report[0]);
    assert!(report[0].ends_with(']'), "placeholder closed: {}", report[0]);
    assert!(report[1].starts_with(&format!("-:4:{second_col} github-pat [ERK:github-pat:")), "line 4 report: {}", report[1]);
    assert!(report[1].ends_with(']'), "placeholder closed: {}", report[1]);

    let (code, out, err) = run_erk(&["redact", "--log"], input.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &first, "redact --log");
    assert_no_secret_in_output(&out, &err, &second, "redact --log");
    let out_text = String::from_utf8(out.clone()).expect("redacted log is UTF-8");
    assert_eq!(out_text.matches('\n').count(), input.matches('\n').count(), "newline count preserved");
    assert!(
        out_text.ends_with(']'),
        "final line keeps no newline and ends with a placeholder: {}",
        &out_text[out_text.len().saturating_sub(40)..]
    );
    let out_lines: Vec<&str> = out_text.split('\n').collect();
    let in_lines: Vec<&str> = input.split('\n').collect();
    assert_eq!(out_lines.len(), in_lines.len(), "physical line count preserved");
    assert_eq!(out_lines[0], in_lines[0], "clean line byte-identical");
    assert_eq!(out_lines[1], in_lines[1], "clean CRLF line byte-identical");
    assert!(out_lines[2].starts_with("token [ERK:github-pat:") && out_lines[2].ends_with(" tail\r"), "CRLF hit line: {:?}", out_lines[2]);
    assert!(
        out_lines[3].starts_with(&format!("{long_prefix} [ERK:github-pat:")) && out_lines[3].ends_with(']'),
        "long hit line kept whole"
    );

    let (code, again, err) = run_erk(&["redact", "--log"], &out);
    assert_eq!(code, Some(0), "second redact stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "second redact stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(again, out, "redacting a redacted log changes nothing");
    let (code, scan_again, err) = run_erk(&["scan", "--log"], &out);
    assert_eq!(code, Some(0), "second scan stderr: {}", String::from_utf8_lossy(&err));
    assert!(scan_again.is_empty(), "second scan is clean: {}", String::from_utf8_lossy(&scan_again));
}

/// A made-up P-256 key in PKCS#8. Its first line is mostly the same in every such key, so the entropy
/// detector alone lets it pass, though the line ends with a part of the secret number.
fn private_key_lines() -> [String; 5] {
    [
        "-----BEGIN PRIVATE KEY-----".to_owned(),
        format!("MIG{}{}", "HAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg", "aB3xK9".repeat(3).get(..16).expect("16")),
        "Zk7Qw2Lp".repeat(8),
        "Tn4Vb8Hs".repeat(7),
        "-----END PRIVATE KEY-----".to_owned(),
    ]
}

#[test]
fn a_private_key_leaves_no_line_in_a_log_or_a_diff() {
    let key = private_key_lines();
    let all = |before: &str| key.iter().map(|line| format!("{before}{line}\n")).collect::<String>();
    let header = "diff --git a/k.yml b/k.yml\n--- a/k.yml\n+++ b/k.yml\n";
    for (flag, before, text) in [
        ("--log", "", format!("start\n{}end\n", all(""))),
        ("--log", "10:00:01 ", format!("10:00:00 start\n{}10:00:02 end\n", all("10:00:01 "))),
        ("--diff", "+  ", format!("{header}@@ -1 +1,6 @@\n key: |\n{}", all("+  "))),
        ("--diff", "-", format!("{header}@@ -1,6 +1 @@\n key: |\n{}", all("-"))),
        ("--diff", " ", format!("{header}@@ -1,5 +1,6 @@\n+key: |\n{}", all(" "))),
    ] {
        let (code, out, err) = run_erk(&["redact", flag], text.as_bytes());
        assert_eq!(code, Some(1), "{flag} {before:?}: {}", String::from_utf8_lossy(&err));
        let out = String::from_utf8(out).expect("UTF-8");
        let (redacted, input): (Vec<&str>, Vec<&str>) = (out.lines().collect(), text.lines().collect());
        assert_eq!(redacted.len(), input.len(), "{flag} {before:?}: one line for each");
        for (redacted, input) in redacted.iter().zip(input) {
            match key.iter().find(|line| input.ends_with(line.as_str())) {
                Some(_) => assert!(redacted.starts_with(&format!("{before}[ERK:private-key-block:")), "{flag}: {redacted}"),
                None => assert_eq!(*redacted, input, "{flag}"),
            }
        }
        let (code, again, _) = run_erk(&["redact", flag], out.as_bytes());
        assert_eq!((code, again), (Some(0), out.into_bytes()), "{flag} {before:?}: redacting again changes nothing");
    }
}

/// Its lines look like secrets one by one. A line of it on the other side of a diff is read as before.
#[test]
fn a_certificate_is_no_hit_in_a_log_a_diff_or_a_list_of_lines() {
    let [_, _, second, third, _] = private_key_lines();
    let mix = |line: &str, by: usize| line.chars().cycle().step_by(by).take(64).collect::<String>();
    let letters: String = ('a'..='z').chain('0'..='9').chain('A'..='Z').collect();
    let body = [mix(&letters, 17), mix(&letters, 23), format!("{}{}", &second[..32], &third[..32])];
    let cert: Vec<String> = std::iter::once("-----BEGIN CERTIFICATE-----")
        .chain(body.iter().map(String::as_str))
        .chain(["-----END CERTIFICATE-----"])
        .map(str::to_owned)
        .collect();
    let all = |before: &str| cert.iter().map(|line| format!("{before}{line}\n")).collect::<String>();
    let header = "diff --git a/c.yml b/c.yml\n--- a/c.yml\n+++ b/c.yml\n";
    for (flag, text) in [
        ("--log", all("")),
        ("--log", all("10:00:01 ")),
        ("--diff", format!("{header}@@ -1 +1,6 @@\n ca: |\n{}", all("+  "))),
        ("--diff", format!("{header}@@ -1,5 +0,0 @@\n{}", all("-"))),
        ("--diff", format!("{header}@@ -1,5 +1,6 @@\n+ca: |\n{}", all(" "))),
    ] {
        let (code, out, _) = run_erk(&["redact", flag], text.as_bytes());
        assert_eq!((code, String::from_utf8_lossy(&out).as_ref()), (Some(0), text.as_str()), "{flag}");
    }
    let lines: Vec<String> = cert.iter().map(|line| format!("+{line}")).collect();
    let entry = format!("{}\n", serde_json::json!({"toolUseResult": {"structuredPatch": [{"oldStart": 1, "lines": lines}]}}));
    let (code, out, _) = run_erk(&["redact", "--transcript"], entry.as_bytes());
    assert_eq!((code, String::from_utf8_lossy(&out).as_ref()), (Some(0), entry.as_str()));

    let cut = format!("{header}@@ -1,2 +1,2 @@\n {}\n+{}\n-{}\n", cert[0], cert[1], cert[4]);
    let (code, out, _) = run_erk(&["redact", "--diff"], cut.as_bytes());
    assert_eq!(code, Some(1));
    assert!(!String::from_utf8_lossy(&out).contains(&cert[1]));
}

/// A patch in a transcript, and in the hook's input, is a list of lines.
#[test]
fn a_private_key_leaves_no_line_in_a_list_of_lines() {
    let key = private_key_lines();
    let lines: Vec<String> = key.iter().map(|line| format!("+{line}")).collect();
    let entry = serde_json::json!({"toolUseResult": {"structuredPatch": [{"oldStart": 1, "lines": lines}]}});
    let (code, out, err) = run_erk(&["redact", "--transcript"], format!("{entry}\n").as_bytes());
    assert_eq!(code, Some(1), "{}", String::from_utf8_lossy(&err));
    let out: serde_json::Value = serde_json::from_slice(&out).expect("JSON");
    let redacted = out["toolUseResult"]["structuredPatch"][0]["lines"].as_array().expect("lines").clone();
    assert_eq!(redacted.len(), 5);
    for line in &redacted {
        assert!(line.as_str().is_some_and(|line| line.contains("[ERK:private-key-block:")), "{redacted:?}");
    }

    let input = serde_json::json!({"hook_event_name": "PostToolUse", "tool_response": {"lines": lines}});
    let (code, out, err) = run_erk(&["hook", "--redact"], input.to_string().as_bytes());
    assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&err));
    let out = String::from_utf8(out).expect("UTF-8");
    assert_eq!(out.matches("[ERK:private-key-block:").count(), 5, "{out}");
    assert!(key.iter().all(|line| !out.contains(line.as_str())), "{out}");
}

/// Both sides of a key that was replaced are redacted, each marker kept.
#[test]
fn a_private_key_replaced_in_a_diff_leaves_no_line_of_either() {
    let [begin, first, second, third, end] = private_key_lines();
    let old = [&second, &third].map(|line| line.chars().rev().collect::<String>());
    let diff = format!(
        "diff --git a/k b/k\n--- a/k\n+++ b/k\n@@ -1,5 +1,5 @@\n {begin}\n-{first}\n-{}\n-{}\n+{first}\n+{second}\n+{third}\n {end}\n",
        old[0], old[1]
    );
    let (code, out, _) = run_erk(&["redact", "--diff"], diff.as_bytes());
    assert_eq!(code, Some(1));
    let out = String::from_utf8(out).expect("UTF-8");
    let markers: String = out.lines().skip(4).filter(|line| line.contains("[ERK:private-key-block:")).map(|line| &line[..1]).collect();
    assert_eq!(markers, " ---+++ ", "{out}");
    assert!([&first, &second, &third, &old[0], &old[1]].iter().all(|line| !out.contains(line.as_str())), "{out}");
}

#[test]
fn log_clean_input_and_json_summary_shape_and_source_escaping() {
    let clean = b"nothing here\nsecond line\n";
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--log"], clean);
        assert_eq!(code, Some(0), "{command} clean: {}", String::from_utf8_lossy(&err));
        if command == "scan" {
            assert!(out.is_empty(), "clean scan prints nothing: {}", String::from_utf8_lossy(&out));
        } else {
            assert_eq!(out, clean, "clean redact is byte-identical");
        }
    }

    let secret = structured_token("jK8");
    let input = format!("one\nx {secret}\n");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--log", "--json"], input.as_bytes());
        assert_eq!(code, Some(1), "{command} --log --json: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty(), "{command} json stderr: {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, "log json");
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON summary");
        assert_eq!(summary["version"], 1);
        assert_eq!(summary["source"], serde_json::Value::Null);
        assert_eq!(summary["count"], 1);
        let findings = summary["findings"].as_array().expect("findings array");
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding["path"], serde_json::Value::Null);
        assert_eq!(finding["line"], 2);
        assert_eq!(finding["column"], 3);
        assert_eq!(finding["kind"], "github-pat");
        assert!(finding["placeholder"].as_str().is_some_and(|p| p.starts_with("[ERK:github-pat:") && p.ends_with(']')));
        assert!(finding.get("label").is_none(), "builtin finding has no label");
        assert!(finding.get("start").is_none() && finding.get("end").is_none(), "structured findings use line/column");
    }

    let dir = scratch("log-json");
    let path = json_source_path(&dir, "log");
    std::fs::write(&path, format!("clean\nvalue {secret}\n")).expect("write log");
    let path_str = path.to_str().expect("utf-8 path");
    let (code, out, err) = run_erk(&["scan", "--log", "--json", path_str], b"");
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "log json file");
    let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON summary");
    assert_eq!(summary["source"], path_str);
    assert_eq!(summary["findings"][0]["line"], 2);
    assert_eq!(summary["findings"][0]["column"], 7);
    assert_eq!(summary["findings"][0]["path"], serde_json::Value::Null);

    let (code, out, err) = run_erk(&["redact", "--log", "--json"], b"clean\n");
    assert_eq!(code, Some(0), "clean json stderr: {}", String::from_utf8_lossy(&err));
    let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid clean JSON");
    assert_eq!(summary["count"], 0);
    assert_eq!(summary["findings"], serde_json::json!([]));
}

fn diff_line_report(path: &str, line: usize, column: usize, kind: &str) -> String {
    format!("-:{path}:{line}:{column} {kind} [ERK:{kind}:")
}

fn sample_multi_file_diff() -> (String, Vec<String>) {
    let ctx = structured_token("aB1");
    let del = structured_token("cD2");
    let add = structured_token("eF3");
    let add2 = structured_token("gH4");
    let new = structured_token("iJ5");
    let gone = structured_token("kL6");
    let diff = [
        "diff --git a/src/app.txt b/src/app.txt".to_owned(),
        "--- a/src/app.txt".to_owned(),
        "+++ b/src/app.txt".to_owned(),
        "@@ -10,4 +10,5 @@".to_owned(),
        format!(" ctx {ctx}"),
        format!("-old {del}"),
        format!("+new {add}"),
        format!("+plus {add2}"),
        " end clean".to_owned(),
        " tail clean".to_owned(),
        "diff --git a/new.txt b/new.txt".to_owned(),
        "--- /dev/null".to_owned(),
        "+++ b/new.txt".to_owned(),
        "@@ -0,0 +1,2 @@".to_owned(),
        "+first line".to_owned(),
        format!("+value {new}"),
        "diff --git a/gone.txt b/gone.txt".to_owned(),
        "--- a/gone.txt".to_owned(),
        "+++ /dev/null".to_owned(),
        "@@ -1,2 +0,0 @@".to_owned(),
        "-first line".to_owned(),
        format!("-old {gone}"),
        "\\ No newline at end of file".to_owned(),
    ]
    .join("\n")
        + "\n";
    (diff, vec![ctx, del, add, add2, new, gone])
}

#[test]
fn diff_scan_reports_path_line_and_column_for_add_delete_and_context_lines() {
    let (diff, secrets) = sample_multi_file_diff();
    let (code, out, err) = run_erk(&["scan", "--diff"], diff.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    for secret in &secrets {
        assert_no_secret_in_output(&out, &err, secret, "scan --diff");
    }
    let text = String::from_utf8_lossy(&out);
    let report: Vec<&str> = text.lines().collect();
    let expected = [
        diff_line_report("src/app.txt", 10, 5, "github-pat"),
        diff_line_report("src/app.txt", 11, 5, "github-pat"),
        diff_line_report("src/app.txt", 11, 5, "github-pat"),
        diff_line_report("src/app.txt", 12, 6, "github-pat"),
        diff_line_report("new.txt", 2, 7, "github-pat"),
        diff_line_report("gone.txt", 2, 5, "github-pat"),
    ];
    assert_eq!(report.len(), expected.len(), "report lines: {text}");
    for (line, prefix) in report.iter().zip(&expected) {
        assert!(line.starts_with(prefix), "report line {line:?} lacks {prefix:?}");
        assert!(line.ends_with(']'), "placeholder closed: {line}");
    }

    let (code, out, err) = run_erk(&["redact", "--diff"], diff.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    for secret in &secrets {
        assert_no_secret_in_output(&out, &err, secret, "redact --diff");
    }
    let out_text = String::from_utf8(out.clone()).expect("redacted diff is UTF-8");
    let in_lines: Vec<&str> = diff.split('\n').collect();
    let out_lines: Vec<&str> = out_text.split('\n').collect();
    assert_eq!(out_lines.len(), in_lines.len(), "line count and prefixes preserved");
    for (i, (before, after)) in in_lines.iter().zip(&out_lines).enumerate() {
        let line_no = i + 1;
        if matches!(line_no, 5 | 6 | 7 | 8 | 16 | 22) {
            assert_eq!(before.as_bytes().first(), after.as_bytes().first(), "prefix preserved on line {line_no}");
            assert!(after.contains("[ERK:github-pat:"), "redacted line {line_no}: {after}");
            assert!(!after.contains("github_pat_") && after.len() >= before.len().min(1), "structure on line {line_no}");
        } else {
            assert_eq!(before, after, "line {line_no} is byte-identical");
        }
    }
    assert!(out_lines[21].starts_with("-old [ERK:github-pat:") && out_lines[21].ends_with(']'), "deleted line redacted");
    assert_eq!(out_lines[22], "\\ No newline at end of file", "no-newline marker preserved");

    let (code, again, err) = run_erk(&["redact", "--diff"], &out);
    assert_eq!(code, Some(0), "second redact stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "second redact stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(again, out, "redacting a redacted diff changes nothing");
    let (code, scan_again, err) = run_erk(&["scan", "--diff"], &out);
    assert_eq!(code, Some(0), "second scan stderr: {}", String::from_utf8_lossy(&err));
    assert!(scan_again.is_empty(), "second scan is clean: {}", String::from_utf8_lossy(&scan_again));

    // Clean diff: silent scan, byte-identical redaction, exit 0.
    let clean = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n old\n";
    let (code, scan_clean, err) = run_erk(&["scan", "--diff"], clean.as_bytes());
    assert_eq!(code, Some(0), "clean diff scan: {}", String::from_utf8_lossy(&err));
    assert!(scan_clean.is_empty(), "clean diff scan prints nothing");
    let (code, redact_clean, err) = run_erk(&["redact", "--diff"], clean.as_bytes());
    assert_eq!(code, Some(0), "clean diff redact: {}", String::from_utf8_lossy(&err));
    assert_eq!(redact_clean, clean.as_bytes());
}

#[test]
fn diff_json_summary_has_path_line_column_and_source() {
    let (diff, secrets) = sample_multi_file_diff();
    let dir = scratch("diff-json");
    let path = json_source_path(&dir, "diff");
    std::fs::write(&path, &diff).expect("write diff");
    let path_str = path.to_str().expect("utf-8 path");
    for (args, expected_source) in
        [(vec!["scan", "--diff", "--json"], serde_json::Value::Null), (vec!["redact", "--diff", "--json"], serde_json::Value::Null)]
    {
        let (code, out, err) = run_erk(&args, diff.as_bytes());
        assert_eq!(code, Some(1), "{args:?}: {}", String::from_utf8_lossy(&err));
        assert!(err.is_empty(), "{args:?} stderr: {}", String::from_utf8_lossy(&err));
        for secret in &secrets {
            assert_no_secret_in_output(&out, &err, secret, "diff json stdin");
        }
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON summary");
        assert_eq!(summary["version"], 1);
        assert_eq!(summary["source"], expected_source);
        assert_eq!(summary["count"], 6);
        let findings = summary["findings"].as_array().expect("findings array");
        let expected = [
            ("src/app.txt", 10u64, 5u64),
            ("src/app.txt", 11, 5),
            ("src/app.txt", 11, 5),
            ("src/app.txt", 12, 6),
            ("new.txt", 2, 7),
            ("gone.txt", 2, 5),
        ];
        assert_eq!(findings.len(), expected.len());
        for (finding, (want_path, want_line, want_col)) in findings.iter().zip(&expected) {
            assert_eq!(finding["path"], *want_path);
            assert_eq!(finding["line"], *want_line);
            assert_eq!(finding["column"], *want_col);
            assert_eq!(finding["kind"], "github-pat");
            assert!(finding["placeholder"].as_str().is_some_and(|p| p.starts_with("[ERK:github-pat:") && p.ends_with(']')));
            assert!(finding.get("label").is_none());
            assert!(finding.get("start").is_none() && finding.get("end").is_none());
        }
    }
    let (code, out, err) = run_erk(&["scan", "--diff", "--json", path_str], b"");
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON summary");
    assert_eq!(summary["source"], path_str);
    assert_eq!(summary["findings"][0]["path"], "src/app.txt");
}

#[test]
#[cfg(unix)]
fn diff_redacted_output_applies_with_git_apply_and_handles_a_huge_line() {
    let secret = structured_token("mN7");
    let huge_secret = structured_token("pQ8");
    let dir = scratch("diff-git-apply");
    let preimage = "alpha\nbeta\ngamma\n";
    std::fs::write(dir.join("notes.txt"), preimage).expect("write preimage");
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "notes.txt"]);
    git(&dir, &["commit", "-qm", "preimage"]);

    let huge = format!("{} {huge_secret}", "y".repeat(300 * 1024));
    let diff = [
        "diff --git a/notes.txt b/notes.txt".to_owned(),
        "--- a/notes.txt".to_owned(),
        "+++ b/notes.txt".to_owned(),
        "@@ -1,3 +1,5 @@".to_owned(),
        " alpha".to_owned(),
        "-beta".to_owned(),
        "+beta updated".to_owned(),
        format!("+token {secret}"),
        format!("+{huge}"),
        " gamma".to_owned(),
    ]
    .join("\n")
        + "\n";

    let (code, out, err) = run_erk(&["redact", "--diff"], diff.as_bytes());
    assert_eq!(code, Some(1), "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty(), "stderr: {}", String::from_utf8_lossy(&err));
    assert_no_secret_in_output(&out, &err, &secret, "git apply redact");
    assert_no_secret_in_output(&out, &err, &huge_secret, "git apply redact huge");
    let out_text = String::from_utf8(out.clone()).expect("redacted diff is UTF-8");
    let in_lines: Vec<&str> = diff.split('\n').collect();
    let out_lines: Vec<&str> = out_text.split('\n').collect();
    assert_eq!(out_lines.len(), in_lines.len(), "diff line count preserved");
    assert_eq!(out_lines[3], "@@ -1,3 +1,5 @@", "hunk header unchanged");
    assert_eq!(out_lines[4], " alpha");
    assert_eq!(out_lines[5], "-beta");
    assert_eq!(out_lines[6], "+beta updated");
    assert_eq!(out_lines[9], " gamma");
    assert!(out_lines[7].starts_with("+token [ERK:github-pat:"), "secret line redacted: {}", out_lines[7]);
    let huge_line = out_lines[8];
    assert!(huge_line.starts_with('+') && huge_line.len() > 300 * 1024, "huge line not truncated: {} bytes", huge_line.len());
    assert!(huge_line.ends_with(']'), "huge line secret redacted at end");

    let redacted_path = dir.join("redacted.diff");
    std::fs::write(&redacted_path, &out).expect("write redacted diff");
    git(&dir, &["apply", "--check", "redacted.diff"]);
    git(&dir, &["apply", "redacted.diff"]);
    let applied = std::fs::read_to_string(dir.join("notes.txt")).expect("read applied file");
    assert!(applied.contains("alpha\nbeta updated\n"), "non-secret change applied: {applied}");
    assert!(applied.contains("[ERK:github-pat:"), "placeholders applied");
    assert!(applied.contains("gamma\n"), "context preserved");
    assert!(!applied.contains(&secret) && !applied.contains(&huge_secret), "no secret applied to the file");
    assert!(applied.lines().any(|l| l.len() > 300 * 1024), "huge line applied whole");
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table of malformed diff cases plus file and empty-input checks")]
fn diff_errors_fail_closed_and_name_only_path_and_line() {
    let secret = structured_token("rS9");
    let marker = "not-a-secret-marker";

    let cases: Vec<(&str, Vec<String>, usize)> = vec![
        (
            "hunk count mismatch",
            vec![
                "diff --git a/f.txt b/f.txt".to_owned(),
                "--- a/f.txt".to_owned(),
                "+++ b/f.txt".to_owned(),
                "@@ -1,3 +1,3 @@".to_owned(),
                format!(" line {secret}"),
                marker.to_owned(),
            ],
            6,
        ),
        (
            "extra content line",
            vec![
                "diff --git a/f.txt b/f.txt".to_owned(),
                "--- a/f.txt".to_owned(),
                "+++ b/f.txt".to_owned(),
                "@@ -1 +1 @@".to_owned(),
                " line".to_owned(),
                format!("+extra {marker} {secret}"),
            ],
            6,
        ),
        (
            "hunk ended early",
            vec![
                "diff --git a/f.txt b/f.txt".to_owned(),
                "--- a/f.txt".to_owned(),
                "+++ b/f.txt".to_owned(),
                "@@ -1,2 +1,2 @@".to_owned(),
                format!(" only {secret}"),
            ],
            5,
        ),
        (
            "malformed hunk header",
            vec![
                "diff --git a/f.txt b/f.txt".to_owned(),
                "--- a/f.txt".to_owned(),
                "+++ b/f.txt".to_owned(),
                "@@ -a,1 +1,1 @@".to_owned(),
                format!(" line {secret}"),
            ],
            4,
        ),
        (
            "content on /dev/null",
            vec![
                "diff --git a/f.txt b/f.txt".to_owned(),
                "--- a/f.txt".to_owned(),
                "+++ /dev/null".to_owned(),
                "@@ -0,0 +1 @@".to_owned(),
                format!("+line {marker} {secret}"),
            ],
            5,
        ),
        ("not a diff", vec![format!("{marker} {secret}")], 1),
        ("hunk without file headers", vec!["@@ -1 +1 @@".to_owned(), format!(" line {secret}")], 1),
    ];

    for (name, lines, want_line) in &cases {
        let input = format!("{}\n", lines.join("\n"));
        for command in ["scan", "redact"] {
            for extra in [&[][..], &["--json"][..]] {
                let mut args = vec![command, "--diff"];
                args.extend_from_slice(extra);
                let (code, out, err) = run_erk(&args, input.as_bytes());
                assert_eq!(code, Some(2), "{name} {command} {extra:?}: stderr {}", String::from_utf8_lossy(&err));
                assert!(out.is_empty(), "{name} {command} {extra:?}: stdout on error: {}", String::from_utf8_lossy(&out));
                let stderr = String::from_utf8_lossy(&err);
                let line_marker = format!("line {want_line}");
                assert!(stderr.contains(&line_marker), "{name} {command} {extra:?}: stderr lacks {line_marker:?}: {stderr}");
                assert!(!stderr.contains(marker), "{name} {command} {extra:?}: stderr quoted content: {stderr}");
                assert!(!stderr.contains(&secret), "{name} {command} {extra:?}: stderr leaked secret: {stderr}");
            }
        }
    }

    // File source errors name the path and line, never content.
    let dir = scratch("diff-errors");
    let bad = format!("diff --git a/f.txt b/f.txt\n--- a/f.txt\n+++ b/f.txt\n@@ -a,1 +1,1 @@\n line {marker} {secret}\n");
    let path = dir.join("bad.diff");
    std::fs::write(&path, &bad).expect("write malformed diff");
    let path_str = path.to_str().expect("utf-8 path");
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--diff", path_str], b"");
        assert_eq!(code, Some(2), "{command} malformed file: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{command} wrote stdout on error");
        let stderr = String::from_utf8_lossy(&err);
        assert!(stderr.contains(path_str) && stderr.contains("line 4"), "{command} file error: {stderr}");
        assert!(!stderr.contains(marker) && !stderr.contains(&secret), "{command} error leaked content: {stderr}");
    }

    // Empty input is clean, including JSON.
    for command in ["scan", "redact"] {
        let (code, out, err) = run_erk(&[command, "--diff"], b"");
        assert_eq!(code, Some(0), "{command} empty: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty() && err.is_empty(), "{command} empty wrote output");
        let (code, out, err) = run_erk(&[command, "--diff", "--json"], b"");
        assert_eq!(code, Some(0), "{command} empty json: {}", String::from_utf8_lossy(&err));
        let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid empty summary");
        assert_eq!(summary["version"], 1);
        assert_eq!(summary["count"], 0);
        assert_eq!(summary["findings"], serde_json::json!([]));
        assert_eq!(summary["source"], serde_json::Value::Null);
    }
}

#[test]
fn log_and_diff_match_known_secrets_with_state_dir_and_fail_closed_on_store_errors() {
    let dir = known_scratch("structured-known");
    let state = dir.to_str().expect("utf-8 path");
    let secret = known_phrase("lm");
    let label = "structured-label";
    let env = [("ERK_E2E_KNOWN_STRUCTURED", secret.as_str())];
    let (code, _, err) =
        run_erk_env(&["known", "--state-dir", state, "add", "--from-env", "ERK_E2E_KNOWN_STRUCTURED", "--label", label], b"", &env);
    assert_eq!(code, Some(0), "stderr: {}", String::from_utf8_lossy(&err));
    let log = format!("value {secret} end\n");
    let diff = [
        "diff --git a/file.txt b/file.txt".to_owned(),
        "--- a/file.txt".to_owned(),
        "+++ b/file.txt".to_owned(),
        "@@ -1 +1 @@".to_owned(),
        "-old".to_owned(),
        format!("+value {secret} end"),
    ]
    .join("\n")
        + "\n";

    let (code, out, err) = run_erk_env(&["scan", "--log", "--state-dir", state], log.as_bytes(), &[]);
    assert_eq!(code, Some(1), "log scan known: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("-:1:7 known [ERK:known:"), "log known report: {text}");
    assert!(text.contains(&format!("] label {label}\n")), "log label suffix: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "log scan known");

    let (code, out, err) = run_erk_env(&["redact", "--log", "--state-dir", state], log.as_bytes(), &[]);
    assert_eq!(code, Some(1), "log redact known: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("value [ERK:known:") && text.ends_with("] end\n"), "log redacted: {text}");
    assert!(!text.contains(label), "label stays out of log output: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "log redact known");

    let (code, out, err) = run_erk_env(&["scan", "--diff", "--state-dir", state], diff.as_bytes(), &[]);
    assert_eq!(code, Some(1), "diff scan known: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("-:file.txt:1:7 known [ERK:known:"), "diff known report: {text}");
    assert!(text.contains(&format!("] label {label}\n")), "diff label suffix: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "diff scan known");

    let (code, out, err) = run_erk_env(&["redact", "--diff", "--state-dir", state], diff.as_bytes(), &[]);
    assert_eq!(code, Some(1), "diff redact known: {}", String::from_utf8_lossy(&err));
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("+value [ERK:known:") && text.contains("] end\n"), "diff redacted: {text}");
    assert!(!text.contains(label), "label stays out of diff output: {text}");
    assert_no_secret_in_output(&out, &err, &secret, "diff redact known");

    for (mode, input) in [("--log", log.as_bytes()), ("--diff", diff.as_bytes())] {
        for command in ["scan", "redact"] {
            let (code, out, err) = run_erk_env(&[command, mode, "--json", "--state-dir", state], input, &[]);
            assert_eq!(code, Some(1), "{command} {mode} known json: {}", String::from_utf8_lossy(&err));
            assert!(err.is_empty(), "{command} {mode} json stderr: {}", String::from_utf8_lossy(&err));
            assert_no_secret_in_output(&out, &err, &secret, "structured known json");
            let summary: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON summary");
            assert_eq!(summary["version"], 1);
            assert_eq!(summary["count"], 1);
            let finding = &summary["findings"][0];
            assert_eq!(finding["line"], 1);
            assert_eq!(finding["column"], 7);
            assert_eq!(finding["kind"], "known");
            assert!(finding["placeholder"].as_str().is_some_and(|p| p.starts_with("[ERK:known:")));
            assert_eq!(finding["label"], label);
            if mode == "--log" {
                assert_eq!(finding["path"], serde_json::Value::Null);
            } else {
                assert_eq!(finding["path"], "file.txt");
            }
        }
    }

    let absent = dir.join("absent-state");
    let absent_str = absent.to_str().expect("utf-8 path");
    for (mode, input) in [("--log", log.as_bytes()), ("--diff", diff.as_bytes())] {
        let (code, out, err) = run_erk_env(&["scan", mode, "--state-dir", absent_str], input, &[]);
        assert_eq!(code, Some(0), "{mode} without store: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{mode} matched a known phrase without a store");
        assert!(!absent.exists(), "{mode} created the state directory");
    }

    let key_path = dir.join("key");
    let key_bytes = std::fs::read(&key_path).expect("read key");
    std::fs::remove_file(&key_path).expect("remove key");
    for (mode, input) in [("--log", log.as_bytes()), ("--diff", diff.as_bytes())] {
        for command in ["scan", "redact"] {
            let (code, out, err) = run_erk_env(&[command, mode, "--state-dir", state], input, &[]);
            assert_eq!(code, Some(2), "{command} {mode} missing key: {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{command} {mode} wrote stdout on missing key");
            assert!(!err.is_empty(), "{command} {mode} said nothing on stderr");
            assert_no_secret_in_output(&out, &err, &secret, "structured missing key");
            assert!(!key_path.exists(), "{command} {mode} recreated the key");
        }
    }
    std::fs::write(&key_path, &key_bytes).expect("restore key");
    std::fs::write(dir.join("known.json"), b"not json").expect("write malformed store");
    for (mode, input) in [("--log", log.as_bytes()), ("--diff", diff.as_bytes())] {
        let (code, out, err) = run_erk_env(&["scan", mode, "--state-dir", state], input, &[]);
        assert_eq!(code, Some(2), "{mode} malformed store: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty(), "{mode} wrote stdout on malformed store");
        assert!(!String::from_utf8_lossy(&err).contains("not json"), "{mode} quoted the store: {}", String::from_utf8_lossy(&err));
        assert_no_secret_in_output(&out, &err, &secret, "structured malformed store");
    }
}

#[test]
fn diff_and_log_flags_conflict_and_help_documents_them() {
    for command in ["scan", "redact"] {
        for pair in [["--diff", "--log"], ["--diff", "--transcript"], ["--log", "--transcript"]] {
            let (code, out, err) = run_erk(&[command, pair[0], pair[1]], b"");
            assert_eq!(code, Some(2), "{command} {pair:?}: stderr {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty(), "{command} {pair:?} wrote stdout on usage error");
            assert!(!err.is_empty(), "{command} {pair:?} said nothing on stderr");
        }
        let (code, out, _) = run_erk(&[command, "--help"], b"");
        assert_eq!(code, Some(0), "{command} --help");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("--diff") && text.contains("--log"), "{command} help mentions --diff/--log: {text}");
        assert!(text.contains("best effort, not a guarantee"), "{command} help best effort: {text}");
        assert!(text.contains('0') && text.contains('1') && text.contains('2'), "{command} help exit codes: {text}");
    }
}
