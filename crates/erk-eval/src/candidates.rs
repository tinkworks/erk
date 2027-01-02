//! What a classifier is asked about a corpus, as a tot dataset: each string the entropy detector
//! flags, with the context erk hands over and the item's label (`erk-eval candidates`).
//!
//! A negative item gives one `not_secret` example for each flagged string. A positive item gives a
//! `secret` example for each flagged string that overlaps its secret, as erk would cut it; what else
//! is flagged there has no label and is left out. A secret the entropy detector doesn't flag never
//! reaches a classifier, so it gives none and is counted.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::path::Path;

use erk_scan::{CONTEXT_BYTES, Context, Scanner};
use tot_core::dataset::{self, Example, Examples, FORMAT, MANIFEST_FILE, Manifest, Provenance};

use crate::real_corpus::{Item, read_items};

/// The detector whose hits a classifier may drop.
const HIGH_ENTROPY: &str = "high-entropy";
/// The examples' file name in the dataset.
const EXAMPLES_FILE: &str = "examples.jsonl";
/// An item's `source` when its text comes from a generator, as every item without a `source` does.
const MADE_UP: &str = "made-up";

/// The examples of a corpus and the items that gave none.
#[derive(Debug, Default)]
pub struct Candidates {
    pub examples: Vec<Example>,
    /// Some item holds text from a repository, so the dataset is not synthetic.
    pub real: bool,
    /// Positive items whose secret the entropy detector does not flag.
    pub missed: usize,
    /// Negative items in which it flags nothing.
    pub quiet: usize,
}

impl fmt::Display for Candidates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secrets = self.examples.iter().filter(|e| e.label == "secret").count();
        write!(
            f,
            "{} candidates: {secrets} secret, {} not_secret; {} secrets not flagged, {} other items with nothing flagged",
            self.examples.len(),
            self.examples.len().saturating_sub(secrets),
            self.missed,
            self.quiet
        )
    }
}

/// The candidates of `items`, in their order.
pub fn collect(items: &[Item]) -> Result<Candidates, String> {
    let scanner = Scanner::default();
    let mut out = Candidates::default();
    for item in items {
        let text = item.text.as_bytes();
        let scan = scanner.scan(text).map_err(|err| format!("item {}: {err}", item.id))?;
        let flagged = scan.report.findings().iter().filter(|f| f.kind().name() == HIGH_ENTROPY).map(erk_scan::Finding::range);
        let secret = item.secret();
        let mut found = 0_usize;
        for range in flagged.filter(|r| secret.as_ref().is_none_or(|s| r.start < s.end && s.start < r.end)) {
            out.examples.push(example(item, range, found)?);
            found = found.saturating_add(1);
        }
        if found == 0 {
            let count = if secret.is_some() { &mut out.missed } else { &mut out.quiet };
            *count = count.saturating_add(1);
        }
        out.real |= source(item) != MADE_UP;
    }
    Ok(out)
}

fn source(item: &Item) -> &str {
    item.source.as_deref().unwrap_or(MADE_UP)
}

/// One candidate, with its context in the `meta` keys tot reads: `prefix` is the last line of the
/// bytes before it, `surrounding` the bytes on both sides, as tot's `classify` joins them.
fn example(item: &Item, range: Range<usize>, n: usize) -> Result<Example, String> {
    let text = item.text.as_bytes();
    let value = item.text.get(range.clone()).ok_or_else(|| format!("item {}: a finding cuts a character", item.id))?;
    let context = Context::around(text, range, HIGH_ENTROPY, CONTEXT_BYTES);
    let line = context.before.rsplit(|b| matches!(b, b'\n' | b'\r')).next().unwrap_or_default();
    let between: &[u8] = if context.before.is_empty() || context.after.is_empty() { b"" } else { b"\n" };
    let mut meta = BTreeMap::from([
        ("kind", item.kind.clone()),
        ("prefix", String::from_utf8_lossy(line).into_owned()),
        ("source", source(item).to_owned()),
        ("surrounding", String::from_utf8_lossy(&[context.before, between, context.after].concat()).into_owned()),
    ]);
    if let Some(family) = &item.family {
        meta.insert("family", family.clone());
    }
    Ok(Example {
        id: format!("{}-{n}", item.id),
        input: Some(value.to_owned()),
        record: None,
        label: if item.secret().is_some() { "secret" } else { "not_secret" }.to_owned(),
        meta: meta.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    })
}

/// The manifest of the candidates. It holds no date of the run, so the same corpus has the same id.
fn manifest(candidates: &Candidates) -> Result<Manifest, String> {
    let source = "erk-eval candidates over a materialized corpus of tinkworks/erk (corpus/README.md)";
    let mut manifest = Manifest {
        format: FORMAT,
        name: "erk-candidates".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Strings erk's entropy detector flags, with the context a classifier reads.".to_owned(),
        labels: vec!["not_secret".to_owned(), "secret".to_owned()],
        provenance: Provenance {
            source: source.to_owned(),
            synthetic: !candidates.real,
            license: if candidates.real { "each repository's own; never published" } else { "FSL-1.1-ALv2" }.to_owned(),
            labeled_by: "the corpus: every secret is made up, and rules picked the harmless strings".to_owned(),
            created: "2026-12-28".to_owned(),
        },
        schema: None,
        examples: Examples {
            file: EXAMPLES_FILE.to_owned(),
            count: u64::try_from(candidates.examples.len()).map_err(|err| err.to_string())?,
            id: String::new(),
        },
    };
    manifest.examples.id = dataset::version_id(&manifest, &candidates.examples);
    Ok(manifest)
}

/// Writes the dataset to `dir` and returns its id. Text from a repository is only written outside
/// every repository, where nobody can commit it by accident.
pub fn write(candidates: &Candidates, dir: &Path) -> Result<String, String> {
    let at = |err: std::io::Error| format!("{}: {err}", dir.display());
    std::fs::create_dir_all(dir).map_err(at)?;
    if candidates.real {
        dataset::check_outside_repositories(dir).map_err(|err| err.to_string())?;
    }
    let manifest = manifest(candidates)?;
    let json = serde_json::to_string_pretty(&manifest).map_err(|err| err.to_string())?;
    std::fs::write(dir.join(EXAMPLES_FILE), dataset::canonical(&candidates.examples)).map_err(at)?;
    std::fs::write(dir.join(MANIFEST_FILE), json + "\n").map_err(at)?;
    Ok(manifest.examples.id)
}

/// `erk-eval candidates --corpus FILE --out DIR`.
pub fn run(args: impl Iterator<Item = String>) -> Result<String, String> {
    let (mut corpus, mut out) = (None, None);
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--corpus" => corpus = Some(args.next().ok_or("--corpus needs a file")?),
            "--out" => out = Some(args.next().ok_or("--out needs a directory")?),
            _ => return Err(format!("usage: erk-eval candidates --corpus FILE --out DIR (got `{arg}`)")),
        }
    }
    let corpus = corpus.ok_or("candidates needs --corpus FILE")?;
    let out = out.ok_or("candidates needs --out DIR")?;
    let candidates = collect(&read_items(Path::new(&corpus))?)?;
    let id = write(&candidates, Path::new(&out))?;
    Ok(format!("{candidates}\n{id}\n"))
}

#[cfg(test)]
mod tests {
    use erk_testkit::Scratch;
    use tot_core::dataset::{Limits, load, load_real};

    use super::*;
    use crate::real_corpus::parse_items;

    /// A string the entropy detector flags, made from parts so no line here looks like a key.
    fn token(seed: u64) -> String {
        let mut rng = crate::rng::Rng::new(seed);
        let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let body: String = (0..36).map(|_| char::from(alphabet[rng.below(alphabet.len())])).collect();
        format!("a7Q{body}")
    }

    fn item(id: &str, text: &str, secret: Option<&str>, source: Option<&str>) -> String {
        let at = secret.map(|s| text.find(s).expect("secret in text"));
        serde_json::json!({
            "id": id, "kind": "log", "label": if secret.is_some() { "secret" } else { "not-secret" },
            "secret_kind": secret.map(|_| "high-entropy"), "secret_start": at,
            "secret_end": at.zip(secret).map(|(at, s)| at.saturating_add(s.len())),
            "family": "test-family", "source": source, "text": text,
        })
        .to_string()
    }

    #[test]
    fn writes_a_dataset_tot_loads_with_the_context_a_classifier_reads() {
        let (secret, beside, harmless) = (token(1), token(2), token(3));
        let lines = [
            item("one", &format!("first line\nuse {secret} now\nrow {beside} end\n"), Some(&secret), None),
            item("two", &format!("etag {harmless}\n"), None, None),
            item("three", "nothing here\n", None, None),
            item("four", "pw is hunter2\n", Some("hunter2"), None),
        ];
        let candidates = collect(&parse_items(&lines.join("\n")).expect("items")).expect("candidates");
        assert_eq!((candidates.examples.len(), candidates.missed, candidates.quiet, candidates.real), (2, 1, 1, false));

        let dir = Scratch::new("candidates");
        let id = write(&candidates, dir.path()).expect("write");
        let loaded = load(dir.path(), Some(&id), &Limits::default()).expect("tot loads it");
        let [first, second] = loaded.examples() else { panic!("two examples") };
        assert_eq!((first.label.as_str(), first.input.as_deref()), ("secret", Some(secret.as_str())));
        assert_eq!(first.meta["prefix"], "use ");
        assert_eq!(first.meta["surrounding"], format!("first line\nuse \n now\nrow {beside} end\n"));
        assert_eq!((second.label.as_str(), second.input.as_deref()), ("not_secret", Some(harmless.as_str())));
    }

    /// The held-out set's made-up items, as `scripts/heldout.py` writes them: enough of both labels that
    /// erk flags. The real slices need the network, so `scripts/heldout.py generate --work` checks those.
    #[test]
    #[cfg(unix)]
    #[expect(clippy::disallowed_methods, reason = "the set's generator is a script, run twice")]
    fn the_held_out_set_gives_enough_candidates_that_tot_loads() {
        let root = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("run by cargo")).join("../..");
        let dir = Scratch::new("held-out");
        let items = dir.path().join("items.jsonl");
        let script = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new("python3").arg(root.join("scripts/heldout.py")).args(args).output().expect("python3");
            if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).into_owned()) }
        };
        script(&["check".as_ref()]).expect("check");
        script(&["generate".as_ref(), "--made-up".as_ref(), items.as_os_str()]).expect("generate");

        // Neither the clones nor the items may be in a repository; refused before anything is fetched.
        let inside = dir.path().join("repository");
        std::fs::create_dir_all(inside.join(".git")).expect("mark a repository");
        let (work, out) = (inside.join("work"), inside.join("out.jsonl"));
        let outside = (dir.path().join("work"), dir.path().join("real.jsonl"));
        for (work, out) in [(&work, &outside.1), (&inside, &outside.1), (&outside.0, &out)] {
            let refused = script(&["generate".as_ref(), "--work".as_ref(), work.as_os_str(), out.as_os_str()]);
            assert!(refused.expect_err("refused").contains("is inside a repository"));
            assert!(!work.join("HEAD").exists() && !out.exists() && !outside.0.exists());
        }

        let candidates = collect(&read_items(&items).expect("items")).expect("candidates");
        let secrets = candidates.examples.iter().filter(|e| e.label == "secret").count();
        let harmless = candidates.examples.len().saturating_sub(secrets);
        assert!(!candidates.real && secrets >= 300 && harmless >= 400, "{candidates}");
        assert!(candidates.missed <= 20 && candidates.quiet <= 5, "erk no longer flags what the set is made of: {candidates}");
        let id = write(&candidates, &dir.path().join("set")).expect("write");
        load(&dir.path().join("set"), Some(&id), &Limits::default()).expect("tot loads it");
    }

    /// The tot commit erk pins has no `fresh.tsv`: the other lists are compared, and the output says so.
    #[test]
    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test is of heldout.py itself: what it prints and its exit status need a run per check"
    )]
    fn the_held_out_set_is_compared_with_a_tot_checkout_that_lacks_the_newest_list() {
        let script =
            std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("run by cargo")).join("../../scripts/heldout.py");
        let tot = Scratch::new("held-out-tot");
        let lists = tot.path().join("datasets/secret-real-text");
        std::fs::create_dir_all(&lists).expect("lists");
        std::fs::create_dir_all(tot.path().join("datasets/secret-vs-not")).expect("examples");
        std::fs::write(tot.path().join("datasets/secret-vs-not/examples.jsonl"), "").expect("examples");
        let disjoint = || {
            let out = std::process::Command::new("python3").arg(&script).arg("disjoint").arg(tot.path()).output().expect("python3");
            (out.status.success(), String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned())
        };
        let row = |repo: &str| format!("{repo}\tcommit\tMIT\ttrain\n");

        std::fs::write(lists.join("sources.tsv"), row("nobody/nothing")).expect("sources");
        let (passed, said) = disjoint();
        assert!(!passed && said.contains("unseen.tsv"), "only the newest list may be absent: {said}");

        std::fs::write(lists.join("unseen.tsv"), row("nobody/else")).expect("unseen");
        let (passed, said) = disjoint();
        assert!(passed && said.contains("no such list: fresh.tsv"), "{said}");

        std::fs::write(lists.join("fresh.tsv"), row("ogham/exa")).expect("fresh");
        let (passed, said) = disjoint();
        assert!(!passed && said.contains("tot has read ogham/exa"), "{said}");
    }

    #[test]
    fn text_from_a_repository_is_never_written_inside_one() {
        let harmless = token(4);
        let line = item("real", &format!("etag {harmless}\n"), None, Some("owner/name"));
        let candidates = collect(&parse_items(&line).expect("items")).expect("candidates");
        assert!(candidates.real);

        let dir = Scratch::new("candidates-real");
        std::fs::create_dir(dir.path().join(".git")).expect("mark a repository");
        let inside = dir.path().join("inside");
        write(&candidates, &inside).expect_err("inside a repository");
        assert!(!inside.join(EXAMPLES_FILE).exists() && !inside.join(MANIFEST_FILE).exists());

        std::fs::remove_dir(dir.path().join(".git")).expect("unmark");
        let id = write(&candidates, &inside).expect("write");
        assert!(load(&inside, Some(&id), &Limits::default()).is_err(), "refused as a synthetic set");
        assert_eq!(load_real(&inside, Some(&id), &Limits::default()).expect("load").examples().len(), 1);
    }
}
