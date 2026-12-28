//! `erk-eval candidates`: what the entropy detector flags in the #23 corpus, written as a tot
//! dataset, so tot can judge its classifier on text it was not trained on (#120, tot#126).
//!
//! An example is one `high-entropy` finding of the built-in detectors, with the [`Context`] erk
//! hands a classifier and the label of the item it is in: `secret` when it overlaps the item's
//! secret, else `not_secret`. A string another detector also takes is not one: no classifier
//! decides about it. The format is tot's `docs/datasets.md`; `meta` has the keys of tot's
//! `secret-real-text`, so the same slices work on both.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use erk_scan::{CONTEXT_BYTES, Context, Scanner};
use ring::digest;
use serde::Serialize;

use crate::real_corpus::Item;

const FORMAT: u32 = 1;
/// What tot's dataset id is hashed under.
const DOMAIN: &str = "tot-dataset-v1";
const NAME: &str = "erk-entropy-candidates";
/// Bump both when the corpus or this export changes what is written.
const VERSION: &str = "1.0.0";
const CREATED: &str = "2026-12-27";
const ENTROPY: &str = "high-entropy";
const EXAMPLES: &str = "examples.jsonl";
const MANIFEST: &str = "manifest.json";

/// One example, its fields in the order of tot's canonical form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Example {
    pub id: String,
    pub input: String,
    pub label: &'static str,
    pub meta: BTreeMap<&'static str, String>,
}

#[derive(Serialize)]
struct Provenance {
    source: &'static str,
    synthetic: bool,
    license: &'static str,
    labeled_by: &'static str,
    created: &'static str,
}

/// The manifest fields the id covers, in the order they are hashed.
#[derive(Serialize)]
struct Header {
    format: u32,
    name: &'static str,
    version: &'static str,
    description: &'static str,
    labels: [&'static str; 2],
    provenance: Provenance,
}

#[derive(Serialize)]
struct Files<'a> {
    file: &'static str,
    count: usize,
    id: &'a str,
}

#[derive(Serialize)]
struct Manifest<'a> {
    #[serde(flatten)]
    header: &'a Header,
    examples: Files<'a>,
}

/// A dataset ready to be written.
#[derive(Clone, Debug)]
pub struct Dataset {
    pub examples: Vec<Example>,
    /// Whether any example is a slice of real text.
    pub real: bool,
}

/// An item's generator family: its id without the number of the variant (`-007`).
fn family(id: &str) -> &str {
    match id.rsplit_once('-') {
        Some((head, tail)) if tail.len() == 3 && tail.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => id,
    }
}

/// `bytes` as text; the error names the item, never its text.
fn utf8<'a>(bytes: &'a [u8], id: &str) -> Result<&'a str, String> {
    std::str::from_utf8(bytes).map_err(|_| format!("{id}: a candidate's context is not UTF-8"))
}

fn example(item: &Item, number: usize, candidate: std::ops::Range<usize>) -> Result<Example, String> {
    let context = Context::around(&item.text, candidate.clone(), ENTROPY, CONTEXT_BYTES);
    let input = utf8(item.text.get(candidate.clone()).unwrap_or_default(), &item.id)?;
    let before = utf8(context.before, &item.id)?;
    let after = utf8(context.after, &item.id)?;
    // As tot's `classify` reads a `Context`: the last line before the value, and both sides.
    let prefix = before.rsplit(['\n', '\r']).next().unwrap_or_default();
    let between = if before.is_empty() || after.is_empty() { "" } else { "\n" };
    let secret = item.secret.as_ref().is_some_and(|(_, s)| candidate.start < s.end && s.start < candidate.end);
    let mut meta = BTreeMap::from([
        ("after_bytes", after.len().to_string()),
        ("before_bytes", before.len().to_string()),
        ("doc_kind", item.kind.clone()),
        ("prefix", prefix.to_owned()),
        ("source", family(&item.id).to_owned()),
        ("surrounding", format!("{before}{between}{after}")),
        ("truncated_after", context.truncated_after.to_string()),
        ("truncated_before", context.truncated_before.to_string()),
    ]);
    if let Some((repo, commit)) = &item.real {
        meta.insert("repo", repo.clone());
        meta.insert("commit", commit.clone());
    }
    let id = if number == 1 { item.id.clone() } else { format!("{}.{number}", item.id) };
    Ok(Example { id, input: input.to_owned(), label: if secret { "secret" } else { "not_secret" }, meta })
}

/// The entropy candidates of `items`, in their order.
pub fn export(items: &[Item]) -> Result<Dataset, String> {
    let scanner = Scanner::default();
    let mut examples = Vec::new();
    for item in items {
        let scan = scanner.scan(&item.text).map_err(|err| format!("{}: {err}", item.id))?;
        let found = scan.report.findings().iter().filter(|f| f.kind().name() == ENTROPY);
        for (number, finding) in (1usize..).zip(found) {
            examples.push(example(item, number, finding.range())?);
        }
    }
    Ok(Dataset { examples, real: items.iter().any(|item| item.real.is_some()) })
}

impl Dataset {
    fn header(&self) -> Header {
        Header {
            format: FORMAT,
            name: NAME,
            version: VERSION,
            description: "Strings erk's entropy detector flags in erk's own eval corpus, with up to 256 bytes of context a side.",
            labels: ["not_secret", "secret"],
            provenance: Provenance {
                source: if self.real {
                    "erk-eval candidates over erk's corpus/spec.jsonl (generated) and corpus/heldout.jsonl (real public text at meta.repo and meta.commit)"
                } else {
                    "erk-eval candidates over erk's corpus/spec.jsonl (generated; no real secret)"
                },
                synthetic: !self.real,
                license: if self.real {
                    "FSL-1.1-ALv2 for the generated text; the license of meta.repo for the real text"
                } else {
                    "FSL-1.1-ALv2"
                },
                labeled_by: "secret when the value overlaps the secret the generator put there, not_secret otherwise; real text was read by hand",
                created: CREATED,
            },
        }
    }

    /// The examples as tot's canonical form, which is also the file.
    fn lines(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for example in &self.examples {
            serde_json::to_writer(&mut out, example).map_err(|e| e.to_string())?;
            out.push(b'\n');
        }
        Ok(out)
    }

    /// `manifest.json` and `examples.jsonl`.
    pub fn files(&self) -> Result<(String, Vec<u8>), String> {
        let header = self.header();
        let lines = self.lines()?;
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(DOMAIN.as_bytes());
        hash.update(b"\n");
        hash.update(&serde_json::to_vec(&header).map_err(|e| e.to_string())?);
        hash.update(b"\n");
        hash.update(&lines);
        let hex: String = hash.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let id = format!("sha256:{hex}");
        let examples = Files { file: EXAMPLES, count: self.examples.len(), id: &id };
        let mut manifest = serde_json::to_string_pretty(&Manifest { header: &header, examples }).map_err(|e| e.to_string())?;
        manifest.push('\n');
        Ok((manifest, lines))
    }

    /// Writes the dataset to `dir`, which must be new or empty. Real text goes only to a directory
    /// outside every repository, the only place tot reads it from, so it can't be committed.
    pub fn write(&self, dir: &Path) -> Result<(), String> {
        let at = |e: std::io::Error| format!("{}: {e}", dir.display());
        let (manifest, lines) = self.files()?;
        let new = !dir.exists();
        fs::create_dir_all(dir).map_err(at)?;
        if self.real {
            let real = fs::canonicalize(dir).map_err(at)?;
            if real.ancestors().any(|d| d.join(".git").exists() || d.join(".jj").exists()) {
                if new {
                    // Empty: made just above.
                    fs::remove_dir(dir).map_err(at)?;
                }
                return Err(format!("{}: inside a repository, and the corpus holds real text: choose a directory outside", dir.display()));
            }
        }
        if fs::read_dir(dir).map_err(at)?.next().is_some() {
            return Err(format!("{}: not empty", dir.display()));
        }
        fs::write(dir.join(EXAMPLES), lines).map_err(at)?;
        fs::write(dir.join(MANIFEST), manifest).map_err(at)
    }

    /// One line of counts.
    pub fn summary(&self) -> String {
        let secret = self.examples.iter().filter(|e| e.label == "secret").count();
        let real = self.examples.iter().filter(|e| e.meta.contains_key("repo")).count();
        format!(
            "{} candidates: {secret} secret, {} not_secret ({real} of them from real text)",
            self.examples.len(),
            self.examples.len().saturating_sub(secret)
        )
    }
}

#[cfg(test)]
mod tests {
    use erk_testkit::Scratch;

    use super::*;
    use crate::real_corpus::parse_items;

    /// Built at run time, so the source holds no secret-shaped literal.
    fn token() -> String {
        "aB3xK9qLm2Zt".chars().chain("R7wVn5YcH8dPs4".chars()).collect()
    }

    fn item(id: &str, text: &str, secret: bool, real: bool) -> Item {
        let start = text.find(&token()).unwrap_or(0);
        let end = start.saturating_add(token().len());
        let mut line = serde_json::json!({
            "id": id, "kind": "log", "label": if secret { "secret" } else { "not-secret" },
            "secret_kind": secret.then_some(ENTROPY), "secret_start": secret.then_some(start), "secret_end": secret.then_some(end),
            "text": text,
        });
        if real {
            line["repo"] = "tinkworks/x".into();
            line["commit"] = "c1".into();
        }
        parse_items(&line.to_string()).expect("item").remove(0)
    }

    fn sample(real: bool) -> Dataset {
        let long = format!("{}\nsent {} to a\nnext\n", "-".repeat(300), token());
        let items = [
            item("log-a-007", &long, true, false),
            item("log-b", &format!("id {} seen", token()), false, real),
            item("log-clean", "nothing here", false, false),
        ];
        export(&items).expect("export")
    }

    #[test]
    fn a_candidate_has_its_label_and_the_context_erk_gives_a_classifier() {
        let examples = sample(true).examples;
        assert_eq!(examples.len(), 2, "a clean item gives no candidate");
        let first = &examples[0];
        assert_eq!((first.id.as_str(), first.label, first.input.clone()), ("log-a-007", "secret", token()));
        assert_eq!(first.meta["source"], "log-a");
        assert_eq!(first.meta["prefix"], "sent ");
        assert_eq!(first.meta["before_bytes"], "256");
        assert_eq!((first.meta["truncated_before"].as_str(), first.meta["truncated_after"].as_str()), ("true", "false"));
        assert!(first.meta["surrounding"].ends_with("\nsent \n to a\nnext\n"));
        let second = &examples[1];
        assert_eq!((second.id.as_str(), second.label), ("log-b", "not_secret"));
        assert_eq!(second.meta["surrounding"], "id \n seen");
        assert_eq!((second.meta["repo"].as_str(), second.meta["commit"].as_str()), ("tinkworks/x", "c1"));
    }

    #[test]
    fn a_finding_beside_the_secret_of_its_item_is_not_secret() {
        let text = format!("one {} and {}", token(), token().chars().rev().collect::<String>());
        let examples = export(&[item("log-two", &text, true, false)]).expect("export").examples;
        let got: Vec<_> = examples.iter().map(|e| (e.id.as_str(), e.label)).collect();
        assert_eq!(got, [("log-two", "secret"), ("log-two.2", "not_secret")]);
    }

    #[test]
    fn real_text_is_marked_and_stays_out_of_repositories() {
        let dir = Scratch::new("candidates-write");
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join(".git")).expect("mkdir");
        let err = sample(true).write(&repo.join("out")).expect_err("inside a repository");
        assert!(err.contains("inside a repository"), "{err}");
        assert!(!repo.join("out").exists());
        sample(false).write(&repo.join("out")).expect("generated text may be anywhere");
        assert!(sample(false).write(&repo.join("out")).expect_err("written twice").contains("not empty"));
        assert!(sample(true).files().expect("files").0.contains("\"synthetic\": false"));
        assert!(sample(false).files().expect("files").0.contains("\"synthetic\": true"));
        assert!(sample(true).summary().starts_with("2 candidates: 1 secret, 1 not_secret (1 of them"));
    }

    /// `tot eval DIR` reads a dataset with `load`, and with `load_real` under `--allow-real`: they check
    /// the format, the labels, the count and the id.
    #[cfg(feature = "tot-classifier")]
    #[test]
    fn tot_loads_what_is_written() {
        use tot_core::dataset::{Limits, load, load_real};

        let dir = Scratch::new("candidates-tot");
        for (name, real) in [("generated", false), ("real", true)] {
            let out = dir.path().join(name);
            let dataset = sample(real);
            dataset.write(&out).expect("write");
            let read = if real { load_real } else { load };
            let loaded = read(&out, None, &Limits::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(loaded.examples().len(), dataset.examples.len());
            assert_eq!(loaded.manifest().labels, ["not_secret", "secret"]);
        }
    }
}
