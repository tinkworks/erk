//! False positives on real text: what each detector finds in the public text that
//! `scripts/realtext.py fetch` downloads (docs/evals.md, "Real text").
//!
//! Nothing here holds or prints the text of a finding, only its detector and place: a finding in
//! real text could be a live credential.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use erk_scan::{Detector, Scanner};
use serde::{Deserialize, Serialize};

use crate::eval::{Negatives, false_positives_per_mb};

const FORMAT: u32 = 1;

/// One document of a source: its file under the fetched directory, and its name where it came from.
#[derive(Clone, Debug, Deserialize)]
pub struct Document {
    pub file: String,
    pub name: String,
}

/// One pinned source, as the fetch recorded it.
#[derive(Clone, Debug, Deserialize)]
pub struct Source {
    pub id: String,
    pub kind: String,
    pub sha256: String,
    pub documents: Vec<Document>,
}

#[derive(Deserialize)]
struct Fetched {
    format: u32,
    sources: Vec<Source>,
}

/// Reads the `sources.json` of a fetched directory.
pub fn read_sources(dir: &Path) -> Result<Vec<Source>, String> {
    let path = dir.join("sources.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e} (run `scripts/realtext.py fetch`)", path.display()))?;
    let fetched: Fetched = serde_json::from_str(&text).map_err(|e| format!("{}: {e} (was the fetch cut short?)", path.display()))?;
    if fetched.format != FORMAT {
        return Err(format!("{}: format {} is not {FORMAT}", path.display(), fetched.format));
    }
    Ok(fetched.sources)
}

/// Where a finding is, for a person who checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub detector: String,
    pub source: String,
    pub name: String,
    pub file: String,
    pub line: usize,
    /// The byte range in `file`.
    pub start: usize,
    pub end: usize,
}

/// What one source gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    pub kind: String,
    pub sha256: String,
    pub documents: u64,
    pub bytes: u64,
    /// Findings per detector; a detector that found nothing has no entry.
    pub findings: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RealText {
    pub sources: BTreeMap<String, Measured>,
    pub places: Vec<Place>,
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn add(total: &mut u64, n: u64) {
    *total = total.saturating_add(n);
}

/// Scans every document of `sources`, each on its own, with `detectors`.
pub fn measure(dir: &Path, sources: &[Source], detectors: Vec<Box<dyn Detector>>) -> Result<RealText, String> {
    let scanner = Scanner::new(detectors);
    let mut out = RealText::default();
    for source in sources {
        let mut row = Measured { kind: source.kind.clone(), sha256: source.sha256.clone(), ..Measured::default() };
        for document in &source.documents {
            let file = Path::new(&document.file);
            if !file.components().all(|c| matches!(c, Component::Normal(_))) {
                return Err(format!("{}: a document is outside the fetched directory", source.id));
            }
            let text = std::fs::read(dir.join(file)).map_err(|e| format!("{}: {e}", document.file))?;
            let scan = scanner.scan(&text).map_err(|e| format!("{}: {e}", document.file))?;
            add(&mut row.documents, 1);
            add(&mut row.bytes, count(text.len()));
            for finding in scan.report.findings() {
                let detector = finding.kind().name();
                add(row.findings.entry(detector.to_owned()).or_default(), 1);
                let range = finding.range();
                let before = text.get(..range.start).unwrap_or_default();
                out.places.push(Place {
                    detector: detector.to_owned(),
                    source: source.id.clone(),
                    name: document.name.clone(),
                    file: document.file.clone(),
                    line: before.split(|b| *b == b'\n').count(),
                    start: range.start,
                    end: range.end,
                });
            }
        }
        if out.sources.insert(source.id.clone(), row).is_some() {
            return Err(format!("{}: listed twice", source.id));
        }
    }
    Ok(out)
}

/// The counts of one kind of source, or of all of them.
#[derive(Default)]
struct Total {
    text: Negatives,
    findings: BTreeMap<String, u64>,
}

impl Total {
    fn add(&mut self, m: &Measured) {
        add(&mut self.text.documents, m.documents);
        add(&mut self.text.bytes, m.bytes);
        for (detector, n) in &m.findings {
            add(&mut self.text.findings, *n);
            add(self.findings.entry(detector.clone()).or_default(), *n);
        }
    }

    fn rate(&self, findings: u64) -> f64 {
        false_positives_per_mb(&Negatives { findings, ..self.text })
    }
}

/// The table: a row for each of `detectors`, also those that found nothing, with its findings and
/// their number per MB (2^20 bytes) in each kind of source and in all the text.
pub fn render(real: &RealText, detectors: &BTreeSet<String>) -> String {
    let mut kinds: BTreeMap<&str, Total> = BTreeMap::new();
    let mut all = Total::default();
    for m in real.sources.values() {
        kinds.entry(&m.kind).or_default().add(m);
        all.add(m);
    }
    let columns: Vec<(&str, &Total)> = kinds.iter().map(|(k, t)| (*k, t)).chain([("all", &all)]).collect();
    let line = |name: &str, cell: &dyn Fn(&Total) -> String| {
        let cells: String = columns.iter().map(|(_, t)| format!(" {:>16}", cell(t))).collect();
        format!("{name:<28}{cells}\n")
    };
    let mut out = String::from("false positives on real text: findings (per MB)\n\n");
    let header: String = columns.iter().map(|(k, _)| format!(" {k:>16}")).collect();
    out.push_str(&format!("{:<28}{header}\n", "detector"));
    out.push_str(&line("documents", &|t| t.text.documents.to_string()));
    out.push_str(&line("MB", &|t| format!("{:.3}", t.text.bytes as f64 / 1_048_576.0)));
    let cell = |t: &Total, n: u64| format!("{n} ({:.2})", t.rate(n));
    let names: BTreeSet<&String> = detectors.iter().chain(all.findings.keys()).collect();
    for name in names {
        out.push_str(&line(name, &|t| cell(t, t.findings.get(name).copied().unwrap_or(0))));
    }
    out.push_str(&line("any detector", &|t| cell(t, t.text.findings)));
    out
}

/// The places as lines a person can open; never the text found there.
pub fn render_places(places: &[Place]) -> String {
    places.iter().map(|p| format!("{}\t{}\t{}:{}\t{}..{}\t{:?}\n", p.detector, p.source, p.file, p.line, p.start, p.end, p.name)).collect()
}

/// One source in the baseline: which text, and what was found in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub sha256: String,
    pub findings: BTreeMap<String, u64>,
}

/// The recorded counts (`docs/evals-realtext-baseline.json`), per source, so that a run whose
/// logs GitHub has deleted takes only its own numbers with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub format: u32,
    pub sources: BTreeMap<String, Recorded>,
}

impl Baseline {
    pub fn from_measured(real: &RealText) -> Self {
        let record = |m: &Measured| Recorded { sha256: m.sha256.clone(), findings: m.findings.clone() };
        Self { format: FORMAT, sources: real.sources.iter().map(|(id, m)| (id.clone(), record(m))).collect() }
    }

    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let b: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if b.format == FORMAT { Ok(b) } else { Err(format!("baseline format {} is not {FORMAT}", b.format)) }
    }
}

/// How a run differs from the baseline, one line each.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    /// A detector finds more in the same text.
    pub worse: Vec<String>,
    /// The baseline is out of date: a detector finds less, or the text is another.
    pub stale: Vec<String>,
    /// Sources of the baseline that were not fetched, so nothing is known about them.
    pub missing: Vec<String>,
}

pub fn compare(base: &Baseline, now: &Baseline) -> Comparison {
    let mut out = Comparison::default();
    for (id, b) in &base.sources {
        let Some(n) = now.sources.get(id) else {
            out.missing.push(id.clone());
            continue;
        };
        if b.sha256 != n.sha256 {
            out.stale.push(format!("{id}: not the text the baseline was recorded on"));
            continue;
        }
        let detectors: BTreeSet<&String> = b.findings.keys().chain(n.findings.keys()).collect();
        for detector in detectors {
            let was = b.findings.get(detector).copied().unwrap_or(0);
            let is = n.findings.get(detector).copied().unwrap_or(0);
            let line = format!("{id}: {detector}: {is} findings, was {was}");
            match is.cmp(&was) {
                std::cmp::Ordering::Greater => out.worse.push(line),
                std::cmp::Ordering::Less => out.stale.push(line),
                std::cmp::Ordering::Equal => {}
            }
        }
    }
    for id in now.sources.keys().filter(|id| !base.sources.contains_key(*id)) {
        out.stale.push(format!("{id}: not in the baseline"));
    }
    out
}

#[cfg(test)]
mod tests {
    use erk_scan::builtin;
    use erk_testkit::Scratch;

    use super::*;

    /// Built at run time, so the source holds no key-shaped literal.
    fn key() -> String {
        format!("ghp_{}", "aB3dE5gH7jK9".repeat(3))
    }

    fn fetched(tag: &str) -> Scratch {
        let dir = Scratch::new(tag);
        let docs = [("a.txt", "nothing here\n".to_owned()), ("b.txt", format!("one\ntwo {}\n", key())), ("c.txt", "log\n".to_owned())];
        for (name, text) in docs {
            std::fs::write(dir.path().join(name), text).expect("write");
        }
        let json = r#"{"format":1,"sources":[
            {"id":"r-diff","kind":"diff","repo":"tinkworks/r","sha256":"d1","documents":[{"file":"a.txt","name":"c1"},{"file":"b.txt","name":"c2"}]},
            {"id":"r-log","kind":"log","repo":"tinkworks/r","sha256":"d2","documents":[{"file":"c.txt","name":"test.txt"}]}]}"#;
        std::fs::write(dir.path().join("sources.json"), json).expect("write");
        dir
    }

    fn measured(dir: &Scratch) -> RealText {
        let sources = read_sources(dir.path()).expect("sources");
        measure(dir.path(), &sources, builtin()).expect("measure")
    }

    #[test]
    fn counts_per_source_and_shows_places_without_the_text() {
        let dir = fetched("realtext-count");
        let real = measured(&dir);
        let diff = &real.sources["r-diff"];
        assert_eq!((diff.documents, diff.findings.clone()), (2, BTreeMap::from([("github-pat".to_owned(), 1)])));
        assert!(real.sources["r-log"].findings.is_empty());

        let places = render_places(&real.places);
        assert!(places.starts_with("github-pat\tr-diff\tb.txt:2\t8.."), "{places}");
        let json = Baseline::from_measured(&real).to_json();
        let table = render(&real, &BTreeSet::from(["jwt".to_owned()]));
        for output in [&places, &json, &table] {
            assert!(!output.contains(&key()[..8]), "{output}");
        }
    }

    #[test]
    fn the_table_has_a_rate_per_kind_and_rows_for_silent_detectors() {
        let findings = BTreeMap::from([("github-pat".to_owned(), 3)]);
        let row = |kind: &str, findings| Measured { kind: kind.into(), sha256: String::new(), documents: 1, bytes: 1 << 20, findings };
        let real = RealText {
            sources: BTreeMap::from([("a".to_owned(), row("diff", findings)), ("b".to_owned(), row("log", BTreeMap::new()))]),
            places: Vec::new(),
        };
        let table = render(&real, &BTreeSet::from(["jwt".to_owned()]));
        let cells = |name: &str| {
            let line = table.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name} in {table}"));
            line[28..].split_whitespace().map(str::to_owned).collect::<Vec<_>>()
        };
        assert_eq!(cells("detector"), ["diff", "log", "all"]);
        assert_eq!(cells("github-pat"), ["3", "(3.00)", "0", "(0.00)", "3", "(1.50)"]);
        assert_eq!(cells("jwt"), ["0", "(0.00)", "0", "(0.00)", "0", "(0.00)"]);
        assert_eq!(cells("any detector"), ["3", "(3.00)", "0", "(0.00)", "3", "(1.50)"]);
    }

    #[test]
    fn refuses_a_cut_short_fetch_and_a_path_outside_the_directory() {
        let dir = fetched("realtext-refuse");
        for file in ["../b.txt", "/etc/hosts", "./../b.txt"] {
            let document = Document { file: file.into(), name: "x".into() };
            let source = Source { id: "s".into(), kind: "docs".into(), sha256: String::new(), documents: vec![document] };
            let err = measure(dir.path(), &[source], builtin()).expect_err(file);
            assert!(err.contains("outside"), "{err}");
        }
        std::fs::write(dir.path().join("sources.json"), "{}\n").expect("write");
        assert!(read_sources(dir.path()).expect_err("cut short").contains("cut short"));
    }

    fn baseline(rows: &[(&str, &str, u64)]) -> Baseline {
        let record = |sha: &str, n: u64| Recorded { sha256: sha.into(), findings: BTreeMap::from([("jwt".to_owned(), n)]) };
        Baseline { format: FORMAT, sources: rows.iter().map(|(id, sha, n)| ((*id).to_owned(), record(sha, *n))).collect() }
    }

    #[test]
    fn a_rise_is_worse_also_when_another_source_falls() {
        let c = compare(&baseline(&[("a", "1", 2), ("b", "1", 2)]), &baseline(&[("a", "1", 3), ("b", "1", 0)]));
        assert_eq!(c.worse, ["a: jwt: 3 findings, was 2"]);
        assert_eq!(c.stale, ["b: jwt: 0 findings, was 2"]);
    }

    #[test]
    fn a_detector_new_to_a_source_is_worse() {
        let mut base = baseline(&[("a", "1", 1)]);
        base.sources.get_mut("a").expect("a").findings.clear();
        assert_eq!(compare(&base, &baseline(&[("a", "1", 1)])).worse, ["a: jwt: 1 findings, was 0"]);
    }

    #[test]
    fn other_text_is_not_compared_and_a_missing_source_is_named() {
        let base = baseline(&[("a", "1", 2), ("gone", "1", 9)]);
        assert_eq!(compare(&base, &base), Comparison::default());
        let c = compare(&base, &baseline(&[("a", "2", 5), ("new", "1", 0)]));
        assert_eq!(c.worse, Vec::<String>::new());
        assert_eq!(c.missing, ["gone"]);
        assert_eq!(c.stale, ["a: not the text the baseline was recorded on", "new: not in the baseline"]);
    }

    #[test]
    fn the_baseline_round_trips_and_rejects_another_format() {
        let b = baseline(&[("a", "1", 2)]);
        assert_eq!(Baseline::parse(&b.to_json()).expect("valid"), b);
        assert!(Baseline::parse(&b.to_json().replace("\"format\": 1", "\"format\": 2")).is_err());
    }
}
