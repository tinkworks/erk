//! Runs a scanner over the corpus and counts what it caught and what it got wrong.

use std::collections::BTreeMap;
use std::ops::Range;
use std::path::PathBuf;

use erk_scan::{Detector, ScanError, Scanner};
use serde::{Deserialize, Serialize};

use crate::corpus::Positive;

/// Counts for one detector (or, for `overall`, for all of them).
///
/// A detector's `detected` counts only hits that detector produced itself: each labeled secret is
/// scanned by that detector alone, so another detector (a context one may take the span from the
/// specific one) cannot hide a broken detector. `overall.detected` is the any-detector recall: the
/// labeled secrets the full scanner's findings overlap.
///
/// - `positives`: labeled secrets of this kind. `detected`: those the detector of this kind alone
///   finds (for `overall`, those any detector finds).
/// - `true_findings`: findings that overlap a secret labeled with this kind.
///   `false_findings`: findings named with this kind that overlap no labeled secret, in a
///   positive's surroundings or in ordinary text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub positives: u64,
    pub detected: u64,
    pub true_findings: u64,
    pub false_findings: u64,
}

impl Counts {
    pub fn findings(&self) -> u64 {
        self.true_findings.saturating_add(self.false_findings)
    }
}

/// The ordinary text: how much there was and how many findings were in it (all false).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Negatives {
    pub documents: u64,
    pub bytes: u64,
    pub findings: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Results {
    pub overall: Counts,
    pub detectors: BTreeMap<String, Counts>,
    pub negatives: Negatives,
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// Scans every positive and every negative with the detectors `make` returns. It is called for the
/// full scanner and once per labeled kind, which runs with only that kind's detectors.
pub fn evaluate(
    make: &dyn Fn() -> Vec<Box<dyn Detector>>,
    positives: &[Positive],
    negatives: &[(PathBuf, Vec<u8>)],
) -> Result<Results, ScanError> {
    let scanner = Scanner::new(make());
    let mut alone: BTreeMap<&str, Scanner> = BTreeMap::new();
    let mut r = Results::default();
    for p in positives {
        let scan = scanner.scan(&p.text)?;
        let row = r.detectors.entry(p.kind.clone()).or_default();
        bump(&mut row.positives);
        bump(&mut r.overall.positives);
        let on_secret = |f: &erk_scan::Finding| overlaps(&f.range(), &p.secret);
        if scan.report.findings().iter().any(on_secret) {
            bump(&mut r.overall.detected);
        }
        let own = alone
            .entry(p.kind.as_str())
            .or_insert_with(|| Scanner::new(make().into_iter().filter(|d| d.kind().name() == p.kind).collect()));
        if own.scan(&p.text)?.report.findings().iter().any(on_secret) {
            bump(&mut r.detectors.entry(p.kind.clone()).or_default().detected);
        }
        for f in scan.report.findings() {
            if on_secret(f) {
                bump(&mut r.detectors.entry(p.kind.clone()).or_default().true_findings);
                bump(&mut r.overall.true_findings);
            } else {
                bump(&mut r.detectors.entry(f.kind().name().to_owned()).or_default().false_findings);
                bump(&mut r.overall.false_findings);
            }
        }
    }
    for (_, text) in negatives {
        let scan = scanner.scan(text)?;
        bump(&mut r.negatives.documents);
        r.negatives.bytes = r.negatives.bytes.saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
        for f in scan.report.findings() {
            bump(&mut r.negatives.findings);
            bump(&mut r.overall.false_findings);
            bump(&mut r.detectors.entry(f.kind().name().to_owned()).or_default().false_findings);
        }
    }
    Ok(r)
}

fn pct(n: u64, d: u64) -> String {
    if d == 0 { "n/a".to_owned() } else { format!("{:.1}%", n as f64 * 100.0 / d as f64) }
}

/// The false positive rate: findings in ordinary text per megabyte (2^20 bytes) of it.
pub fn false_positives_per_mb(n: &Negatives) -> f64 {
    if n.bytes == 0 { 0.0 } else { n.findings as f64 / (n.bytes as f64 / 1_048_576.0) }
}

/// The table `make eval` prints.
pub fn render(r: &Results) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<28} {:>9} {:>9} {:>8} {:>9} {:>10}\n",
        "detector", "positives", "detected", "recall", "findings", "precision"
    ));
    let row = |out: &mut String, name: &str, c: &Counts| {
        out.push_str(&format!(
            "{:<28} {:>9} {:>9} {:>8} {:>9} {:>10}\n",
            name,
            c.positives,
            c.detected,
            pct(c.detected, c.positives),
            c.findings(),
            pct(c.true_findings, c.findings()),
        ));
    };
    for (name, c) in &r.detectors {
        row(&mut out, name, c);
    }
    row(&mut out, "overall", &r.overall);
    let n = &r.negatives;
    out.push_str(&format!(
        "\nfalse positives: {} in {} documents, {:.3} MB of ordinary text = {:.2} per MB\n",
        n.findings,
        n.documents,
        n.bytes as f64 / 1_048_576.0,
        false_positives_per_mb(n),
    ));
    out
}

#[cfg(test)]
mod tests {
    use erk_scan::{Detector, Hits, Kind, KindName};

    use super::*;

    struct Pat;
    impl KindName for Pat {
        const NAME: &'static str = "test-pat";
    }
    struct Other;
    impl KindName for Other {
        const NAME: &'static str = "test-other";
    }

    /// Finds `ghp_` and the 8 bytes after it.
    struct Ghp(Kind);
    impl Detector for Ghp {
        fn kind(&self) -> Kind {
            self.0
        }
        fn detect(&self, input: &[u8], hits: &mut Hits) {
            for (i, w) in input.windows(4).enumerate() {
                if w == b"ghp_" {
                    hits.push(i..input.len().min(i + 12));
                }
            }
        }
    }

    fn positive(kind: &str, text: &str, secret: Range<usize>) -> Positive {
        Positive { kind: kind.into(), text: text.as_bytes().to_vec(), secret }
    }

    /// Never finds anything: a detector that broke.
    struct Broken(Kind);
    impl Detector for Broken {
        fn kind(&self) -> Kind {
            self.0
        }
        fn detect(&self, _: &[u8], _: &mut Hits) {}
    }

    fn ghp(kind: Kind) -> Vec<Box<dyn Detector>> {
        vec![Box::new(Ghp(kind))]
    }

    #[test]
    fn counts_hits_misses_and_false_findings() {
        let positives = [
            positive("test-pat", "t=ghp_abcdefgh", 2..14),
            positive("test-pat", "t=zzz_abcdefgh", 2..14),
            // The finding is on ordinary text next to the secret, not on the secret.
            positive("test-pat", "ghp_abcdefgh t=zzz_abcdefgh", 15..27),
        ];
        let negatives =
            [(PathBuf::from("a.md"), b"nothing here".to_vec()), (PathBuf::from("b.md"), b"ghp_12345678 is not a secret".to_vec())];
        let r = evaluate(&|| ghp(Kind::of::<Pat>()), &positives, &negatives).expect("valid");
        let want = Counts { positives: 3, detected: 1, true_findings: 1, false_findings: 2 };
        assert_eq!(r.detectors["test-pat"], want);
        assert_eq!(r.overall, want);
        assert_eq!(r.negatives, Negatives { documents: 2, bytes: 12 + 28, findings: 1 });
    }

    #[test]
    fn a_finding_of_another_kind_on_the_secret_is_not_the_labeled_detectors_hit() {
        // A context detector names the finding, as secret-assignment does for a github-pat: the
        // secret is caught overall, but the labeled detector has no hit of its own.
        let positives = [positive("test-pat", "t=ghp_abcdefgh", 2..14)];
        let r = evaluate(&|| ghp(Kind::of::<Other>()), &positives, &[]).expect("valid");
        assert_eq!(r.detectors["test-pat"], Counts { positives: 1, detected: 0, true_findings: 1, false_findings: 0 });
        assert_eq!(r.overall, Counts { positives: 1, detected: 1, true_findings: 1, false_findings: 0 });
        assert!(!r.detectors.contains_key("test-other"), "no row for a kind that only ever named a labeled secret");
    }

    #[test]
    fn a_broken_detector_shows_zero_recall_even_when_another_catches_the_secret() {
        let positives = [positive("test-pat", "t=ghp_abcdefgh", 2..14)];
        let both = |broken: bool| -> Vec<Box<dyn Detector>> {
            let first: Box<dyn Detector> = if broken { Box::new(Broken(Kind::of::<Pat>())) } else { Box::new(Ghp(Kind::of::<Pat>())) };
            vec![first, Box::new(Ghp(Kind::of::<Other>()))]
        };
        let healthy = evaluate(&|| both(false), &positives, &[]).expect("valid");
        assert_eq!(healthy.detectors["test-pat"].detected, 1);
        let broken = evaluate(&|| both(true), &positives, &[]).expect("valid");
        assert_eq!(broken.detectors["test-pat"].detected, 0, "per-detector recall counts only its own hits");
        assert_eq!(broken.overall.detected, 1, "the any-detector recall still sees the other detector");
        assert!(render(&broken).contains("0.0%"));
    }

    #[test]
    fn a_finding_of_another_kind_off_the_secret_is_that_kinds_false_finding() {
        let positives = [positive("test-pat", "ghp_abcdefgh t=zzz_abcdefgh", 15..27)];
        let r = evaluate(&|| ghp(Kind::of::<Other>()), &positives, &[]).expect("valid");
        assert_eq!(r.detectors["test-pat"], Counts { positives: 1, ..Counts::default() });
        assert_eq!(r.detectors["test-other"], Counts { false_findings: 1, ..Counts::default() });
    }

    #[test]
    fn no_detectors_find_nothing() {
        let positives = [positive("test-pat", "t=ghp_abcdefgh", 2..14)];
        let r = evaluate(&Vec::new, &positives, &[]).expect("valid");
        assert_eq!(r.overall, Counts { positives: 1, ..Counts::default() });
    }

    #[test]
    fn renders_rates() {
        let positives = [positive("test-pat", "t=ghp_abcdefgh", 2..14), positive("test-pat", "none", 0..4)];
        let r = evaluate(&|| ghp(Kind::of::<Pat>()), &positives, &[]).expect("valid");
        let text = render(&r);
        assert!(text.contains("test-pat"));
        assert!(text.contains("50.0%"));
        assert!(text.contains("100.0%"));
        assert!(text.contains("0 in 0 documents"));
    }
}
