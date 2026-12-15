//! The recorded numbers (`docs/evals-baseline.json`) and the comparison CI makes with them.
//!
//! The file holds counts, never rates, so a comparison is exact. It holds no byte count of the
//! ordinary text: that moves with every doc edit, and what counts is the findings in it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::eval::{Counts, Results};

const FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub format: u32,
    pub overall: Counts,
    pub detectors: BTreeMap<String, Counts>,
    /// Findings in the ordinary text, all of them false positives.
    pub negative_findings: u64,
}

impl Baseline {
    pub fn from_results(r: &Results) -> Self {
        Self { format: FORMAT, overall: r.overall, detectors: r.detectors.clone(), negative_findings: r.negatives.findings }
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

/// What the comparison found.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The same numbers as the baseline.
    Same,
    /// Something got worse: the lines say what.
    Worse(Vec<String>),
    /// Nothing got worse but the numbers differ (better, or the corpus changed): the baseline
    /// needs updating so the gain cannot slip back unnoticed.
    Differs,
}

/// `an/ad < bn/bd`, exactly; false when either denominator is 0.
fn ratio_lower(an: u64, ad: u64, bn: u64, bd: u64) -> bool {
    ad > 0 && bd > 0 && u128::from(an) * u128::from(bd) < u128::from(bn) * u128::from(ad)
}

fn row_regressions(name: &str, base: &Counts, now: &Counts, out: &mut Vec<String>) {
    if ratio_lower(now.detected, now.positives, base.detected, base.positives) {
        out.push(format!("{name}: recall fell, {}/{} found, was {}/{}", now.detected, now.positives, base.detected, base.positives));
    }
    if ratio_lower(now.true_findings, now.findings(), base.true_findings, base.findings()) {
        out.push(format!(
            "{name}: precision fell, {}/{} findings right, was {}/{}",
            now.true_findings,
            now.findings(),
            base.true_findings,
            base.findings()
        ));
    }
}

pub fn compare(base: &Baseline, now: &Baseline) -> Verdict {
    if base == now {
        return Verdict::Same;
    }
    let mut worse = Vec::new();
    row_regressions("overall", &base.overall, &now.overall, &mut worse);
    for (name, b) in &base.detectors {
        if let Some(n) = now.detectors.get(name) {
            row_regressions(name, b, n, &mut worse);
        }
    }
    if now.negative_findings > base.negative_findings {
        worse.push(format!("false positives rose: {} findings in ordinary text, was {}", now.negative_findings, base.negative_findings));
    }
    if worse.is_empty() { Verdict::Differs } else { Verdict::Worse(worse) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(positives: u64, detected: u64, t: u64, f: u64) -> Counts {
        Counts { positives, detected, true_findings: t, false_findings: f }
    }

    fn base(detected: u64, t: u64, f: u64, negs: u64) -> Baseline {
        let c = counts(10, detected, t, f);
        Baseline { format: 1, overall: c, detectors: BTreeMap::from([("k".to_owned(), c)]), negative_findings: negs }
    }

    #[test]
    fn same_is_same() {
        assert_eq!(compare(&base(8, 8, 2, 1), &base(8, 8, 2, 1)), Verdict::Same);
    }

    #[test]
    fn lower_recall_is_worse_in_every_row() {
        let Verdict::Worse(lines) = compare(&base(8, 8, 2, 1), &base(7, 7, 2, 1)) else { panic!() };
        assert_eq!(lines.iter().filter(|l| l.contains("recall fell")).count(), 2);
        assert!(lines.iter().any(|l| l.starts_with("overall:")));
        assert!(lines.iter().any(|l| l.starts_with("k:")));
    }

    #[test]
    fn lower_precision_is_worse() {
        let Verdict::Worse(lines) = compare(&base(8, 8, 2, 1), &base(8, 8, 3, 1)) else { panic!() };
        assert!(lines.iter().all(|l| l.contains("precision fell")));
    }

    #[test]
    fn more_false_positives_is_worse() {
        let Verdict::Worse(lines) = compare(&base(8, 8, 2, 1), &base(8, 8, 2, 2)) else { panic!() };
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("false positives rose"));
    }

    #[test]
    fn better_asks_for_the_baseline_to_be_updated() {
        assert_eq!(compare(&base(8, 8, 2, 1), &base(9, 9, 2, 1)), Verdict::Differs);
        assert_eq!(compare(&base(8, 8, 2, 1), &base(8, 8, 2, 0)), Verdict::Differs);
    }

    #[test]
    fn a_trade_is_still_worse() {
        // Recall up, false positives up: the rise in false positives fails the run.
        assert!(matches!(compare(&base(8, 8, 2, 1), &base(9, 9, 2, 3)), Verdict::Worse(_)));
    }

    #[test]
    fn ratios_compare_exactly() {
        assert!(ratio_lower(1, 3, 1, 2));
        assert!(!ratio_lower(2, 6, 1, 3));
        assert!(!ratio_lower(0, 0, 1, 2));
    }

    #[test]
    fn round_trips_and_rejects_unknown_format() {
        let b = base(8, 8, 2, 1);
        assert_eq!(Baseline::parse(&b.to_json()).expect("valid"), b);
        assert!(Baseline::parse(&b.to_json().replace("\"format\": 1", "\"format\": 2")).is_err());
    }
}
