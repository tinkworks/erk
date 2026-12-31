//! Wall-clock caps of the tests that check a scan is linear, and the factor that loosens them on a
//! host overloaded on purpose (`scripts/stress.sh`, docs/timing-tests.md).

use std::time::Duration;

/// Multiplies every [`cap`]: a whole number from 1. Unset, the caps stand as written.
const FACTOR_VAR: &str = "ERK_TEST_TIME_FACTOR";

/// The factor in [`FACTOR_VAR`], if it is set.
pub(crate) fn factor() -> Option<u32> {
    std::env::var_os(FACTOR_VAR).map(|raw| parse(&raw.to_string_lossy()))
}

/// `secs` seconds times the [`factor`].
pub(crate) fn cap(secs: u32) -> Duration {
    scaled(secs, factor())
}

fn parse(raw: &str) -> u32 {
    match raw.parse() {
        Ok(factor) if factor > 0 => factor,
        _ => panic!("{FACTOR_VAR} must be a whole number from 1, got {raw:?}"),
    }
}

fn scaled(secs: u32, factor: Option<u32>) -> Duration {
    Duration::from_secs(u64::from(secs).saturating_mul(u64::from(factor.unwrap_or(1))))
}

#[test]
fn a_cap_stands_as_written_without_a_factor_and_grows_with_one() {
    assert_eq!(scaled(20, None), Duration::from_secs(20));
    assert_eq!(scaled(20, Some(parse("1"))), Duration::from_secs(20));
    assert_eq!(scaled(20, Some(parse("10"))), Duration::from_secs(200));
}

#[test]
fn a_factor_that_is_no_positive_whole_number_is_refused() {
    for raw in ["", "0", "-1", "1.5", "ten"] {
        assert!(std::panic::catch_unwind(|| parse(raw)).is_err(), "{raw:?}");
    }
}
