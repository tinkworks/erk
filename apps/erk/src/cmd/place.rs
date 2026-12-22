//! The path a finding is reported at: a transcript's field or a diff's file.

use std::fmt::{self, Write as _};

use erk_scan::{MAX_TEXT_BYTES, UNSCANNED};

/// The longest path a finding is reported at, twice the longest a JSON report shows. Each finding has
/// its own copy, so without a limit a long path takes memory and time as often as there are findings
/// below it.
pub(crate) const MAX_PATH: usize = MAX_TEXT_BYTES * 2;

/// The path of one finding, or `[erk:unscanned]` for one longer than [`MAX_PATH`]: a path is never cut,
/// as a secret in it could then be shown in part.
pub(crate) struct Place {
    text: String,
    scanned: bool,
}

impl Place {
    /// Writes `path` out, stopping where it gets too long.
    pub(crate) fn of(path: &impl fmt::Display) -> Self {
        let mut bounded = Bounded(String::new());
        let scanned = write!(bounded, "{path}").is_ok();
        let mut text = if scanned { bounded.0 } else { UNSCANNED.to_owned() };
        // It grew by doubling, and is kept as long as the finding is.
        text.shrink_to_fit();
        Self { text, scanned }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether this is the path, not what stands for one that is too long.
    pub(crate) fn is_scanned(&self) -> bool {
        self.scanned
    }
}

/// Text of at most [`MAX_PATH`] bytes: writing more is an error.
struct Bounded(String);

impl fmt::Write for Bounded {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        if self.0.len().saturating_add(part.len()) > MAX_PATH {
            return Err(fmt::Error);
        }
        self.0.push_str(part);
        Ok(())
    }
}

/// Counts what a path writes of itself, wherever it goes: writing a path twice for a finding fails a
/// test.
pub(crate) struct Counted<'a, 'b>(pub(crate) &'a mut fmt::Formatter<'b>);

impl fmt::Write for Counted<'_, '_> {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        self.0.write_str(part)?;
        super::work::add(part.len());
        Ok(())
    }
}

/// The path of a file in a diff.
#[derive(Clone, Copy)]
pub(crate) struct FilePath<'a>(pub(crate) &'a str);

impl fmt::Display for FilePath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Counted(f).write_str(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_whole_and_takes_no_spare_memory_up_to_the_limit() {
        for len in [0, 1, 1000, 5000, MAX_PATH] {
            let path = "p".repeat(len);
            let (place, copied) = super::super::work::of(|| Place::of(&FilePath(&path)));
            assert_eq!((place.as_str(), place.is_scanned(), copied), (path.as_str(), true, len));
            assert!(place.text.capacity() < len + 16, "{len}: {}", place.text.capacity());
        }
        // Written in pieces, as a transcript's path is, it grows to more than it needs.
        let key = "k".repeat(1000);
        let place = Place::of(&format_args!("{key}{key}."));
        assert_eq!(place.text.len(), 2001);
        assert!(place.text.capacity() < 2017, "{}", place.text.capacity());
    }

    #[test]
    fn a_longer_path_is_named_unscanned_and_not_copied() {
        let path = "p".repeat(MAX_PATH + 1);
        let (place, copied) = super::super::work::of(|| Place::of(&FilePath(&path)));
        assert_eq!((place.as_str(), place.is_scanned(), copied), (UNSCANNED, false, 0));
    }
}
