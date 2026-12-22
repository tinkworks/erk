//! How many bytes the detectors' reading helpers (`skip`, `get`, `run_len`, `find` and the like) look
//! at, counted in tests: a step that reads the same text again through them for each finding fails a
//! test by its count, not by a clock (#117). A loop that reads on its own counts nothing.

/// Counts `bytes` looked at on this thread; nothing outside tests.
#[inline]
pub(crate) fn add(bytes: usize) {
    #[cfg(test)]
    DONE.with(|done| done.set(done.get().saturating_add(bytes)));
    #[cfg(not(test))]
    let _ = bytes;
}

#[cfg(test)]
thread_local! {
    static DONE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The bytes counted while `run` ran.
#[cfg(test)]
pub(crate) fn of(run: impl FnOnce()) -> usize {
    let before = DONE.with(std::cell::Cell::get);
    run();
    DONE.with(std::cell::Cell::get).saturating_sub(before)
}
