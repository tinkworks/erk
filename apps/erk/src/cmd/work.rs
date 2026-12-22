//! What a step of the reports costs, counted in tests: a step that reads the text, or writes a path,
//! once per finding or line fails its test by its count, not by a clock (#117).

/// Counts `bytes` read or written on this thread; nothing outside tests.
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

/// What `run` returns, and the bytes it counted.
#[cfg(test)]
pub(crate) fn of<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let before = DONE.with(std::cell::Cell::get);
    let out = run();
    (out, DONE.with(std::cell::Cell::get).saturating_sub(before))
}
