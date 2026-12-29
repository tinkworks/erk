pub(crate) mod harmless;
pub(crate) mod hook;
pub(crate) mod inspect;
pub(crate) mod io;
pub(crate) mod known;
mod nested;
pub(crate) mod place;
pub(crate) mod redact;
pub(crate) mod scan;
pub(crate) mod structured;
pub(crate) mod transcript;
mod work;

/// Parses `5s`, `250ms`, `2m` for clap.
pub(crate) fn duration(s: &str) -> Result<std::time::Duration, String> {
    erk_core::stats::parse_duration(s).ok_or_else(|| format!("invalid duration {s:?} (try 5s, 250ms, 2m)"))
}
