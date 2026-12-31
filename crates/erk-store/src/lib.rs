//! The store of known secrets: add a secret once, keep only keyed hashes, list labels (design in
//! `docs/known-secrets.md`).
//!
//! The pure keyed-hash types live in [`erk_scan`]; this crate is the I/O side. A [`Store`] owns the
//! key and an immutable-sorted list of [`Entry`] values. [`Store::add`] enrolls a secret, drops the
//! bytes and replaces the JSON file in one step, and [`Store::add_all`] does so once for many
//! secrets; [`Store::list`] returns labels only; [`Store::remove`] deletes an entry by label. The key
//! lives in a separate 0600 file (see [`Store::open`]), never in the store file.
//!
//! erk is a best effort, not a guarantee: a secret transformed or not enrolled is missed, and a
//! lost key makes the store useless. Labels are clear text, so do not put a secret in a label.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use erk_scan::{EnrollError, Entry, Harmless, KEY_LEN, Key, Matcher, MatcherError, Record, RecordError, enroll};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

/// The one store format version.
const STORE_VERSION: u64 = 1;

/// The store of known secrets, keyed by a separate key file.
pub struct Store {
    path: PathBuf,
    key: Key,
    entries: Vec<Entry>,
    saves: u64,
}

/// A store operation failed. No variant holds a secret or quotes file content.
#[derive(Debug)]
pub enum StoreError {
    /// A filesystem operation failed.
    Io(io::Error),
    /// The OS random generator did not provide bytes for a new key.
    RandomUnavailable,
    /// An existing key file is not exactly 32 bytes.
    KeyWrongLength { len: usize },
    /// An existing key file is readable or accessible by group or others.
    KeyPermissionsTooOpen { mode: u32 },
    /// The store file is not valid JSON.
    MalformedJson { line: usize, column: usize },
    /// The store file does not have the expected shape or version field.
    MalformedStore,
    /// The store file names a format version this build does not read.
    UnsupportedVersion { version: u64 },
    /// The label already has an entry (or appears twice in a store file).
    DuplicateLabel,
    /// A stored entry failed validation.
    InvalidRecord(RecordError),
    /// The entries could not build a matcher.
    Matcher(MatcherError),
    /// The label or secret failed enrollment validation.
    Enroll(EnrollError),
    /// The store could not be encoded as JSON (not expected for these fields).
    Encode,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "store I/O error: {err}"),
            Self::RandomUnavailable => f.write_str("could not read random bytes from the operating system"),
            Self::KeyWrongLength { len } => write!(f, "key file is {len} bytes; a key is {KEY_LEN} bytes"),
            Self::KeyPermissionsTooOpen { mode } => {
                write!(f, "key file permissions {mode:04o} are too open; keep it private (0600)")
            }
            Self::MalformedJson { line, column } => {
                write!(f, "store file is not valid JSON at line {line}, column {column}")
            }
            Self::MalformedStore => f.write_str("store file is missing fields or has an invalid shape"),
            Self::UnsupportedVersion { version } => {
                write!(f, "store file has unsupported version {version}; expected {STORE_VERSION}")
            }
            Self::DuplicateLabel => f.write_str("store already has an entry with that label"),
            Self::InvalidRecord(err) => write!(f, "store entry is malformed: {err}"),
            Self::Matcher(err) => write!(f, "store entries cannot build a matcher: {err}"),
            Self::Enroll(err) => write!(f, "cannot enroll secret: {err}"),
            Self::Encode => f.write_str("could not encode the store"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::InvalidRecord(err) => Some(err),
            Self::Matcher(err) => Some(err),
            Self::Enroll(err) => Some(err),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u64,
    entries: Vec<Record>,
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// How many names to try for a temporary file before giving up: one is taken only when a stopped
/// process with the same id left its file behind.
const TEMP_NAMES: usize = 100;

/// How long a change waits for another process to finish its own.
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How long it sleeps between looks at the lock.
const LOCK_POLL: Duration = Duration::from_millis(10);

impl Store {
    /// Opens the store at `store_path` with the key at `key_path`.
    ///
    /// The key file is loaded if present (exactly 32 bytes; on Unix it must have no group or other
    /// permission bits), otherwise created with 32 random bytes from the OS RNG, mode `0600`,
    /// without overwriting an existing file; of two processes that create it at once, both use the
    /// key of the first. A parent directory we create is mode `0700` on Unix.
    /// Then the store JSON is loaded if present: version 1, every record validated, entries unique
    /// by label and sorted by label. A missing store file is an empty store; it is written on the
    /// first [`add`](Self::add) or [`remove`](Self::remove).
    ///
    /// The key stays inside the store and is never exposed by this API.
    pub fn open(store_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Result<Store, StoreError> {
        let store_path = store_path.as_ref().to_path_buf();
        let key_path = key_path.as_ref();
        ensure_parent_dir(key_path)?;
        ensure_parent_dir(&store_path)?;
        let key = load_or_create_key(key_path)?;
        let entries = load_entries(&store_path, &key)?;
        Ok(Store { path: store_path, key, entries, saves: 0 })
    }

    /// Enrolls `secret` under `label` and saves the store: [`add_all`](Self::add_all) of one secret.
    ///
    /// Labels are unique: an existing label returns [`StoreError::DuplicateLabel`]. The label is
    /// 1 to 64 printable UTF-8 bytes with no control characters; the secret is 16 to 4096 bytes.
    /// The secret is read once and dropped; only keyed values are written.
    pub fn add(&mut self, label: &str, secret: &[u8]) -> Result<(), StoreError> {
        self.add_all([(label, secret)])
    }

    /// Enrolls every `(label, secret)` and saves the store once, or adds none of them: a label or
    /// secret that [`add`](Self::add) would refuse, or a label given twice, refuses them all.
    ///
    /// The secrets join the entries the file holds now, not those it held when this `Store` was
    /// opened, and a lock keeps other processes that change the store waiting meanwhile, so no
    /// change is lost. The file is replaced in one step: a process stopped before that leaves the
    /// old store. With no secrets, nothing is read or written.
    pub fn add_all<'a>(&mut self, secrets: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Result<(), StoreError> {
        let added = secrets
            .into_iter()
            .map(|(label, secret)| enroll(&self.key, label, secret).map_err(StoreError::Enroll))
            .collect::<Result<Vec<Entry>, StoreError>>()?;
        if added.is_empty() {
            return Ok(());
        }
        let _lock = self.lock_and_reload()?;
        let mut entries = self.entries.clone();
        entries.extend(added);
        entries.sort_by(|a, b| a.label.cmp(&b.label));
        if entries.iter().zip(entries.iter().skip(1)).any(|(a, b)| a.label == b.label) {
            return Err(StoreError::DuplicateLabel);
        }
        self.save(entries)
    }

    /// Removes the entry for `label` and saves the store, under the same lock as
    /// [`add_all`](Self::add_all).
    ///
    /// Returns `true` if an entry was removed and `false` when the label was absent (the file is
    /// left untouched in that case). The removed secret's bytes cannot be recovered: re-enroll it
    /// from its source to add it again.
    pub fn remove(&mut self, label: &str) -> Result<bool, StoreError> {
        let _lock = self.lock_and_reload()?;
        let Ok(at) = self.entries.binary_search_by(|entry| entry.label.as_str().cmp(label)) else {
            return Ok(false);
        };
        let mut entries = self.entries.clone();
        entries.remove(at);
        self.save(entries)?;
        Ok(true)
    }

    /// How many times this `Store` has written its file.
    #[must_use]
    pub fn saves(&self) -> u64 {
        self.saves
    }

    /// The enrolled labels, sorted by label. Never returns secrets or lengths.
    #[must_use]
    pub fn list(&self) -> Vec<&str> {
        self.entries.iter().map(|entry| entry.label.as_str()).collect()
    }

    /// The in-memory entries, sorted by label.
    ///
    /// Entries hold only labels, lengths, keyed tags and filter values, never secret bytes. The
    /// store's key is not exposed.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// A matcher for this store's enrolled entries, keyed with the store's key.
    ///
    /// The matcher holds only the entries' labels and keyed tags; the key is not exposed and no
    /// secret bytes exist in the store. Errors name the rule and quote no record or secret.
    pub fn matcher(&self) -> Result<Matcher, StoreError> {
        Matcher::new(&self.key, &self.entries).map_err(StoreError::Matcher)
    }

    /// The stored strings as ones a person marked as harmless, for a store that holds those (its own
    /// file, never the one of known secrets). The key is not exposed.
    #[must_use]
    pub fn harmless(&self) -> Harmless {
        Harmless::new(&self.key, &self.entries)
    }

    /// Waits for the store's lock, then reads the entries again: another process may have changed the
    /// file since. The lock is held until the returned file is dropped.
    fn lock_and_reload(&mut self) -> Result<fs::File, StoreError> {
        let lock = lock(&self.path, pause_until(LOCK_WAIT)).map_err(StoreError::Io)?;
        self.entries = load_entries(&self.path, &self.key)?;
        Ok(lock)
    }

    /// Replaces the file with `entries`, which are kept only if that worked.
    fn save(&mut self, entries: Vec<Entry>) -> Result<(), StoreError> {
        let file = StoreFile { version: STORE_VERSION, entries: entries.iter().map(|entry| entry.to_record(&self.key)).collect() };
        let mut bytes = serde_json::to_vec_pretty(&file).map_err(|_| StoreError::Encode)?;
        bytes.push(b'\n');
        let temp = write_temp(&self.path, &bytes).map_err(StoreError::Io)?;
        if let Err(err) = fs::rename(&temp, &self.path) {
            let _ = fs::remove_file(&temp);
            return Err(StoreError::Io(err));
        }
        self.saves = self.saves.saturating_add(1);
        self.entries = entries;
        Ok(())
    }
}

/// Sleeps [`LOCK_POLL`] at each call and returns true, or returns false once `limit` has passed since
/// it was made.
#[expect(clippy::disallowed_methods, reason = "another process's lock gives no event to wait on, and erk-core is not published")]
fn pause_until(limit: Duration) -> impl FnMut() -> bool {
    let start = Instant::now();
    move || {
        let left = start.elapsed() < limit;
        if left {
            std::thread::sleep(LOCK_POLL);
        }
        left
    }
}

/// Takes the lock that every change of the store at `store_path` holds, calling `pause` while another
/// process has it and failing once that returns false. It is a lock on an empty file beside the store,
/// which stays there: the store itself is replaced by each save, so a lock on it would be on a file
/// that is gone. The system releases it when the process ends, however it ends.
fn lock(store_path: &Path, mut pause: impl FnMut() -> bool) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(sibling(store_path, "lock"))?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if pause() => {}
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(ErrorKind::TimedOut, "another process is still changing the store"));
            }
            Err(fs::TryLockError::Error(err)) => return Err(err),
        }
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), StoreError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(parent).map_err(StoreError::Io)?;
    restrict_dir(parent)
}

#[cfg(unix)]
fn restrict_dir(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(StoreError::Io)
}

#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "matches the Unix implementation's signature")]
fn restrict_dir(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn load_or_create_key(path: &Path) -> Result<Key, StoreError> {
    match load_key(path) {
        Err(StoreError::Io(err)) if err.kind() == ErrorKind::NotFound => create_key_file(path),
        loaded => loaded,
    }
}

fn load_key(path: &Path) -> Result<Key, StoreError> {
    let meta = fs::metadata(path).map_err(StoreError::Io)?;
    check_key_permissions(&meta)?;
    let mut bytes = fs::read(path).map_err(StoreError::Io)?;
    let len = bytes.len();
    if len != KEY_LEN {
        return Err(StoreError::KeyWrongLength { len });
    }
    let mut fixed = [0u8; KEY_LEN];
    fixed.copy_from_slice(&bytes);
    let key = Key::from_bytes(fixed);
    fixed.fill(0);
    bytes.fill(0);
    Ok(key)
}

#[cfg(unix)]
fn check_key_permissions(meta: &fs::Metadata) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(StoreError::KeyPermissionsTooOpen { mode });
    }
    Ok(())
}

#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "matches the Unix implementation's signature")]
fn check_key_permissions(_meta: &fs::Metadata) -> Result<(), StoreError> {
    // std exposes no ACL API; the key inherits the profile directory's ACL on Windows.
    Ok(())
}

/// Creates the key file, whole or not at all: it is written under another name and linked to `path`,
/// which fails if anything is there. Then another process created the key first, and its key is used.
fn create_key_file(path: &Path) -> Result<Key, StoreError> {
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; KEY_LEN];
    rng.fill(&mut bytes).map_err(|_| StoreError::RandomUnavailable)?;
    let temp = write_temp(path, &bytes).map_err(StoreError::Io)?;
    let linked = fs::hard_link(&temp, path);
    let _ = fs::remove_file(&temp);
    let created = match linked {
        Err(err) if err.kind() != ErrorKind::AlreadyExists => write_new(path, &bytes),
        linked => linked,
    };
    let key = Key::from_bytes(bytes);
    bytes.fill(0);
    match created {
        Ok(()) => Ok(key),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => load_key(path),
        Err(err) => Err(StoreError::Io(err)),
    }
}

#[cfg(unix)]
fn open_private_new(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_private_new(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new().write(true).create_new(true).open(path)
}

fn load_entries(path: &Path, key: &Key) -> Result<Vec<Entry>, StoreError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(StoreError::Io(err)),
    };
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|err| StoreError::MalformedJson { line: err.line(), column: err.column() })?;
    let version = value.get("version").and_then(serde_json::Value::as_u64).ok_or(StoreError::MalformedStore)?;
    if version != STORE_VERSION {
        return Err(StoreError::UnsupportedVersion { version });
    }
    let file: StoreFile = serde_json::from_value(value).map_err(|_| StoreError::MalformedStore)?;
    let mut by_label = BTreeMap::new();
    for record in file.entries {
        let entry = Entry::from_record(key, &record).map_err(StoreError::InvalidRecord)?;
        if by_label.insert(entry.label.clone(), entry).is_some() {
            return Err(StoreError::DuplicateLabel);
        }
    }
    Ok(by_label.into_values().collect())
}

/// `.<name>.<suffix>` beside `path`.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let name = path.file_name().map_or_else(|| "store".to_owned(), |name| name.to_string_lossy().into_owned());
    path.with_file_name(format!(".{name}.{suffix}"))
}

/// Writes `bytes` to a new private file beside `path`, flushed to the disk, and returns its name.
fn write_temp(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let mut tries = TEMP_NAMES;
    loop {
        let temp = sibling(path, &format!("tmp-{}-{}", std::process::id(), TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        tries = tries.saturating_sub(1);
        match write_new(&temp, bytes) {
            Ok(()) => return Ok(temp),
            Err(err) if err.kind() == ErrorKind::AlreadyExists && tries > 0 => {}
            Err(err) => return Err(err),
        }
    }
}

/// Writes `bytes` to `path`, which must not exist; on an error after that, removes it again.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private_new(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

#[cfg(test)]
mod tests;
