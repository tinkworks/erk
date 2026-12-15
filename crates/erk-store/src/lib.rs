//! The store of known secrets: add a secret once, keep only keyed hashes, list labels (design in
//! `docs/known-secrets.md`).
//!
//! The pure keyed-hash types live in [`erk_scan`]; this crate is the I/O side. A [`Store`] owns the
//! key and an immutable-sorted list of [`Entry`] values. [`Store::add`] enrolls a secret, drops the
//! bytes and writes the JSON file atomically; [`Store::list`] returns labels only; [`Store::remove`]
//! deletes an entry by label. The key lives in a separate 0600 file (see [`Store::open`]), never in
//! the store file.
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

use erk_scan::{EnrollError, Entry, KEY_LEN, Key, Matcher, MatcherError, Record, RecordError, enroll};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

/// The one store format version.
const STORE_VERSION: u64 = 1;

/// The store of known secrets, keyed by a separate key file.
pub struct Store {
    path: PathBuf,
    key: Key,
    entries: Vec<Entry>,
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

impl Store {
    /// Opens the store at `store_path` with the key at `key_path`.
    ///
    /// The key file is loaded if present (exactly 32 bytes; on Unix it must have no group or other
    /// permission bits), otherwise created with 32 random bytes from the OS RNG, mode `0600`,
    /// without overwriting an existing file. A parent directory we create is mode `0700` on Unix.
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
        Ok(Store { path: store_path, key, entries })
    }

    /// Enrolls `secret` under `label` and persists the store atomically.
    ///
    /// Labels are unique: an existing label returns [`StoreError::DuplicateLabel`]. The label is
    /// 1 to 64 printable UTF-8 bytes with no control characters; the secret is 16 to 4096 bytes.
    /// The secret is read once and dropped; only keyed values are written.
    pub fn add(&mut self, label: &str, secret: &[u8]) -> Result<(), StoreError> {
        let entry = enroll(&self.key, label, secret).map_err(StoreError::Enroll)?;
        let Err(at) = self.entries.binary_search_by(|entry| entry.label.as_str().cmp(label)) else {
            return Err(StoreError::DuplicateLabel);
        };
        self.entries.insert(at, entry);
        if let Err(err) = self.persist() {
            self.entries.remove(at);
            return Err(err);
        }
        Ok(())
    }

    /// Removes the entry for `label` and persists the store atomically.
    ///
    /// Returns `true` if an entry was removed and `false` when the label was absent (the file is
    /// left untouched in that case). The removed secret's bytes cannot be recovered: re-enroll it
    /// from its source to add it again.
    pub fn remove(&mut self, label: &str) -> Result<bool, StoreError> {
        let Ok(at) = self.entries.binary_search_by(|entry| entry.label.as_str().cmp(label)) else {
            return Ok(false);
        };
        let removed = self.entries.remove(at);
        if let Err(err) = self.persist() {
            self.entries.insert(at, removed);
            return Err(err);
        }
        Ok(true)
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

    fn persist(&self) -> Result<(), StoreError> {
        let file = StoreFile { version: STORE_VERSION, entries: self.entries.iter().map(|entry| entry.to_record(&self.key)).collect() };
        let mut bytes = serde_json::to_vec_pretty(&file).map_err(|_| StoreError::Encode)?;
        bytes.push(b'\n');
        let temp = temp_path(&self.path);
        let written = write_temp(&temp, &bytes).and_then(|()| replace_file(&temp, &self.path));
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written.map_err(StoreError::Io)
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
    match fs::metadata(path) {
        Ok(meta) => {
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
        Err(err) if err.kind() == ErrorKind::NotFound => create_key_file(path),
        Err(err) => Err(StoreError::Io(err)),
    }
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

fn create_key_file(path: &Path) -> Result<Key, StoreError> {
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; KEY_LEN];
    rng.fill(&mut bytes).map_err(|_| StoreError::RandomUnavailable)?;
    let mut file = open_private_new(path).map_err(StoreError::Io)?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(path);
        return Err(StoreError::Io(err));
    }
    let key = Key::from_bytes(bytes);
    bytes.fill(0);
    Ok(key)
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

fn temp_path(store_path: &Path) -> PathBuf {
    let dir = store_path.parent().unwrap_or_else(|| Path::new("."));
    let name = store_path.file_name().map_or_else(|| "store".to_owned(), |name| name.to_string_lossy().into_owned());
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{name}.tmp-{}-{seq}", std::process::id()))
}

fn write_temp(temp: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private_new(temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    Ok(())
}

#[cfg(unix)]
fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(not(unix))]
fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.kind(), ErrorKind::AlreadyExists | ErrorKind::PermissionDenied) => {
            match fs::remove_file(to) {
                Ok(()) => {}
                Err(remove_err) if remove_err.kind() == ErrorKind::NotFound => {}
                Err(remove_err) => return Err(remove_err),
            }
            fs::rename(from, to)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests;
