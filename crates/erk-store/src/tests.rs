use std::fs;
use std::path::{Path, PathBuf};

use erk_scan::{EnrollError, Key, KnownHit, Record, RecordError, enroll};
use erk_testkit::Scratch;
use serde_json::json;

use super::*;

const SECRET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEF";
const KEY_A: [u8; 32] = [1; 32];
const KEY_B: [u8; 32] = [2; 32];

fn open_new(scratch: &Scratch) -> (Store, PathBuf, PathBuf) {
    let store_path = scratch.join("store.json");
    let key_path = scratch.join("key");
    let store = Store::open(&store_path, &key_path).expect("open store");
    (store, store_path, key_path)
}

fn open_err(store_path: &Path, key_path: &Path) -> StoreError {
    match Store::open(store_path, key_path) {
        Ok(_) => panic!("open unexpectedly succeeded"),
        Err(err) => err,
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("set mode");
    }
}

fn write_key(path: &Path, bytes: [u8; 32]) {
    write_private(path, &bytes);
}

fn fixed_record(label: &str, secret: &[u8]) -> Record {
    let key = Key::from_bytes(KEY_A);
    enroll(&key, label, secret).expect("enroll").to_record(&key)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn store_and_key_bytes_contain_no_secret_or_part_of_one() {
    let scratch = Scratch::new("store-leak");
    let (mut store, store_path, key_path) = open_new(&scratch);
    store.add("leak-test", SECRET).expect("add");
    let store_bytes = fs::read(&store_path).expect("read store");
    let key_bytes = fs::read(&key_path).expect("read key");
    for (name, bytes) in [("store", &store_bytes), ("key", &key_bytes)] {
        assert!(!contains(bytes, SECRET), "{name} holds the whole secret");
        for window in SECRET.windows(8) {
            assert!(!contains(bytes, window), "{name} holds an 8-byte window {:?} of the secret", String::from_utf8_lossy(window));
        }
    }
    // Every byte of SECRET is uppercase, which never appears in the lowercase JSON store (keys,
    // labels and hex), so the store cannot hold a 4-byte window either. The key is raw random
    // bytes, so only 8-byte windows are checked there.
    for window in SECRET.windows(4) {
        assert!(!contains(&store_bytes, window), "store holds a 4-byte window {:?} of the secret", String::from_utf8_lossy(window));
    }
    assert!(!contains(&store_bytes, &key_bytes), "the store holds the key bytes");
    assert_eq!(SECRET.len(), 32);
    assert!(SECRET.iter().all(u8::is_ascii_uppercase));
}

#[test]
fn the_store_file_has_the_documented_shape() {
    let scratch = Scratch::new("store-shape");
    let (mut store, store_path, _) = open_new(&scratch);
    store.add("leak-test", SECRET).expect("add");
    let bytes = fs::read(&store_path).expect("read store");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    let top = value.as_object().expect("top-level object");
    assert_eq!(top.len(), 2);
    assert_eq!(top["version"], 1);
    let entries = value["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1);
    let row = entries[0].as_object().expect("entry object");
    let mut keys: Vec<&str> = row.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["filter", "label", "len_mask", "secret_tag", "window_tag"]);
    assert_eq!(row["label"], "leak-test");
    for (field, len) in [("len_mask", 4), ("window_tag", 32), ("secret_tag", 32), ("filter", 16)] {
        let text = row[field].as_str().expect("hex string");
        assert_eq!(text.len(), len, "{field}");
        assert!(text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)), "{field} is not lowercase hex: {text}");
    }
    assert!(bytes.ends_with(b"\n"));
}

#[test]
fn a_key_is_created_private_and_apart_from_the_store() {
    let scratch = Scratch::new("store-key");
    let dir = scratch.join("state");
    let store_path = dir.join("store.json");
    let key_path = dir.join("key");
    let mut store = Store::open(&store_path, &key_path).expect("open");
    assert_eq!(store.list(), Vec::<&str>::new());
    assert!(key_path.is_file(), "open creates the key file");
    assert!(!store_path.exists(), "an empty store is not written until the first change");
    let key_bytes = fs::read(&key_path).expect("read key");
    assert_eq!(key_bytes.len(), 32);
    assert_ne!(store_path, key_path);
    #[cfg(unix)]
    {
        assert_eq!(mode_of(&dir), 0o700, "a directory we create is private");
        assert_eq!(mode_of(&key_path), 0o600, "the key file is private");
    }
    store.add("one", SECRET).expect("add");
    assert!(store_path.is_file(), "add writes the store");
    assert_ne!(store_path, key_path, "the key is in its own file");
    #[cfg(unix)]
    {
        assert_eq!(mode_of(&store_path), 0o600, "the store file is private");
        assert_eq!(mode_of(&dir.join(".store.json.lock")), 0o600, "the lock file is private");
    }

    let mut names: Vec<String> =
        fs::read_dir(&scratch).expect("read scratch").flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["state"]);
    let mut state_names: Vec<String> =
        fs::read_dir(&dir).expect("read state").flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    state_names.sort();
    assert_eq!(state_names, [".store.json.lock", "key", "store.json"], "no temporary file is left behind");
}

#[test]
fn add_list_remove_and_reopen_round_trip() {
    let scratch = Scratch::new("store-roundtrip");
    let (mut store, store_path, key_path) = open_new(&scratch);
    for label in ["zebra", "apple", "mango"] {
        store.add(label, SECRET).expect("add");
    }
    assert_eq!(store.list(), ["apple", "mango", "zebra"]);
    assert_eq!(store.entries().len(), 3);
    assert_eq!(store.entries()[0].label, "apple");
    assert_eq!(store.entries()[0].len, SECRET.len());
    let key_before = fs::read(&key_path).expect("read key");
    let with_three = fs::read(&store_path).expect("read store");

    assert!(store.remove("mango").expect("remove present"));
    assert_eq!(store.list(), ["apple", "zebra"]);
    assert_eq!(store.entries().len(), 2);
    let with_two = fs::read(&store_path).expect("read store");
    assert_ne!(with_three, with_two);
    assert!(!store.remove("mango").expect("remove absent"));
    assert_eq!(fs::read(&store_path).expect("read store"), with_two, "absent remove leaves the file");
    drop(store);

    let reopened = Store::open(&store_path, &key_path).expect("reopen");
    assert_eq!(reopened.list(), ["apple", "zebra"]);
    assert_eq!(reopened.entries().len(), 2);
    assert_eq!(reopened.entries()[0].label, "apple");
    assert_eq!(reopened.entries()[1].label, "zebra");
    assert_eq!(reopened.entries()[0].len, SECRET.len());
    assert_eq!(fs::read(&store_path).expect("read store"), with_two, "reopen does not rewrite the store");
    assert_eq!(fs::read(&key_path).expect("read key"), key_before, "reopen keeps the key");
    let mut names: Vec<String> =
        fs::read_dir(&scratch).expect("read scratch").flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, [".store.json.lock", "key", "store.json"], "add/remove leave no temporary file");
}

#[test]
fn duplicate_labels_are_rejected_and_leave_the_store_unchanged() {
    let scratch = Scratch::new("store-dup");
    let (mut store, store_path, _) = open_new(&scratch);
    store.add("dup", SECRET).expect("add");
    let before = fs::read(&store_path).expect("read store");
    let other = b"0123456789abcdef";
    let err = store.add("dup", other).expect_err("duplicate label");
    assert!(matches!(&err, StoreError::DuplicateLabel), "got {err:?}");
    let shown = format!("{err:?} {err}");
    assert!(!shown.contains("0123456789abcdef"));
    assert!(!shown.contains("ABCDEF"));
    assert_eq!(store.list(), ["dup"]);
    assert_eq!(fs::read(&store_path).expect("read store"), before);
}

#[test]
fn bad_labels_and_secret_lengths_are_rejected_without_quoting_input() {
    let scratch = Scratch::new("store-bad-input");
    let (mut store, store_path, _) = open_new(&scratch);
    let short = b"zq9xv7pl3mk8wr";
    let err = store.add("", SECRET).expect_err("empty label");
    assert!(matches!(&err, StoreError::Enroll(EnrollError::EmptyLabel)), "got {err:?}");
    let too_long_label = "a".repeat(65);
    let err = store.add(&too_long_label, SECRET).expect_err("label too long");
    assert!(matches!(&err, StoreError::Enroll(EnrollError::LabelTooLong)), "got {err:?}");
    assert!(!format!("{err:?} {err}").contains(&too_long_label));
    let err = store.add("bad\n", SECRET).expect_err("control in label");
    assert!(matches!(&err, StoreError::Enroll(EnrollError::LabelNotPrintable)), "got {err:?}");
    let err = store.add("short", short).expect_err("secret too short");
    assert!(matches!(&err, StoreError::Enroll(EnrollError::TooShort)), "got {err:?}");
    assert!(!format!("{err:?} {err}").contains("zq9x"));
    let err = store.add("long", &vec![b'x'; 4097]).expect_err("secret too long");
    assert!(matches!(&err, StoreError::Enroll(EnrollError::TooLong)), "got {err:?}");
    assert_eq!(store.list(), Vec::<&str>::new());
    assert!(!store_path.exists(), "a rejected add writes nothing");

    store.add("min", &[b'a'; 16]).expect("16 bytes is accepted");
    store.add("max", &vec![b'b'; 4096]).expect("4096 bytes is accepted");
    assert_eq!(store.list(), ["max", "min"]);
}

#[test]
fn an_existing_key_is_loaded_not_overwritten() {
    let scratch = Scratch::new("store-existing-key");
    let store_path = scratch.join("store.json");
    let key_path = scratch.join("key");
    write_key(&key_path, KEY_A);
    let mut store = Store::open(&store_path, &key_path).expect("open");
    assert_eq!(fs::read(&key_path).expect("read key"), KEY_A);
    store.add("label", &[b'Z'; 16]).expect("add");
    let record = store.entries()[0].to_record(&Key::from_bytes(KEY_A));
    assert_eq!(record.secret_tag, "2f9b3e6db1ac3601d2ce8c5bc8a8b163");
    assert_eq!(record.len_mask, "9eea");
    assert_eq!(fs::read(&key_path).expect("read key"), KEY_A);
}

#[test]
fn a_key_of_the_wrong_length_is_refused() {
    for len in [0usize, 31, 33] {
        let scratch = Scratch::new("store-key-len");
        let key_path = scratch.join("key");
        write_private(&key_path, &vec![0u8; len]);
        let store_path = scratch.join("store.json");
        let err = open_err(&store_path, &key_path);
        match err {
            StoreError::KeyWrongLength { len: got } => assert_eq!(got, len),
            other => panic!("want KeyWrongLength, got {other:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn an_existing_open_key_file_is_refused() {
    for mode in [0o640, 0o644, 0o660, 0o601] {
        let scratch = Scratch::new("store-key-mode");
        let key_path = scratch.join("key");
        write_key(&key_path, KEY_A);
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(mode)).expect("chmod key");
        }
        let store_path = scratch.join("store.json");
        let err = open_err(&store_path, &key_path);
        match err {
            StoreError::KeyPermissionsTooOpen { mode: got } => assert_eq!(got, mode),
            other => panic!("want KeyPermissionsTooOpen, got {other:?}"),
        }
    }
}

#[test]
fn a_different_key_cannot_unmask_or_load_the_store() {
    let scratch = Scratch::new("store-wrong-key");
    let store_path = scratch.join("store.json");
    let key_a = scratch.join("key-a");
    let key_b = scratch.join("key-b");
    write_key(&key_a, KEY_A);
    let mut store = Store::open(&store_path, &key_a).expect("open");
    store.add("label", &[b'Z'; 16]).expect("add");
    drop(store);
    write_key(&key_b, KEY_B);
    let err = open_err(&store_path, &key_b);
    assert!(matches!(&err, StoreError::InvalidRecord(RecordError::InvalidLength)), "got {err:?}");
    let shown = format!("{err:?} {err}");
    assert!(!shown.contains("ZZZZZZZZ"));
}

#[test]
fn store_matcher_finds_an_enrolled_secret_with_its_label() {
    let scratch = Scratch::new("store-matcher");
    let (mut store, _, _) = open_new(&scratch);
    store.add("label-one", SECRET).expect("add");
    let matcher = store.matcher().expect("matcher");
    assert!(!matcher.is_empty());
    let input = [b"before ".as_slice(), SECRET, b" after"].concat();
    assert_eq!(matcher.find(&input), vec![KnownHit { label: "label-one".to_owned(), range: 7..7usize.saturating_add(SECRET.len()) }]);
    drop(store);
    let reopened = Store::open(scratch.join("store.json"), scratch.join("key")).expect("reopen");
    assert_eq!(
        reopened.matcher().expect("reopened matcher").find(SECRET),
        vec![KnownHit { label: "label-one".to_owned(), range: 0..SECRET.len() }]
    );

    let empty_scratch = Scratch::new("store-matcher-empty");
    let (empty, _, _) = open_new(&empty_scratch);
    assert!(empty.matcher().expect("empty matcher").is_empty());
    assert_eq!(empty.matcher().expect("empty matcher").find(SECRET), Vec::<KnownHit>::new());
}

fn open_record_error(scratch: &Scratch, record: &Record) -> StoreError {
    let key_path = scratch.join("key");
    if !key_path.exists() {
        write_key(&key_path, KEY_A);
    }
    let store_path = scratch.join("store.json");
    let bytes = serde_json::to_vec(&json!({"version": 1, "entries": [record]})).expect("serialize store");
    fs::write(&store_path, bytes).expect("write store");
    let err = open_err(&store_path, &key_path);
    assert!(!format!("{err:?} {err}").contains(&record.secret_tag), "error quotes the record");
    err
}

fn assert_invalid_record(record: &Record, expected: RecordError) {
    let scratch = Scratch::new("store-invalid-record");
    let err = open_record_error(&scratch, record);
    match err {
        StoreError::InvalidRecord(actual) => assert_eq!(actual, expected),
        other => panic!("want InvalidRecord, got {other:?}"),
    }
}

#[test]
fn malformed_records_are_rejected() {
    let base = fixed_record("test", &[b'Z'; 16]);
    assert_eq!(base.len_mask, "9eea");
    assert_eq!(base.secret_tag, "2f9b3e6db1ac3601d2ce8c5bc8a8b163");

    let mut record = base.clone();
    record.label.clear();
    assert_invalid_record(&record, RecordError::Label(EnrollError::EmptyLabel));
    let mut record = base.clone();
    record.label = "bad\n".into();
    assert_invalid_record(&record, RecordError::Label(EnrollError::LabelNotPrintable));
    let mut record = base.clone();
    record.label = "a".repeat(65);
    assert_invalid_record(&record, RecordError::Label(EnrollError::LabelTooLong));
    let mut record = base.clone();
    record.len_mask = "9EEA".into();
    assert_invalid_record(&record, RecordError::BadLengthMask);
    let mut record = base.clone();
    record.len_mask = "81ea".into();
    assert_invalid_record(&record, RecordError::InvalidLength); // 15 bytes
    let mut record = base.clone();
    record.len_mask = "8ffa".into();
    assert_invalid_record(&record, RecordError::InvalidLength); // 4097 bytes
    let mut record = base.clone();
    record.window_tag.push('0');
    assert_invalid_record(&record, RecordError::BadWindowTag);
    let mut record = base.clone();
    record.secret_tag = "zz".into();
    assert_invalid_record(&record, RecordError::BadSecretTag);
    let mut record = base.clone();
    record.filter = "ffffffffffffffff".into();
    assert_invalid_record(&record, RecordError::BadFilter);
    let mut record = base.clone();
    record.filter.pop();
    assert_invalid_record(&record, RecordError::BadFilter);
}

#[test]
fn duplicate_labels_in_a_store_file_are_rejected() {
    let scratch = Scratch::new("store-dup-file");
    let record = fixed_record("dup", &[b'Z'; 16]);
    let key_path = scratch.join("key");
    write_key(&key_path, KEY_A);
    let store_path = scratch.join("store.json");
    let bytes = serde_json::to_vec(&json!({"version": 1, "entries": [record.clone(), record]})).expect("serialize");
    fs::write(&store_path, bytes).expect("write store");
    let err = open_err(&store_path, &key_path);
    assert!(matches!(err, StoreError::DuplicateLabel));
}

#[test]
fn malformed_store_files_are_rejected_without_quoting_their_contents() {
    let scratch = Scratch::new("store-malformed");
    let key_path = scratch.join("key");
    let store_path = scratch.join("store.json");
    write_key(&key_path, KEY_A);
    let marker = "TOPSECRET_MARKER_0123456789";
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (format!("{{\"version\":1,\"entries\":[\"{marker}\"").into_bytes(), "json"),
        (format!("{{\"version\":1,\"entries\":\"{marker}\"}}").into_bytes(), "store"),
        (b"not json".to_vec(), "json"),
        (b"{\"entries\":[]}".to_vec(), "store"),
        (b"{\"version\":2,\"entries\":[]}".to_vec(), "version"),
    ];
    for (content, kind) in cases {
        fs::write(&store_path, &content).expect("write store");
        let err = open_err(&store_path, &key_path);
        let shown = format!("{err:?} {err}");
        match kind {
            "json" => assert!(matches!(&err, StoreError::MalformedJson { .. }), "got {err:?}"),
            "store" => assert!(matches!(&err, StoreError::MalformedStore), "got {err:?}"),
            "version" => assert!(matches!(&err, StoreError::UnsupportedVersion { version: 2 }), "got {err:?}"),
            _ => unreachable!(),
        }
        assert!(!shown.contains(marker), "error quotes the file: {shown}");
        assert!(!shown.contains("not json"), "error quotes the file: {shown}");
    }
}

/// The names in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        fs::read_dir(dir).expect("read dir").map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

#[test]
fn issue_137_many_secrets_are_saved_once_as_one_by_one() {
    let scratch = Scratch::new("store-add-all");
    let key_path = scratch.join("key");
    write_key(&key_path, KEY_A);
    let secrets: Vec<(String, String)> = (0..200).rev().map(|i| (format!("label-{i}"), format!("a value of its own {i}"))).collect();
    let pairs = || secrets.iter().map(|(label, secret)| (label.as_str(), secret.as_bytes()));
    let mut at_once = Store::open(scratch.join("at-once.json"), &key_path).expect("open");
    at_once.add_all(pairs()).expect("add all");
    assert_eq!(at_once.saves(), 1);
    let mut one_by_one = Store::open(scratch.join("one-by-one.json"), &key_path).expect("open");
    for (label, secret) in pairs() {
        one_by_one.add(label, secret).expect("add");
    }
    assert_eq!(one_by_one.saves(), 200);
    let bytes = |name: &str| fs::read(scratch.join(name)).expect("read store");
    assert_eq!(bytes("at-once.json"), bytes("one-by-one.json"));
    assert_eq!(at_once.list(), one_by_one.list());
}

#[test]
fn add_all_adds_none_when_one_is_refused_and_writes_nothing_for_none() {
    let scratch = Scratch::new("store-all-or-none");
    let (mut store, store_path, _) = open_new(&scratch);
    store.add_all([]).expect("nothing to add");
    assert_eq!(names_in(&scratch), ["key"]);
    store.add("old", SECRET).expect("add");
    let before = fs::read(&store_path).expect("read store");
    let refused = [
        [("new", SECRET), ("short", &b"15 bytes of it."[..])],
        [("new", SECRET), ("bad\n", SECRET)],
        [("new", SECRET), ("old", SECRET)],
        [("new", SECRET), ("new", SECRET)],
    ];
    for secrets in refused {
        let err = store.add_all(secrets).expect_err("refused");
        assert!(matches!(err, StoreError::Enroll(_) | StoreError::DuplicateLabel), "got {err:?}");
        assert_eq!(store.list(), ["old"]);
        assert_eq!(fs::read(&store_path).expect("read store"), before);
    }
    assert_eq!(store.saves(), 1);
}

/// Two processes that opened the same store before either changed it.
#[test]
fn a_change_keeps_what_another_process_changed_since_the_store_was_opened() {
    let scratch = Scratch::new("store-two");
    let (mut a, store_path, key_path) = open_new(&scratch);
    let mut b = Store::open(&store_path, &key_path).expect("open again");
    a.add("from-a", SECRET).expect("add");
    b.add("from-b", SECRET).expect("add");
    assert_eq!(b.list(), ["from-a", "from-b"]);
    assert!(matches!(a.add("from-b", SECRET), Err(StoreError::DuplicateLabel)));
    assert!(a.remove("from-b").expect("remove"), "an entry added since is found");
    assert!(!b.remove("from-b").expect("remove"), "an entry removed since is absent");
    assert_eq!(Store::open(&store_path, &key_path).expect("reopen").list(), ["from-a"]);
}

#[test]
fn a_change_waits_for_the_lock_and_gives_up_at_the_limit() {
    let scratch = Scratch::new("store-lock");
    let store_path = scratch.join("store.json");
    let mut held = Some(lock(&store_path, || false).expect("a free lock"));
    let mut pauses = 0;
    let err = lock(&store_path, || {
        pauses += 1;
        pauses < 3
    })
    .expect_err("held to the limit");
    assert_eq!((err.kind(), pauses), (ErrorKind::TimedOut, 3));
    lock(&store_path, || held.take().is_some()).expect("taken once it is released");
}

/// What a stopped process with this process's id left behind is neither used nor overwritten.
#[test]
fn a_temporary_name_that_is_taken_is_skipped() {
    let scratch = Scratch::new("store-temp");
    let target = scratch.join("store.json");
    let taken: Vec<PathBuf> =
        (0..3).map(|i| sibling(&target, &format!("tmp-{}-{}", std::process::id(), TEMP_SEQ.load(Ordering::Relaxed) + i))).collect();
    for path in &taken {
        fs::write(path, "left behind").expect("write");
    }
    let temp = write_temp(&target, b"new").expect("write temp");
    assert_eq!(fs::read(&temp).expect("read"), b"new");
    for path in &taken {
        assert_eq!(fs::read(path).expect("read"), b"left behind");
    }
}

#[test]
fn a_key_created_meanwhile_is_used_and_a_dangling_link_is_not_replaced() {
    let scratch = Scratch::new("store-key-race");
    let key_path = scratch.join("key");
    write_key(&key_path, KEY_A);
    let key = create_key_file(&key_path).expect("the key that is there");
    let record = |key: &Key| enroll(key, "x", SECRET).expect("enroll").to_record(key).secret_tag;
    assert_eq!(record(&key), record(&Key::from_bytes(KEY_A)));
    assert_eq!(fs::read(&key_path).expect("read key"), KEY_A);
    assert_eq!(names_in(&scratch), ["key"]);
    #[cfg(unix)]
    {
        let link = scratch.join("link");
        std::os::unix::fs::symlink(scratch.join("not-mounted"), &link).expect("symlink");
        assert!(load_or_create_key(&link).is_err());
        assert_eq!(names_in(&scratch), ["key", "link"]);
        assert!(fs::symlink_metadata(&link).expect("metadata").is_symlink());
    }
}
