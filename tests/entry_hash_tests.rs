use custody::Entry;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("custody-entry-hash-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_entry() -> Entry {
    Entry {
        seq: 7,
        timestamp: "2026-01-02T03:04:05Z".to_string(),
        action: "intake".to_string(),
        file: "evidence.bin".to_string(),
        sha256: "ab".repeat(32),
        custodian: None,
        from: None,
        to: None,
        notes: None,
        prev_hash: custody::GENESIS_HASH.to_string(),
        entry_hash: "feedface".to_string(),
    }
}

#[test]
fn path_helpers_place_log_inside_custody_dir() {
    let root = Path::new("base").join("nested case");
    let custody_dir = custody::custody_dir(&root);
    let log_path = custody::log_path(&root);

    assert_eq!(custody_dir, root.join(custody::CUSTODY_DIR));
    assert_eq!(log_path.parent(), Some(custody_dir.as_path()));
    assert_eq!(
        log_path.file_name().and_then(|s| s.to_str()),
        Some(custody::LOG_FILE)
    );
    assert_ne!(custody_dir, root);
}

#[test]
fn hash_file_matches_known_sha256_vectors_and_streaming_boundaries() {
    let dir = TempDir::new();

    let empty = dir.path.join("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert_eq!(
        custody::hash_file(&empty).unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let abc = dir.path.join("abc.bin");
    fs::write(&abc, b"abc").unwrap();
    assert_eq!(
        custody::hash_file(&abc).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    for len in [
        1usize, 65_535, 65_536, 65_537, 131_071, 131_072, 131_073, 200_000,
    ] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let path = dir.path.join(format!("chunk-{len}.bin"));
        fs::write(&path, &data).unwrap();

        let digest = custody::hash_file(&path).unwrap();
        let expected = format!("{:x}", Sha256::digest(&data));
        assert_eq!(digest, expected, "length {len}");
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "digest must be lowercase hex: {digest}"
        );
        assert_eq!(custody::hash_file(&path).unwrap(), digest);
    }
}

#[test]
fn hash_file_errors_on_missing_path_and_directory() {
    let dir = TempDir::new();
    let missing = dir.path.join("missing-evidence.bin");
    let err = custody::hash_file(&missing).unwrap_err();
    let message = format!("{err:#}");
    assert!(message.contains("cannot open"), "message: {message}");
    assert!(
        message.contains("missing-evidence.bin"),
        "message: {message}"
    );

    assert!(custody::hash_file(&dir.path).is_err());
}

#[test]
fn canonical_bytes_use_declaration_order_and_exclude_entry_hash() {
    let entry = Entry {
        seq: 42,
        timestamp: "2026-03-04T05:06:07Z".to_string(),
        action: "transfer".to_string(),
        file: "evidence.bin".to_string(),
        sha256: "ab".repeat(32),
        custodian: Some("Carol".to_string()),
        from: Some("Alice".to_string()),
        to: Some("Bob".to_string()),
        notes: Some("quote \" \\ slash\nnext ☃".to_string()),
        prev_hash: "cd".repeat(32),
        entry_hash: "not-part-of-hash".to_string(),
    };

    let expected = format!(
        r#"{{"seq":42,"timestamp":"2026-03-04T05:06:07Z","action":"transfer","file":"evidence.bin","sha256":"{}","custodian":"Carol","from":"Alice","to":"Bob","notes":"quote \" \\ slash\nnext ☃","prev_hash":"{}"}}"#,
        "ab".repeat(32),
        "cd".repeat(32)
    );
    assert_eq!(entry.canonical_bytes(), expected.as_bytes());
    assert_eq!(
        entry.compute_hash(),
        format!("{:x}", Sha256::digest(expected.as_bytes()))
    );

    let mut different_stored_hash = entry.clone();
    different_stored_hash.entry_hash = "0".repeat(64);
    assert_eq!(
        different_stored_hash.canonical_bytes(),
        entry.canonical_bytes()
    );
    assert_eq!(different_stored_hash.compute_hash(), entry.compute_hash());

    let minimal = sample_entry();
    let expected_minimal = format!(
        r#"{{"seq":7,"timestamp":"2026-01-02T03:04:05Z","action":"intake","file":"evidence.bin","sha256":"{}","prev_hash":"{}"}}"#,
        "ab".repeat(32),
        custody::GENESIS_HASH
    );
    assert_eq!(minimal.canonical_bytes(), expected_minimal.as_bytes());

    let serialized = serde_json::to_string(&minimal).unwrap();
    assert!(!serialized.contains("custodian"));
    assert!(!serialized.contains("from"));
    assert!(!serialized.contains("to"));
    assert!(!serialized.contains("notes"));
    assert_eq!(serde_json::from_str::<Entry>(&serialized).unwrap(), minimal);
}

#[test]
fn canonical_bytes_ignore_input_key_order_and_whitespace() {
    let sha = "ab".repeat(32);
    let prev = "cd".repeat(32);
    let shuffled = format!(
        r#"  {{ "entry_hash" : "abc123", "prev_hash" : "{prev}", "notes" : "n", "to" : "B", "from" : "A", "custodian" : "C", "sha256" : "{sha}", "file" : "f.bin", "action" : "transfer", "timestamp" : "2026-01-01T00:00:00Z", "seq" : 3 }}  "#
    );
    let parsed: Entry = serde_json::from_str(&shuffled).unwrap();
    let direct = Entry {
        seq: 3,
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        action: "transfer".to_string(),
        file: "f.bin".to_string(),
        sha256: sha,
        custodian: Some("C".to_string()),
        from: Some("A".to_string()),
        to: Some("B".to_string()),
        notes: Some("n".to_string()),
        prev_hash: prev,
        entry_hash: "abc123".to_string(),
    };

    assert_eq!(parsed, direct);
    assert_eq!(parsed.canonical_bytes(), direct.canonical_bytes());
    assert_eq!(parsed.compute_hash(), direct.compute_hash());

    let pretty = serde_json::to_string_pretty(&direct).unwrap();
    let reparsed: Entry = serde_json::from_str(&pretty).unwrap();
    assert_eq!(reparsed, direct);
    assert_eq!(reparsed.compute_hash(), direct.compute_hash());
}

#[test]
fn entry_hash_changes_with_every_hashed_field_and_optional_presence() {
    let base = sample_entry();
    let base_hash = base.compute_hash();

    let mutations: [fn(&mut Entry); 10] = [
        |e| e.seq += 1,
        |e| e.timestamp.push('Z'),
        |e| e.action = "transfer".to_string(),
        |e| e.file = "other.bin".to_string(),
        |e| e.sha256 = "0".repeat(64),
        |e| e.custodian = Some("Alice".to_string()),
        |e| e.from = Some("Alice".to_string()),
        |e| e.to = Some("Bob".to_string()),
        |e| e.notes = Some("note".to_string()),
        |e| e.prev_hash = "1".repeat(64),
    ];
    for mutate in mutations {
        let mut changed = base.clone();
        mutate(&mut changed);
        assert_ne!(
            changed.canonical_bytes(),
            base.canonical_bytes(),
            "canonical bytes should change for {changed:?}"
        );
        assert_ne!(
            changed.compute_hash(),
            base_hash,
            "hash should change for {changed:?}"
        );
    }

    let mut empty_notes = base.clone();
    empty_notes.notes = Some(String::new());
    assert_ne!(empty_notes.compute_hash(), base_hash);
    let json = serde_json::to_string(&empty_notes).unwrap();
    assert!(json.contains(r#""notes":"""#));
    let round_trip: Entry = serde_json::from_str(&json).unwrap();
    assert_eq!(round_trip.notes.as_deref(), Some(""));
    assert_eq!(round_trip, empty_notes);
}

#[test]
fn entry_serde_enforces_required_fields_types_and_unknown_field_rejection() {
    let mut base = sample_entry();
    base.notes = Some("tab\tline\n\"quoted\" \\ ☃ 🦀".to_string());
    base.seq = u64::MAX;
    let json = serde_json::to_string(&base).unwrap();
    let decoded: Entry = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, base);
    assert_eq!(decoded.canonical_bytes(), base.canonical_bytes());
    assert!(json.contains("18446744073709551615"));

    let value = serde_json::to_value(sample_entry()).unwrap();
    let map = value.as_object().unwrap();
    for required in [
        "seq",
        "timestamp",
        "action",
        "file",
        "sha256",
        "prev_hash",
        "entry_hash",
    ] {
        let mut missing = map.clone();
        assert!(missing.remove(required).is_some());
        assert!(
            serde_json::from_value::<Entry>(serde_json::Value::Object(missing)).is_err(),
            "missing {required} must fail"
        );
    }

    let mut unknown = map.clone();
    unknown.insert("extra".to_string(), serde_json::json!(true));
    assert!(serde_json::from_value::<Entry>(serde_json::Value::Object(unknown)).is_err());

    for bad_seq in [
        serde_json::json!("1"),
        serde_json::json!(-1),
        serde_json::json!(1.5),
    ] {
        let mut invalid = map.clone();
        invalid.insert("seq".to_string(), bad_seq);
        assert!(serde_json::from_value::<Entry>(serde_json::Value::Object(invalid)).is_err());
    }
}
