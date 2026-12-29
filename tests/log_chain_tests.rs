use custody::Entry;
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
            std::env::temp_dir().join(format!("custody-log-chain-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn init(&self, case_id: &str) {
        custody::init_case(&self.path, case_id).unwrap();
    }

    fn write(&self, name: &str, contents: &[u8]) {
        fs::write(self.path.join(name), contents).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_chain(
    root: &Path,
    file: &str,
    seqs: &[u64],
    timestamps: &[&str],
    mut prev_hash: String,
) -> Vec<Entry> {
    assert_eq!(seqs.len(), timestamps.len());
    let sha256 = custody::hash_file(&root.join(file)).unwrap();
    let mut entries = Vec::new();
    for (seq, ts) in seqs.iter().zip(timestamps.iter()) {
        let entry = Entry {
            seq: *seq,
            timestamp: (*ts).to_string(),
            action: "intake".to_string(),
            file: file.to_string(),
            sha256: sha256.clone(),
            custodian: Some("Alice".to_string()),
            from: None,
            to: None,
            notes: None,
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        let entry = Entry {
            entry_hash: entry.compute_hash(),
            ..entry
        };
        prev_hash = entry.entry_hash.clone();
        entries.push(entry);
    }
    entries
}

fn write_entries(root: &Path, entries: &[Entry]) {
    let mut text = String::new();
    for e in entries {
        text.push_str(&serde_json::to_string(e).unwrap());
        text.push('\n');
    }
    fs::write(custody::log_path(root), text).unwrap();
}

#[test]
fn init_case_creates_missing_parents_and_refuses_overwrite_or_non_dir_targets() {
    let temp = TempDir::new();
    let nested = temp.path.join("outer").join("inner case");
    custody::init_case(&nested, "CASE-NESTED").unwrap();

    assert_eq!(
        fs::read_to_string(nested.join(custody::CUSTODY_DIR).join(custody::CASE_FILE)).unwrap(),
        "CASE-NESTED\n"
    );
    assert_eq!(fs::read_to_string(custody::log_path(&nested)).unwrap(), "");
    assert_eq!(custody::case_id(&nested).unwrap(), "CASE-NESTED");
    assert!(custody::read_log(&nested).unwrap().is_empty());
    assert!(custody::verify(&nested).unwrap().ok());

    fs::write(nested.join("item.bin"), b"payload").unwrap();
    custody::intake(&nested, "item.bin", "Alice", None).unwrap();
    let case_before = fs::read(nested.join(custody::CUSTODY_DIR).join(custody::CASE_FILE)).unwrap();
    let log_before = fs::read(custody::log_path(&nested)).unwrap();

    let err = custody::init_case(&nested, "CASE-SECOND").unwrap_err();
    assert!(err.to_string().contains("already exists"));
    assert_eq!(
        fs::read(nested.join(custody::CUSTODY_DIR).join(custody::CASE_FILE),).unwrap(),
        case_before
    );
    assert_eq!(fs::read(custody::log_path(&nested)).unwrap(), log_before);
    assert!(custody::verify(&nested).unwrap().ok());

    let occupied = temp.path.join("occupied");
    fs::create_dir_all(&occupied).unwrap();
    fs::write(custody::custody_dir(&occupied), b"regular file").unwrap();
    assert!(custody::init_case(&occupied, "OTHER").is_err());
    assert_eq!(
        fs::read(custody::custody_dir(&occupied)).unwrap(),
        b"regular file"
    );

    let file_root = temp.path.join("root-is-a-file");
    fs::write(&file_root, b"keep").unwrap();
    assert!(custody::init_case(&file_root, "OTHER").is_err());
    assert_eq!(fs::read(&file_root).unwrap(), b"keep");
}

#[test]
fn init_case_rejects_carriage_returns_and_non_breaking_space_only_ids() {
    let temp = TempDir::new();
    for (index, bad) in ["\r", "CASE\rINJECTED", "\r\n", "\u{00a0}"]
        .iter()
        .enumerate()
    {
        let root = temp.path.join(format!("case-{index}"));
        assert!(
            custody::init_case(&root, bad).is_err(),
            "case id {bad:?} must be rejected"
        );
        assert!(!custody::custody_dir(&root).exists());
    }

    let root = temp.path.join("unicode");
    custody::init_case(&root, "CASE-Ω-2026").unwrap();
    assert_eq!(custody::case_id(&root).unwrap(), "CASE-Ω-2026");
}

#[test]
fn case_id_trims_content_and_errors_when_missing_invalid_or_not_a_file() {
    let temp = TempDir::new();
    temp.init("CASE-TRIM");
    let case_file = temp
        .path
        .join(custody::CUSTODY_DIR)
        .join(custody::CASE_FILE);

    fs::write(&case_file, "\t CASE-EDITED \r\n").unwrap();
    assert_eq!(custody::case_id(&temp.path).unwrap(), "CASE-EDITED");

    fs::write(&case_file, [0xff, 0xfe]).unwrap();
    let err = custody::case_id(&temp.path).unwrap_err();
    assert!(format!("{err:#}").contains("reading"));

    fs::remove_file(&case_file).unwrap();
    let err = custody::case_id(&temp.path).unwrap_err();
    assert!(format!("{err:#}").contains("reading"));

    fs::create_dir(&case_file).unwrap();
    assert!(custody::case_id(&temp.path).is_err());
}

#[test]
fn log_operations_error_when_log_is_missing_or_not_a_regular_file() {
    let temp = TempDir::new();
    temp.write("item.bin", b"payload");

    for err in [
        custody::read_log(&temp.path).unwrap_err(),
        custody::verify(&temp.path).unwrap_err(),
        custody::report(&temp.path).unwrap_err(),
        custody::intake(&temp.path, "item.bin", "Alice", None).unwrap_err(),
        custody::transfer(&temp.path, "item.bin", "A", "B", None).unwrap_err(),
    ] {
        assert!(
            err.to_string().contains("no custody log found at"),
            "unexpected error: {err:#}"
        );
    }
    assert!(!custody::custody_dir(&temp.path).exists());

    temp.init("LOG-DIR");
    let log = custody::log_path(&temp.path);
    fs::remove_file(&log).unwrap();
    fs::create_dir(&log).unwrap();
    assert!(custody::read_log(&temp.path).is_err());
    assert!(custody::verify(&temp.path).is_err());
    assert!(custody::report(&temp.path).is_err());
    assert!(custody::intake(&temp.path, "item.bin", "Alice", None).is_err());
    assert!(custody::transfer(&temp.path, "item.bin", "A", "B", None).is_err());
    assert!(log.is_dir());
}

#[test]
fn crlf_blank_lines_and_trailing_spaces_survive_reads_and_appends() {
    let temp = TempDir::new();
    temp.init("CRLF-1");
    for name in ["a.bin", "b.bin", "c.bin", "d.bin"] {
        temp.write(name, name.as_bytes());
    }
    custody::intake(&temp.path, "a.bin", "Alice", None).unwrap();
    custody::intake(&temp.path, "b.bin", "Bob", Some("second")).unwrap();
    let original = custody::read_log(&temp.path).unwrap();

    let decorated = format!(
        "\r\n  \t\r\n  {} \t\r\n\t\r\n{}\r\n\r\n   ",
        serde_json::to_string(&original[0]).unwrap(),
        serde_json::to_string(&original[1]).unwrap()
    );
    fs::write(custody::log_path(&temp.path), &decorated).unwrap();

    assert_eq!(custody::read_log(&temp.path).unwrap(), original);
    let v = custody::verify(&temp.path).unwrap();
    assert!(v.ok(), "chain errors: {:?}", v.chain_errors);

    custody::intake(&temp.path, "c.bin", "Carol", None).unwrap();
    custody::intake(&temp.path, "d.bin", "Dan", None).unwrap();
    let entries = custody::read_log(&temp.path).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[2].seq, 3);
    assert_eq!(entries[3].seq, 4);
    assert_eq!(entries[2].prev_hash, original[1].entry_hash);
    assert_eq!(entries[3].prev_hash, entries[2].entry_hash);
    assert!(custody::verify(&temp.path).unwrap().ok());
}

#[test]
fn malformed_line_reports_physical_line_and_blocks_append() {
    let temp = TempDir::new();
    temp.init("MALFORMED-1");
    temp.write("a.bin", b"aaa");
    temp.write("b.bin", b"bbb");
    temp.write("c.bin", b"ccc");
    custody::intake(&temp.path, "a.bin", "Alice", None).unwrap();
    custody::transfer(&temp.path, "a.bin", "Alice", "Bob", None).unwrap();
    let lines: Vec<String> = fs::read_to_string(custody::log_path(&temp.path))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();

    let corrupted = format!("\n\n{}\n   \n{{broken-json\n{}\n", lines[0], lines[1]);
    fs::write(custody::log_path(&temp.path), &corrupted).unwrap();

    let read_err = custody::read_log(&temp.path).unwrap_err();
    assert!(
        format!("{read_err:#}").contains("parsing log line 5"),
        "unexpected error: {read_err:#}"
    );

    let v = custody::verify(&temp.path).unwrap();
    assert!(!v.chain_ok);
    assert!(!v.ok());
    assert!(
        v.chain_errors
            .iter()
            .any(|e| e.contains("invalid entry on log line 5")),
        "errors: {:?}",
        v.chain_errors
    );
    assert_eq!(v.files.len(), 1);
    assert!(v.files[0].ok);

    assert!(custody::intake(&temp.path, "b.bin", "Carol", None).is_err());
    assert!(custody::transfer(&temp.path, "a.bin", "Bob", "Carol", None).is_err());
    assert_eq!(
        fs::read_to_string(custody::log_path(&temp.path)).unwrap(),
        corrupted
    );
}

#[test]
fn non_utf8_log_line_is_reported_by_verify_and_refused_by_append() {
    let temp = TempDir::new();
    temp.init("UTF8-1");
    temp.write("a.bin", b"aaa");
    temp.write("b.bin", b"bbb");
    custody::intake(&temp.path, "a.bin", "Alice", None).unwrap();
    custody::intake(&temp.path, "b.bin", "Bob", None).unwrap();

    let log = custody::log_path(&temp.path);
    let text = fs::read_to_string(&log).unwrap();
    let mut lines = text.lines();
    let l1 = lines.next().unwrap();
    let l2 = lines.next().unwrap();
    let mut raw = Vec::new();
    raw.extend_from_slice(format!("{l1}\n").as_bytes());
    raw.extend_from_slice(&[0xff, 0xfe, b'\n']);
    raw.extend_from_slice(format!("{l2}\n").as_bytes());
    fs::write(&log, &raw).unwrap();

    assert!(custody::read_log(&temp.path).is_err());

    let v = custody::verify(&temp.path).unwrap();
    assert!(!v.chain_ok);
    assert!(!v.ok());
    assert!(
        v.chain_errors
            .iter()
            .any(|e| e.contains("invalid entry on log line 2")),
        "errors: {:?}",
        v.chain_errors
    );
    assert_eq!(v.files.len(), 2);
    assert!(v.files.iter().all(|f| f.ok));

    let md = custody::report(&temp.path).unwrap();
    assert!(md.contains("Chain integrity: **FAIL**"));
    assert!(md.contains("invalid entry on log line 2"));
    assert!(md.contains("**Overall result: FAIL**"));

    assert!(custody::intake(&temp.path, "b.bin", "Bob", None).is_err());
    assert!(custody::transfer(&temp.path, "b.bin", "Bob", "Carol", None).is_err());
    assert_eq!(fs::read(&log).unwrap(), raw);
}

#[test]
fn reordered_and_replayed_entries_fail_on_sequence_and_links_not_content_hashes() {
    let temp = TempDir::new();
    temp.init("ORDER-1");
    for name in ["a.bin", "b.bin"] {
        temp.write(name, name.as_bytes());
    }
    custody::intake(&temp.path, "a.bin", "Alice", None).unwrap();
    custody::intake(&temp.path, "b.bin", "Bob", None).unwrap();
    let original = custody::read_log(&temp.path).unwrap();

    write_entries(&temp.path, &[original[1].clone(), original[0].clone()]);
    let reordered = custody::verify(&temp.path).unwrap();
    assert!(!reordered.chain_ok);
    assert!(reordered
        .chain_errors
        .iter()
        .any(|e| e == "seq mismatch at position 1: expected 1, found 2"));
    assert!(reordered
        .chain_errors
        .iter()
        .any(|e| e == "seq mismatch at position 2: expected 2, found 1"));
    assert!(reordered
        .chain_errors
        .iter()
        .any(|e| e == "prev_hash mismatch at seq 1: chain link broken"));
    assert!(!reordered
        .chain_errors
        .iter()
        .any(|e| e.contains("entry_hash mismatch")));

    write_entries(
        &temp.path,
        &[
            original[0].clone(),
            original[1].clone(),
            original[0].clone(),
        ],
    );
    let replayed = custody::verify(&temp.path).unwrap();
    assert!(!replayed.chain_ok);
    assert!(replayed
        .chain_errors
        .iter()
        .any(|e| e == "seq mismatch at position 3: expected 3, found 1"));
    assert!(replayed
        .chain_errors
        .iter()
        .any(|e| e == "prev_hash mismatch at seq 1: chain link broken"));
    assert!(!replayed
        .chain_errors
        .iter()
        .any(|e| e.contains("entry_hash mismatch")));
    assert!(custody::intake(&temp.path, "a.bin", "Alice", None).is_err());
}

#[test]
fn sequence_numbers_and_genesis_link_are_checked_even_with_recomputed_hashes() {
    let temp = TempDir::new();
    temp.init("REHASH-1");
    temp.write("item.bin", b"payload");

    let gap = build_chain(
        &temp.path,
        "item.bin",
        &[1, 3],
        &["2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"],
        custody::GENESIS_HASH.to_string(),
    );
    write_entries(&temp.path, &gap);
    let v = custody::verify(&temp.path).unwrap();
    assert_eq!(
        v.chain_errors,
        vec!["seq mismatch at position 2: expected 2, found 3".to_string()]
    );
    assert!(!v.chain_ok && v.files[0].ok);

    let zero_seq = build_chain(
        &temp.path,
        "item.bin",
        &[0],
        &["2026-01-01T00:00:00Z"],
        custody::GENESIS_HASH.to_string(),
    );
    write_entries(&temp.path, &zero_seq);
    assert_eq!(
        custody::verify(&temp.path).unwrap().chain_errors,
        vec!["seq mismatch at position 1: expected 1, found 0".to_string()]
    );

    let fake_genesis = build_chain(
        &temp.path,
        "item.bin",
        &[1, 2],
        &["2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"],
        "ff".repeat(32),
    );
    write_entries(&temp.path, &fake_genesis);
    assert_eq!(
        custody::verify(&temp.path).unwrap().chain_errors,
        vec!["case identifier mismatch at seq 1: first prev_hash does not match the current case identifier".to_string()]
    );

    let mut relinked_only_first = build_chain(
        &temp.path,
        "item.bin",
        &[1, 2],
        &["2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z"],
        custody::GENESIS_HASH.to_string(),
    );
    relinked_only_first[0].custodian = Some("Mallory".to_string());
    relinked_only_first[0].entry_hash = relinked_only_first[0].compute_hash();
    write_entries(&temp.path, &relinked_only_first);
    assert_eq!(
        custody::verify(&temp.path).unwrap().chain_errors,
        vec!["prev_hash mismatch at seq 2: chain link broken".to_string()]
    );
}

#[test]
fn append_completes_dangling_cr_and_accepts_whitespace_only_log() {
    let crlf_temp = TempDir::new();
    crlf_temp.init("CR-TAIL");
    crlf_temp.write("a.bin", b"aaa");
    crlf_temp.write("b.bin", b"bbb");
    crlf_temp.write("c.bin", b"ccc");
    custody::intake(&crlf_temp.path, "a.bin", "Alice", None).unwrap();
    custody::intake(&crlf_temp.path, "b.bin", "Bob", None).unwrap();

    let log = custody::log_path(&crlf_temp.path);
    let original = custody::read_log(&crlf_temp.path).unwrap();
    let l1 = serde_json::to_string(&original[0]).unwrap();
    let l2 = serde_json::to_string(&original[1]).unwrap();
    fs::write(&log, format!("{l1}\r\n{l2}\r")).unwrap();
    assert!(custody::verify(&crlf_temp.path).unwrap().ok());

    custody::intake(&crlf_temp.path, "c.bin", "Carol", None).unwrap();
    let raw = fs::read_to_string(&log).unwrap();
    assert!(raw.starts_with(&format!("{l1}\r\n{l2}\r\n")));
    assert!(raw.ends_with('\n'));
    assert_eq!(custody::read_log(&crlf_temp.path).unwrap().len(), 3);
    assert!(custody::verify(&crlf_temp.path).unwrap().ok());

    let blank_temp = TempDir::new();
    blank_temp.init("SPACE-ONLY");
    blank_temp.write("a.bin", b"aaa");
    fs::write(custody::log_path(&blank_temp.path), b" \t  ").unwrap();
    assert!(custody::read_log(&blank_temp.path).unwrap().is_empty());
    assert!(custody::verify(&blank_temp.path).unwrap().ok());

    let entry = custody::intake(&blank_temp.path, "a.bin", "Alice", None).unwrap();
    assert_eq!(entry.seq, 1);
    assert_ne!(entry.prev_hash, custody::GENESIS_HASH);
    assert!(custody::verify(&blank_temp.path).unwrap().ok());
}
