//! Integration tests for custody: chain integrity, tamper detection,
//! and transfer chaining. Uses only std (no tempfile dependency).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempCase {
    root: PathBuf,
}

impl TempCase {
    fn new(case_id: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("custody-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        custody::init_case(&root, case_id).unwrap();
        Self { root }
    }

    fn write_file(&self, name: &str, contents: &[u8]) {
        fs::write(self.root.join(name), contents).unwrap();
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn good_log_passes_verification() {
    let case = TempCase::new("CASE-001");
    case.write_file("photo.jpg", b"fake image bytes 12345");

    custody::intake(
        &case.root,
        "photo.jpg",
        "Officer Example",
        Some("seized at scene"),
    )
    .unwrap();
    custody::transfer(&case.root, "photo.jpg", "Officer Example", "J. Doe", None).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(v.chain_ok, "chain should be intact: {:?}", v.chain_errors);
    assert!(v.ok(), "verification should pass");
    assert_eq!(v.files.len(), 1);
    assert!(v.files[0].ok);

    // Log structure sanity: 2 entries with sequence numbers and chain links.
    let entries = custody::read_log(&case.root).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 1);
    assert_ne!(entries[0].prev_hash, custody::GENESIS_HASH);
    assert_eq!(entries[1].seq, 2);
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
    // Each stored entry_hash matches its canonical recomputation.
    for e in &entries {
        assert_eq!(e.entry_hash, e.compute_hash());
    }
}

#[test]
fn tampering_with_logged_file_fails_verify() {
    let case = TempCase::new("CASE-002");
    case.write_file("evidence.bin", b"original evidence contents");

    custody::intake(&case.root, "evidence.bin", "Officer Example", None).unwrap();

    // Good state passes.
    assert!(custody::verify(&case.root).unwrap().ok());

    // Tamper with the evidence file.
    case.write_file("evidence.bin", b"ALTERED evidence contents");

    let v = custody::verify(&case.root).unwrap();
    assert!(!v.ok(), "tampered file must fail verification");
    assert!(v.chain_ok, "chain itself is still intact");
    assert!(!v.files[0].ok);
    assert!(v.files[0].detail.contains("mismatch"));
    assert_ne!(
        v.files[0].current_sha256.as_deref(),
        Some(v.files[0].logged_sha256.as_str())
    );
}

#[test]
fn editing_log_entry_breaks_chain_and_is_detected() {
    let case = TempCase::new("CASE-003");
    case.write_file("disk.img", b"disk image bytes");

    custody::intake(&case.root, "disk.img", "J. Doe", Some("forensic image")).unwrap();
    custody::transfer(&case.root, "disk.img", "J. Doe", "Officer Example", None).unwrap();

    // Attacker edits the custodian name in the first log line.
    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    let tampered = text.replacen("J. Doe", "Mallory Intruder", 1);
    assert_ne!(text, tampered);
    fs::write(&log, tampered).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(!v.ok(), "edited log must fail verification");
    assert!(!v.chain_ok, "chain must be reported broken");
    assert!(
        v.chain_errors
            .iter()
            .any(|e| e.contains("entry_hash mismatch at seq 1")),
        "expected entry_hash mismatch at seq 1, got: {:?}",
        v.chain_errors
    );
    // Note: entry 2's prev_hash still matches entry 1's *stored* entry_hash, so
    // detection comes from the recomputed entry_hash mismatch. If an attacker
    // also recomputed entry 1's entry_hash, the prev_hash link into seq 2 would
    // break instead (covered by deleting_a_log_line_breaks_chain).
    // Files themselves are untouched, so file verification still passes.
    assert!(v.files.iter().all(|f| f.ok));
}

#[test]
fn deleting_a_log_line_breaks_chain() {
    let case = TempCase::new("CASE-004");
    case.write_file("a.dat", b"aaa");
    case.write_file("b.dat", b"bbb");

    custody::intake(&case.root, "a.dat", "Officer Example", None).unwrap();
    custody::intake(&case.root, "b.dat", "Officer Example", None).unwrap();

    // Remove the first line entirely.
    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    let rest: String = text.lines().skip(1).map(|l| format!("{l}\n")).collect();
    fs::write(&log, rest).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(!v.chain_ok);
    assert!(!v.ok());
}

#[test]
fn transfer_entries_chain_correctly() {
    let case = TempCase::new("CASE-005");
    case.write_file("phone.tar", b"phone dump archive");

    custody::intake(&case.root, "phone.tar", "Officer Example", None).unwrap();
    custody::transfer(
        &case.root,
        "phone.tar",
        "Officer Example",
        "J. Doe",
        Some("lab handoff"),
    )
    .unwrap();
    custody::transfer(&case.root, "phone.tar", "J. Doe", "Analyst Example", None).unwrap();

    let entries = custody::read_log(&case.root).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].action, "intake");
    assert_eq!(entries[1].action, "transfer");
    assert_eq!(entries[2].action, "transfer");
    assert_eq!(entries[1].from.as_deref(), Some("Officer Example"));
    assert_eq!(entries[1].to.as_deref(), Some("J. Doe"));
    assert_eq!(entries[2].from.as_deref(), Some("J. Doe"));
    assert_eq!(entries[2].to.as_deref(), Some("Analyst Example"));

    // Chain links.
    assert_ne!(entries[0].prev_hash, custody::GENESIS_HASH);
    assert_eq!(entries[1].prev_hash, entries[0].entry_hash);
    assert_eq!(entries[2].prev_hash, entries[1].entry_hash);

    // Same file, unchanged: sha256 identical across all entries.
    assert_eq!(entries[0].sha256, entries[1].sha256);
    assert_eq!(entries[1].sha256, entries[2].sha256);

    let v = custody::verify(&case.root).unwrap();
    assert!(v.ok(), "transfer chain should verify cleanly");
}

#[test]
fn transfer_requires_prior_intake() {
    let case = TempCase::new("CASE-006");
    case.write_file("newfile.dat", b"never intaken");
    let err = custody::transfer(&case.root, "newfile.dat", "J. Doe", "Officer Example", None);
    assert!(err.is_err(), "transfer without intake must fail");
}

#[test]
fn report_renders_markdown_with_chain_status() {
    let case = TempCase::new("CASE-007");
    case.write_file("video.mp4", b"video bytes");
    custody::intake(&case.root, "video.mp4", "Officer Example", None).unwrap();

    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("# Chain-of-Custody Report"));
    assert!(md.contains("CASE-007"));
    assert!(md.contains("video.mp4"));
    assert!(md.contains("**Overall result: PASS**"));
}

#[test]
fn unknown_extra_field_in_log_line_breaks_verification() {
    let case = TempCase::new("CASE-008");
    case.write_file("evidence.bin", b"evidence bytes");
    custody::intake(&case.root, "evidence.bin", "Officer Example", None).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());

    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    let tampered = text.replacen('{', "{\"court_admissible\":true,", 1);
    assert_ne!(text, tampered);
    fs::write(&log, tampered).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(
        !v.chain_ok,
        "extra unhashed JSON field must break chain verification"
    );
    assert!(!v.ok());
    assert!(custody::read_log(&case.root).is_err());
}

#[test]
fn unparseable_log_line_reports_chain_failure_not_error() {
    for corrupt in [
        |line: &str| line[..line.len().min(25)].to_string(),
        |line: &str| line.replacen("\"seq\":2", "\"seq\":\"two\"", 1),
        |line: &str| format!("not json {line}"),
    ] {
        let case = TempCase::new("CASE-009");
        case.write_file("a.dat", b"aaa");
        case.write_file("b.dat", b"bbb");
        custody::intake(&case.root, "a.dat", "Officer Example", None).unwrap();
        custody::intake(&case.root, "b.dat", "Officer Example", None).unwrap();

        let log = custody::log_path(&case.root);
        let text = fs::read_to_string(&log).unwrap();
        let lines: Vec<String> = text
            .lines()
            .enumerate()
            .map(|(i, l)| if i == 1 { corrupt(l) } else { l.to_string() })
            .collect();
        fs::write(&log, format!("{}\n", lines.join("\n"))).unwrap();

        let v = custody::verify(&case.root).expect("verify should report, not error");
        assert!(!v.chain_ok, "corrupted line must fail chain");
        assert!(!v.ok());
        assert!(
            v.chain_errors.iter().any(|e| e.contains("line 2")),
            "expected error mentioning line 2, got: {:?}",
            v.chain_errors
        );

        let md = custody::report(&case.root).expect("report should render on broken chain");
        assert!(md.contains("**Overall result: FAIL**"));
    }
}

#[test]
fn intake_rejects_blank_custodian() {
    let case = TempCase::new("CASE-010");
    case.write_file("item.bin", b"data");
    for bad in ["", "   ", "\t"] {
        assert!(
            custody::intake(&case.root, "item.bin", bad, None).is_err(),
            "blank custodian {bad:?} must be rejected"
        );
    }
    assert!(custody::read_log(&case.root).unwrap().is_empty());
}

#[test]
fn duplicate_intake_is_rejected() {
    let case = TempCase::new("CASE-011");
    case.write_file("item.bin", b"data");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    assert!(custody::intake(&case.root, "item.bin", "Bob", None).is_err());
    assert!(custody::intake(&case.root, "item.bin", "Alice", None).is_err());
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 1);
}

#[test]
fn transfer_enforces_current_custodian_and_nonblank_parties() {
    let case = TempCase::new("CASE-012");
    case.write_file("item.bin", b"data");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();

    assert!(custody::transfer(&case.root, "item.bin", "Bob", "Carol", None).is_err());
    assert!(custody::transfer(&case.root, "item.bin", "", "Carol", None).is_err());
    assert!(custody::transfer(&case.root, "item.bin", "Alice", "   ", None).is_err());
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 1);

    custody::transfer(&case.root, "item.bin", "Alice", "Bob", None).unwrap();

    assert!(custody::transfer(&case.root, "item.bin", "Alice", "Carol", None).is_err());
    custody::transfer(&case.root, "item.bin", "Bob", "Carol", None).unwrap();
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 3);
    assert!(custody::verify(&case.root).unwrap().ok());
}

#[test]
fn init_rejects_invalid_case_id_without_creating_partial_dir() {
    let case = TempCase::new("CASE-013");
    let sub = case.root.join("subcase");
    fs::create_dir_all(&sub).unwrap();

    for bad in ["", "   ", "CASE\nINJECTED"] {
        assert!(
            custody::init_case(&sub, bad).is_err(),
            "case id {bad:?} must be rejected"
        );
        assert!(!custody::custody_dir(&sub).exists());
    }

    custody::init_case(&sub, "CASE-013-SUB").unwrap();
    assert_eq!(custody::case_id(&sub).unwrap(), "CASE-013-SUB");
}

#[test]
fn append_with_missing_trailing_newline_keeps_jsonl_valid() {
    let case = TempCase::new("CASE-014");
    case.write_file("a.dat", b"aaa");
    case.write_file("b.dat", b"bbb");
    case.write_file("c.dat", b"ccc");
    custody::intake(&case.root, "a.dat", "Alice", None).unwrap();

    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    fs::write(&log, text.trim_end_matches('\n')).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());

    custody::intake(&case.root, "b.dat", "Bob", None).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());

    let text = fs::read_to_string(&log).unwrap();
    fs::write(&log, text.trim_end_matches('\n')).unwrap();
    custody::transfer(&case.root, "a.dat", "Alice", "Carol", None).unwrap();

    let entries = custody::read_log(&case.root).unwrap();
    assert_eq!(entries.len(), 3);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(e.seq, i as u64 + 1);
    }
    assert!(custody::verify(&case.root).unwrap().ok());
}

#[test]
fn intake_and_transfer_refuse_to_append_to_broken_chain() {
    let case = TempCase::new("CASE-015");
    case.write_file("a.dat", b"aaa");
    case.write_file("b.dat", b"bbb");
    case.write_file("c.dat", b"ccc");
    custody::intake(&case.root, "a.dat", "Alice", None).unwrap();
    custody::intake(&case.root, "b.dat", "Bob", None).unwrap();

    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    let rest: String = text.lines().skip(1).map(|l| format!("{l}\n")).collect();
    fs::write(&log, &rest).unwrap();

    assert!(custody::intake(&case.root, "c.dat", "Carol", None).is_err());
    assert!(custody::transfer(&case.root, "b.dat", "Bob", "Carol", None).is_err());
    assert_eq!(fs::read_to_string(&log).unwrap(), rest);
}

fn count_unescaped_pipes(line: &str) -> usize {
    let mut count = 0;
    let mut backslashes = 0;
    for ch in line.chars() {
        if ch == '|' {
            if backslashes % 2 == 0 {
                count += 1;
            }
            backslashes = 0;
        } else if ch == '\\' {
            backslashes += 1;
        } else {
            backslashes = 0;
        }
    }
    count
}

#[test]
fn report_escapes_pipes_and_newlines_in_table_cells() {
    let case = TempCase::new("CASE-016");
    case.write_file("evidence.bin", b"evidence bytes");
    custody::intake(
        &case.root,
        "evidence.bin",
        "Alice | Bob\nSecond Line",
        Some("seized | locker #4\nback\\slash and <tag>"),
    )
    .unwrap();
    custody::transfer(
        &case.root,
        "evidence.bin",
        "Alice | Bob\nSecond Line",
        "Carol | Dave",
        Some("line1\nline2 | end"),
    )
    .unwrap();

    let pipe_file_entry = custody::Entry {
        seq: 3,
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        action: "intake".to_string(),
        file: "pipe|name.jpg".to_string(),
        sha256: custody::hash_file(&case.root.join("evidence.bin")).unwrap(),
        custodian: Some("Dora".to_string()),
        from: None,
        to: None,
        notes: Some("imported | record".to_string()),
        prev_hash: custody::read_log(&case.root)
            .unwrap()
            .last()
            .unwrap()
            .entry_hash
            .clone(),
        entry_hash: String::new(),
    };
    let pipe_file_entry = custody::Entry {
        entry_hash: pipe_file_entry.compute_hash(),
        ..pipe_file_entry
    };
    let mut log_text = fs::read_to_string(custody::log_path(&case.root)).unwrap();
    log_text.push_str(&format!(
        "{}\n",
        serde_json::to_string(&pipe_file_entry).unwrap()
    ));
    fs::write(custody::log_path(&case.root), log_text).unwrap();

    let md = custody::report(&case.root).unwrap();
    for (section, expected_rows) in [("## Custody Log", 5), ("## File Verification", 4)] {
        let start = md.find(section).expect("section present") + section.len();
        let rest = &md[start..];
        let end = rest[1..].find("\n## ").map(|i| i + 1).unwrap_or(rest.len());
        let table = &rest[..end];
        let rows: Vec<&str> = table.lines().filter(|l| l.starts_with('|')).collect();
        assert_eq!(
            rows.len(),
            expected_rows,
            "unexpected row count in {section}: {table}"
        );
        let expected_pipes = count_unescaped_pipes(rows[0]);
        for row in &rows {
            assert_eq!(
                count_unescaped_pipes(row),
                expected_pipes,
                "row column count changed: {row}"
            );
        }
    }

    assert!(md.contains("Alice \\| Bob<br>Second Line"));
    assert!(md.contains("seized \\| locker #4<br>back"));
    assert!(md.contains("<br>"));
    assert!(md.contains("&lt;tag&gt;"));
    assert!(md.contains("`pipe\\|name.jpg`"));

    let case_file = custody::custody_dir(&case.root).join(custody::CASE_FILE);
    fs::write(case_file, "CASE-X\n## Injected Heading\n").unwrap();
    let md = custody::report(&case.root).unwrap();
    assert!(!md.contains("\n## Injected Heading"));
}

fn write_log_with_timestamps(case: &TempCase, file: &str, timestamps: &[&str]) {
    case.write_file(file, b"timestamp test evidence");
    let digest = custody::hash_file(&case.root.join(file)).unwrap();
    let mut prev_hash = custody::GENESIS_HASH.to_string();
    let mut lines = String::new();
    for (i, ts) in timestamps.iter().enumerate() {
        let e = custody::Entry {
            seq: i as u64 + 1,
            timestamp: (*ts).to_string(),
            action: "intake".to_string(),
            file: file.to_string(),
            sha256: digest.clone(),
            custodian: Some("Officer Example".to_string()),
            from: None,
            to: None,
            notes: None,
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
        };
        let e = custody::Entry {
            entry_hash: e.compute_hash(),
            ..e
        };
        prev_hash = e.entry_hash.clone();
        lines.push_str(&format!("{}\n", serde_json::to_string(&e).unwrap()));
    }
    fs::write(custody::log_path(&case.root), lines).unwrap();
}

#[test]
fn verify_rejects_malformed_timestamps_even_with_valid_hashes() {
    let case = TempCase::new("CASE-017");
    write_log_with_timestamps(&case, "item.bin", &["not-a-timestamp"]);

    let v = custody::verify(&case.root).unwrap();
    assert!(!v.chain_ok, "malformed timestamp must fail chain");
    assert!(!v.ok());
    assert!(
        v.chain_errors
            .iter()
            .any(|e| e.contains("invalid timestamp")),
        "expected invalid timestamp error, got: {:?}",
        v.chain_errors
    );
}

#[test]
fn verify_rejects_out_of_order_timestamps_but_allows_equal_instants() {
    let ok_case = TempCase::new("CASE-018");
    write_log_with_timestamps(
        &ok_case,
        "item.bin",
        &[
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            "2026-01-01T01:00:00+01:00",
        ],
    );
    let v = custody::verify(&ok_case.root).unwrap();
    assert!(v.chain_ok, "equal instants must pass: {:?}", v.chain_errors);
    assert!(v.ok());

    let bad_case = TempCase::new("CASE-019");
    write_log_with_timestamps(
        &bad_case,
        "item.bin",
        &["2026-01-01T00:00:00Z", "2026-01-01T01:00:00+02:00"],
    );
    let v = custody::verify(&bad_case.root).unwrap();
    assert!(
        !v.chain_ok,
        "timestamp going backwards by instant must fail chain"
    );
    assert!(
        v.chain_errors.iter().any(|e| e.contains("timestamp")),
        "expected timestamp ordering error, got: {:?}",
        v.chain_errors
    );
    assert!(
        !v.chain_errors
            .iter()
            .any(|e| e.contains("entry_hash mismatch") || e.contains("prev_hash mismatch")),
        "hashes and links should be valid in this test: {:?}",
        v.chain_errors
    );
}

fn write_rehashed_entries(root: &std::path::Path, mut entries: Vec<custody::Entry>) {
    let mut prev_hash = custody::GENESIS_HASH.to_string();
    let mut text = String::new();
    for (i, e) in entries.iter_mut().enumerate() {
        e.seq = i as u64 + 1;
        e.prev_hash = prev_hash.clone();
        e.entry_hash = e.compute_hash();
        prev_hash = e.entry_hash.clone();
        text.push_str(&serde_json::to_string(e).unwrap());
        text.push('\n');
    }
    fs::write(custody::log_path(root), text).unwrap();
}

#[test]
fn verify_rejects_unsupported_actions_even_with_valid_hashes() {
    for action in ["audit", "bogus", ""] {
        let case = TempCase::new("CASE-ACTION");
        case.write_file("item.bin", b"payload");
        custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
        let mut entry = custody::read_log(&case.root).unwrap().pop().unwrap();
        entry.action = action.to_string();
        write_rehashed_entries(&case.root, vec![entry]);

        let v = custody::verify(&case.root).unwrap();
        assert!(!v.chain_ok, "action {action:?} must fail chain: {v:?}");
        assert!(!v.ok());
        assert!(v.files[0].ok, "file hash itself still matches");
        assert!(
            v.chain_errors
                .iter()
                .any(|e| e.contains("unsupported action")),
            "expected unsupported action error for {action:?}, got: {:?}",
            v.chain_errors
        );
        assert!(custody::report(&case.root)
            .unwrap()
            .contains("**Overall result: FAIL**"));
    }
}

#[test]
fn legacy_logs_with_blank_custody_fields_verify_and_accept_appends() {
    for bad_custodian in [None, Some("   ")] {
        let case = TempCase::new("CASE-LEGACY-INTAKE");
        case.write_file("item.bin", b"payload");
        case.write_file("other.bin", b"other");
        custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
        let mut entry = custody::read_log(&case.root).unwrap().pop().unwrap();
        entry.custodian = bad_custodian.map(str::to_string);
        write_rehashed_entries(&case.root, vec![entry]);

        let v = custody::verify(&case.root).unwrap();
        assert!(
            v.chain_ok && v.ok(),
            "legacy intake without a nonblank custodian must verify: {v:?}"
        );
        let appended = custody::intake(&case.root, "other.bin", "Bob", None).unwrap();
        assert_eq!(appended.seq, 2);
        assert!(custody::verify(&case.root).unwrap().ok());
        assert!(custody::report(&case.root)
            .unwrap()
            .contains("**Overall result: PASS**"));
    }

    for (from, to) in [
        (None, Some("Bob")),
        (Some("Alice"), None),
        (Some("   "), Some("Bob")),
        (Some("Alice"), Some("\t")),
    ] {
        let case = TempCase::new("CASE-LEGACY-TRANSFER");
        case.write_file("item.bin", b"payload");
        case.write_file("other.bin", b"other");
        custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
        custody::transfer(&case.root, "item.bin", "Alice", "Bob", None).unwrap();
        let mut entries = custody::read_log(&case.root).unwrap();
        entries[1].from = from.map(str::to_string);
        entries[1].to = to.map(str::to_string);
        write_rehashed_entries(&case.root, entries);

        let v = custody::verify(&case.root).unwrap();
        assert!(
            v.chain_ok && v.ok(),
            "legacy transfer without nonblank parties must verify: {v:?}"
        );
        let appended = custody::intake(&case.root, "other.bin", "Bob", None).unwrap();
        assert_eq!(appended.seq, 3);
        assert!(custody::verify(&case.root).unwrap().ok());
    }
}

#[test]
fn intake_rejects_files_outside_case_folder_but_keeps_local_inputs_working() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let outer =
        std::env::temp_dir().join(format!("custody-intake-outer-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&outer);
    fs::create_dir_all(&outer).unwrap();
    let root = outer.join("case");
    fs::create_dir_all(&root).unwrap();
    custody::init_case(&root, "CASE-PATH").unwrap();
    fs::write(outer.join("outside.bin"), b"outside payload").unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub").join("evidence.bin"), b"nested payload").unwrap();
    fs::write(root.join("local.bin"), b"local payload").unwrap();
    fs::write(root.join("absolute.bin"), b"absolute payload").unwrap();

    for bad in ["../outside.bin", "sub/../../outside.bin"] {
        let err = custody::intake(&root, bad, "Alice", None).unwrap_err();
        assert!(
            format!("{err:#}").contains("case folder"),
            "unexpected error for {bad}: {err:#}"
        );
        assert!(custody::read_log(&root).unwrap().is_empty());
    }

    custody::intake(&root, "sub/evidence.bin", "Alice", None).unwrap();
    custody::intake(&root, "./local.bin", "Bob", None).unwrap();
    let absolute = root.join("absolute.bin").to_string_lossy().into_owned();
    custody::intake(&root, &absolute, "Carol", None).unwrap();
    #[cfg(windows)]
    {
        fs::write(root.join("sub").join("windows.bin"), b"windows payload").unwrap();
        custody::intake(&root, "sub\\windows.bin", "Dora", None).unwrap();
    }
    assert!(custody::verify(&root).unwrap().ok());

    let legacy = custody::Entry {
        seq: 1,
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        action: "intake".to_string(),
        file: "../outside.bin".to_string(),
        sha256: custody::hash_file(&outer.join("outside.bin")).unwrap(),
        custodian: Some("Alice".to_string()),
        from: None,
        to: None,
        notes: None,
        prev_hash: custody::GENESIS_HASH.to_string(),
        entry_hash: String::new(),
    };
    write_rehashed_entries(&root, vec![legacy]);
    assert!(
        custody::verify(&root).unwrap().ok(),
        "existing log recording ../ path must still verify"
    );

    fs::remove_dir_all(&outer).unwrap();
}

#[test]
fn verify_detects_case_identifier_change() {
    let case = TempCase::new("CASE-A");
    case.write_file("item.bin", b"payload");
    let first = custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    assert_ne!(first.prev_hash, custody::GENESIS_HASH);
    assert!(custody::verify(&case.root).unwrap().ok());

    let case_file = custody::custody_dir(&case.root).join(custody::CASE_FILE);
    fs::write(&case_file, "  CASE-A \n").unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());

    fs::write(&case_file, "CASE-B\n").unwrap();
    let v = custody::verify(&case.root).unwrap();
    assert!(!v.chain_ok, "changed case id must fail verification: {v:?}");
    assert!(!v.ok());
    assert!(
        v.chain_errors
            .iter()
            .any(|e| e.contains("case identifier mismatch")),
        "expected case identifier error, got: {:?}",
        v.chain_errors
    );

    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** CASE-B\n"));
    assert!(md.contains("case identifier mismatch"));

    case.write_file("other.bin", b"other");
    assert!(custody::intake(&case.root, "other.bin", "Alice", None).is_err());
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 1);

    fs::write(&case_file, "CASE-A\n").unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());
}

#[test]
fn new_case_without_case_file_fails_verification_report_and_append() {
    let case = TempCase::new("CASE-MISSING");
    case.write_file("item.bin", b"payload");
    case.write_file("other.bin", b"other");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    fs::remove_file(custody::custody_dir(&case.root).join(custody::CASE_FILE)).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(!v.chain_ok && !v.ok());
    assert!(v
        .chain_errors
        .iter()
        .any(|e| e.contains("case identifier mismatch")));

    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** (unknown case)\n"));
    assert!(md.contains("Chain integrity: **FAIL**"));
    assert!(md.contains("case identifier mismatch"));
    assert!(md.contains("**Overall result: FAIL**"));

    let err = custody::intake(&case.root, "other.bin", "Alice", None).unwrap_err();
    assert!(format!("{err:#}").contains("case identifier mismatch"));
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 1);
}

#[test]
fn empty_log_verifies_without_case_file() {
    let case = TempCase::new("CASE-EMPTY");
    fs::remove_file(custody::custody_dir(&case.root).join(custody::CASE_FILE)).unwrap();

    assert!(custody::verify(&case.root).unwrap().ok());
    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** (unknown case)\n"));
    assert!(md.contains("**Overall result: PASS**"));
}

#[test]
fn deleting_side_files_does_not_affect_new_case() {
    let case = TempCase::new("CASE-SIDE-FILES");
    case.write_file("item.bin", b"payload");
    case.write_file("other.bin", b"other");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();

    for name in ["case.anchor", "obsolete.anchor"] {
        let side_file = custody::custody_dir(&case.root).join(name);
        fs::write(&side_file, "untrusted").unwrap();
        fs::remove_file(side_file).unwrap();
        assert!(custody::verify(&case.root).unwrap().ok());
    }

    custody::intake(&case.root, "other.bin", "Bob", None).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());
}

#[test]
fn pre_existing_log_without_case_anchor_still_verifies() {
    let case = TempCase::new("CASE-LEGACY");
    case.write_file("item.bin", b"legacy payload");
    case.write_file("other.bin", b"other payload");
    case.write_file("third.bin", b"third payload");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    write_rehashed_entries(&case.root, custody::read_log(&case.root).unwrap());
    assert!(!custody::custody_dir(&case.root)
        .join("case.anchor")
        .exists());

    let case_file = custody::custody_dir(&case.root).join(custody::CASE_FILE);
    fs::write(&case_file, "CASE-RENAMED\n").unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());
    let legacy_head = custody::read_log(&case.root).unwrap()[0].entry_hash.clone();
    let second = custody::intake(&case.root, "other.bin", "Bob", None).unwrap();
    assert_eq!(second.prev_hash, legacy_head);
    assert_eq!(
        custody::read_log(&case.root).unwrap()[0].prev_hash,
        custody::GENESIS_HASH
    );

    fs::remove_file(case_file).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());
    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** (unknown case)\n"));
    assert!(md.contains("**Overall result: PASS**"));
    custody::intake(&case.root, "third.bin", "Carol", None).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());
    assert_eq!(custody::read_log(&case.root).unwrap().len(), 3);
}
