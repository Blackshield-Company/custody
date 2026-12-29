use custody::Entry;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct CaseDir {
    root: PathBuf,
}

impl CaseDir {
    fn new(case_id: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("custody-report-verify-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        custody::init_case(&root, case_id).unwrap();
        Self { root }
    }

    fn write(&self, name: &str, contents: &[u8]) {
        fs::write(self.root.join(name), contents).unwrap();
    }
}

impl Drop for CaseDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn base_entry(root: &Path, file: &str, seq: u64, timestamp: &str) -> Entry {
    Entry {
        seq,
        timestamp: timestamp.to_string(),
        action: "intake".to_string(),
        file: file.to_string(),
        sha256: custody::hash_file(&root.join(file)).unwrap(),
        custodian: Some("Alice".to_string()),
        from: None,
        to: None,
        notes: None,
        prev_hash: String::new(),
        entry_hash: String::new(),
    }
}

fn link_and_write(root: &Path, mut entries: Vec<Entry>) -> Vec<Entry> {
    let mut prev_hash = custody::GENESIS_HASH.to_string();
    for entry in &mut entries {
        entry.prev_hash = prev_hash.clone();
        entry.entry_hash = entry.compute_hash();
        prev_hash = entry.entry_hash.clone();
    }
    let mut text = String::new();
    for entry in &entries {
        text.push_str(&serde_json::to_string(entry).unwrap());
        text.push('\n');
    }
    fs::write(custody::log_path(root), text).unwrap();
    entries
}

fn section_pipe_rows<'a>(md: &'a str, heading: &str) -> Vec<&'a str> {
    let start = md.find(heading).expect("section exists") + heading.len();
    let rest = &md[start..];
    let end = rest.find("\n## ").unwrap_or(rest.len());
    rest[..end]
        .lines()
        .filter(|line| line.starts_with('|'))
        .collect()
}

#[test]
fn verify_files_deduplicates_orders_and_reports_each_state_with_json_shape() {
    let case = CaseDir::new("MULTI-FILE");
    case.write("zeta.bin", b"zeta v1");
    case.write("alpha.bin", b"alpha v1");
    case.write("middle.bin", b"middle v1");

    custody::intake(&case.root, "zeta.bin", "Alice", None).unwrap();
    custody::intake(&case.root, "alpha.bin", "Alice", None).unwrap();
    custody::transfer(&case.root, "zeta.bin", "Alice", "Bob", None).unwrap();
    custody::intake(&case.root, "middle.bin", "Mallory", None).unwrap();
    let alpha_transfer =
        custody::transfer(&case.root, "alpha.bin", "Alice", "Carol", None).unwrap();
    let entries = custody::read_log(&case.root).unwrap();
    assert_eq!(entries.len(), 5);

    case.write("alpha.bin", b"alpha altered after handoff");
    fs::remove_file(case.root.join("middle.bin")).unwrap();

    let v = custody::verify(&case.root).unwrap();
    assert!(v.chain_ok, "chain errors: {:?}", v.chain_errors);
    assert!(!v.ok());
    assert_eq!(v.files.len(), 3);
    assert_eq!(v.files[0].file, "zeta.bin");
    assert_eq!(v.files[1].file, "alpha.bin");
    assert_eq!(v.files[2].file, "middle.bin");

    assert!(v.files[0].ok);
    assert_eq!(v.files[0].detail, "hash matches log");
    assert_eq!(
        v.files[0].current_sha256.as_deref(),
        Some(v.files[0].logged_sha256.as_str())
    );

    assert!(!v.files[1].ok);
    assert_eq!(
        v.files[1].detail,
        "hash mismatch — file altered since logging"
    );
    assert_eq!(
        v.files[1].logged_sha256, alpha_transfer.sha256,
        "latest transfer digest should be compared"
    );
    assert_ne!(
        v.files[1].current_sha256.as_deref(),
        Some(v.files[1].logged_sha256.as_str())
    );
    assert!(v.files[1].current_sha256.is_some());

    assert!(!v.files[2].ok);
    assert_eq!(v.files[2].detail, "file missing");
    assert_eq!(v.files[2].current_sha256, None);
    let middle_logged = entries
        .iter()
        .find(|e| e.file == "middle.bin")
        .unwrap()
        .sha256
        .clone();
    assert_eq!(v.files[2].logged_sha256, middle_logged);

    let json = serde_json::to_value(&v).unwrap();
    let obj = json.as_object().unwrap();
    assert_eq!(obj.len(), 3);
    assert_eq!(json["chain_ok"], true);
    assert_eq!(json["chain_errors"], serde_json::json!([]));
    assert_eq!(json["files"].as_array().unwrap().len(), 3);
    let missing_json = &json["files"][2];
    assert_eq!(missing_json.as_object().unwrap().len(), 5);
    assert_eq!(missing_json["file"], "middle.bin");
    assert!(missing_json["current_sha256"].is_null());
    assert_eq!(missing_json["ok"], false);
}

#[test]
fn transfer_rehashes_modified_file_and_verify_compares_latest_entry() {
    let case = CaseDir::new("LATEST-HASH");
    case.write("item.bin", b"version one");
    let intake = custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    assert!(custody::verify(&case.root).unwrap().ok());

    case.write("item.bin", b"version two");
    let before_transfer = custody::verify(&case.root).unwrap();
    assert!(before_transfer.chain_ok);
    assert!(!before_transfer.ok());
    assert_eq!(before_transfer.files.len(), 1);

    let handoff = custody::transfer(
        &case.root,
        "item.bin",
        "Alice",
        "Bob",
        Some("handoff rehash"),
    )
    .unwrap();
    let v2_hash = custody::hash_file(&case.root.join("item.bin")).unwrap();
    assert_eq!(handoff.sha256, v2_hash);
    assert_ne!(handoff.sha256, intake.sha256);

    let after_transfer = custody::verify(&case.root).unwrap();
    assert!(after_transfer.ok());
    assert_eq!(after_transfer.files.len(), 1);
    assert_eq!(after_transfer.files[0].logged_sha256, v2_hash);
    assert_eq!(
        custody::read_log(&case.root).unwrap()[0].sha256,
        intake.sha256
    );

    case.write("item.bin", b"version one");
    let reverted_to_original = custody::verify(&case.root).unwrap();
    assert!(reverted_to_original.chain_ok);
    assert!(!reverted_to_original.ok());
    assert_eq!(
        reverted_to_original.files[0].current_sha256.as_deref(),
        Some(intake.sha256.as_str())
    );
    assert_eq!(reverted_to_original.files[0].logged_sha256, v2_hash);
}

#[test]
fn timestamps_compare_fractional_and_offset_instants_including_leap_day() {
    for timestamps in [
        ["2026-01-01T00:00:00.10Z", "2026-01-01T00:00:00.900Z"],
        ["2026-01-01T00:00:00.5Z", "2025-12-31T19:00:00.500-05:00"],
        ["2026-01-01T00:00:00Z", "2026-01-01T05:30:00+05:30"],
        ["2024-02-29T23:59:59Z", "2024-03-01T00:00:00+00:00"],
    ] {
        let case = CaseDir::new("TS-OK");
        case.write("item.bin", b"payload");
        let entries = timestamps
            .iter()
            .enumerate()
            .map(|(i, ts)| base_entry(&case.root, "item.bin", i as u64 + 1, ts))
            .collect();
        link_and_write(&case.root, entries);
        let v = custody::verify(&case.root).unwrap();
        assert!(
            v.ok(),
            "timestamps {timestamps:?} should pass: {:?}",
            v.chain_errors
        );
    }

    let case = CaseDir::new("TS-FRACTION-BACKWARD");
    case.write("item.bin", b"payload");
    let entries = vec![
        base_entry(&case.root, "item.bin", 1, "2026-01-01T00:00:00.900Z"),
        base_entry(&case.root, "item.bin", 2, "2026-01-01T00:00:00.10Z"),
    ];
    link_and_write(&case.root, entries);
    let v = custody::verify(&case.root).unwrap();
    assert!(!v.chain_ok);
    assert!(!v.ok());
    assert_eq!(
        v.chain_errors,
        vec![
            "timestamp out of order at seq 2: 2026-01-01T00:00:00.10Z is earlier than previous entry"
                .to_string()
        ]
    );
}

#[test]
fn invalid_calendar_and_non_rfc3339_timestamps_fail_and_block_appends() {
    for bad in [
        "2026-02-30T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-01",
        "2026-01-01T00:00:00",
        "not a timestamp | <tag>",
    ] {
        let case = CaseDir::new("TS-BAD");
        case.write("item.bin", b"payload");
        case.write("other.bin", b"other");
        let entries = link_and_write(&case.root, vec![base_entry(&case.root, "item.bin", 1, bad)]);
        assert_eq!(custody::read_log(&case.root).unwrap(), entries);

        let v = custody::verify(&case.root).unwrap();
        assert!(!v.chain_ok);
        assert!(!v.ok());
        assert_eq!(
            v.chain_errors,
            vec![format!(
                "invalid timestamp at seq 1: {bad:?} is not a valid RFC3339 timestamp"
            )]
        );
        assert!(v.files[0].ok, "unchanged file itself still hashes cleanly");

        let md = custody::report(&case.root).unwrap();
        assert!(md.contains("Chain integrity: **FAIL**"));
        assert!(md.contains("**Overall result: FAIL**"));
        if bad.contains("<tag>") {
            assert!(md.contains(r"not a timestamp \| &lt;tag&gt;"));
            assert!(!md.contains("<tag>"));
        }

        let before = fs::read(custody::log_path(&case.root)).unwrap();
        let intake_err = custody::intake(&case.root, "other.bin", "Bob", None).unwrap_err();
        assert!(
            format!("{intake_err:#}").contains("log hash chain is broken; refusing to append"),
            "unexpected error: {intake_err:#}"
        );
        let transfer_err =
            custody::transfer(&case.root, "item.bin", "Alice", "Bob", None).unwrap_err();
        assert!(
            format!("{transfer_err:#}").contains("log hash chain is broken; refusing to append")
        );
        assert_eq!(fs::read(custody::log_path(&case.root)).unwrap(), before);
    }
}

#[test]
fn report_falls_back_to_unknown_case_when_case_file_unreadable() {
    let case = CaseDir::new("CASE-FALLBACK");
    case.write("item.bin", b"payload");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    let case_file = case
        .root
        .join(custody::CUSTODY_DIR)
        .join(custody::CASE_FILE);

    fs::remove_file(&case_file).unwrap();
    assert!(custody::case_id(&case.root).is_err());
    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** (unknown case)\n"));

    fs::write(&case_file, [0xff, 0xfe]).unwrap();
    assert!(custody::case_id(&case.root).is_err());
    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** (unknown case)\n"));
}

#[test]
fn report_escapes_multiline_backslash_pipe_and_html_combinations_exactly() {
    let case = CaseDir::new("ESCAPE-1");
    case.write("evidence.bin", b"payload");
    custody::intake(
        &case.root,
        "evidence.bin",
        "A|B\r\nC\rD\nE <b> & \\ end",
        Some("n1\\|n2\r\nn3\rn4\nn5<tag>"),
    )
    .unwrap();
    fs::write(
        case.root
            .join(custody::CUSTODY_DIR)
            .join(custody::CASE_FILE),
        "CASE|X\r\nline2\rlone\nend <b>\\path\n",
    )
    .unwrap();

    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** CASE\\|X line2 lone end &lt;b&gt;\\\\path\n"));
    assert!(md.contains("**Overall result: FAIL**"));

    let rows = section_pipe_rows(&md, "## Custody Log");
    assert_eq!(rows.len(), 3);
    let entry_row = rows[2];
    assert!(entry_row.contains(r"A\|B<br>C<br>D<br>E &lt;b&gt; & \\ end"));
    assert!(entry_row.contains(r"n1\\\|n2<br>n3<br>n4<br>n5&lt;tag&gt;"));
    assert_eq!(entry_row.matches("<br>").count(), 6);
    assert!(!entry_row.contains("<b>"));
    assert!(!entry_row.contains("<tag>"));
}

#[test]
fn report_detects_case_identifier_change() {
    let case = CaseDir::new("CASE-A");
    case.write("item.bin", b"payload");
    custody::intake(&case.root, "item.bin", "Alice", None).unwrap();

    let healthy = custody::report(&case.root).unwrap();
    assert!(healthy.contains("Chain integrity: **PASS**"));
    assert!(healthy.contains("**Overall result: PASS**"));

    let case_file = case
        .root
        .join(custody::CUSTODY_DIR)
        .join(custody::CASE_FILE);
    fs::write(&case_file, "CASE-B\n").unwrap();

    let md = custody::report(&case.root).unwrap();
    assert!(md.contains("\n**Case:** CASE-B\n"));
    assert!(md.contains("Chain integrity: **FAIL**"));
    assert!(md.contains("case identifier mismatch"));
    assert!(md.contains("**Overall result: FAIL**"));
    assert!(!md.contains("**Overall result: PASS**"));
}

#[test]
fn report_renders_empty_healthy_and_broken_chain_sections() {
    let case = CaseDir::new("SECTIONS-1");
    case.write("item.bin", b"payload");

    let empty = custody::report(&case.root).unwrap();
    assert!(empty.contains("**Total log entries:** 0\n"));
    assert!(!empty.contains("Head entry_hash"));
    assert!(empty.contains(&format!(
        "- Genesis prev_hash: `{}`\n",
        custody::GENESIS_HASH
    )));
    assert!(empty.contains("Chain integrity: **PASS**"));
    assert!(empty.contains("**Overall result: PASS**"));
    assert_eq!(section_pipe_rows(&empty, "## Custody Log").len(), 2);
    assert_eq!(section_pipe_rows(&empty, "## File Verification").len(), 2);

    let entry = custody::intake(&case.root, "item.bin", "Alice", None).unwrap();
    let healthy = custody::report(&case.root).unwrap();
    assert!(healthy.contains(&format!("- Genesis prev_hash: `{}`\n", entry.prev_hash)));
    assert!(healthy.contains(&format!("- Head entry_hash: `{}`\n", entry.entry_hash)));
    assert!(!healthy.lines().any(|line| line.starts_with("  - ")));
    assert_eq!(section_pipe_rows(&healthy, "## Custody Log").len(), 3);
    assert_eq!(section_pipe_rows(&healthy, "## File Verification").len(), 3);

    let log = custody::log_path(&case.root);
    let text = fs::read_to_string(&log).unwrap();
    fs::write(&log, text.replacen("Alice", "Mallory", 1)).unwrap();

    let broken = custody::report(&case.root).unwrap();
    assert!(broken.contains(&format!("- Head entry_hash: `{}`\n", entry.entry_hash)));
    assert!(broken.contains("Chain integrity: **FAIL**"));
    assert!(broken.contains("  - entry_hash mismatch at seq 1: entry contents were altered\n"));
    assert!(broken.contains("**Overall result: FAIL**"));
    let file_rows = section_pipe_rows(&broken, "## File Verification");
    assert_eq!(file_rows.len(), 3);
    assert!(file_rows[2].contains("PASS (hash matches log)"));
}

#[test]
fn report_uses_placeholder_dashes_when_party_fields_are_absent() {
    let case = CaseDir::new("PARTY-DASH");
    case.write("item.bin", b"payload");

    let mut intake = base_entry(&case.root, "item.bin", 1, "2026-01-01T00:00:00Z");
    intake.custodian = None;

    let mut transfer_a = base_entry(&case.root, "item.bin", 2, "2026-01-01T00:00:01Z");
    transfer_a.action = "transfer".to_string();
    transfer_a.custodian = None;
    transfer_a.from = None;
    transfer_a.to = Some("Bob".to_string());

    let mut transfer_b = base_entry(&case.root, "item.bin", 3, "2026-01-01T00:00:02Z");
    transfer_b.action = "transfer".to_string();
    transfer_b.custodian = None;
    transfer_b.from = Some("Bob".to_string());
    transfer_b.to = None;

    link_and_write(&case.root, vec![intake, transfer_a, transfer_b]);
    let md = custody::report(&case.root).unwrap();
    let rows = section_pipe_rows(&md, "## Custody Log");
    assert_eq!(rows.len(), 5);
    assert!(rows[2].ends_with("| - |  |"), "row: {}", rows[2]);
    assert!(rows[3].contains("| - → Bob |  |"), "row: {}", rows[3]);
    assert!(rows[4].contains("| Bob → - |  |"), "row: {}", rows[4]);
}
