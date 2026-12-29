use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Workspace {
    root: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("custody-cli-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn write(&self, relative: &str, contents: &[u8]) {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(&self.root, args)
    }

    fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_custody"))
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "expected success, stderr: {}",
        stderr(output)
    );
    assert_eq!(stderr(output), "");
}

#[test]
fn cli_lifecycle_prints_expected_records_and_report() {
    let ws = Workspace::new();
    ws.write("evidence.bin", b"\x00\x01evidence\xff");

    let out = ws.run(&["init", "CASE-CLI-1"]);
    assert_success(&out);
    assert_eq!(
        stdout(&out),
        "Initialized custody log for case 'CASE-CLI-1' in .custody/\n"
    );
    assert_eq!(custody::case_id(&ws.root).unwrap(), "CASE-CLI-1");

    let digest = custody::hash_file(&ws.root.join("evidence.bin")).unwrap();
    let out = ws.run(&[
        "intake",
        "evidence.bin",
        "--custodian",
        "Officer Ada",
        "--notes",
        "bag 7",
    ]);
    assert_success(&out);
    assert_eq!(
        stdout(&out),
        format!("Logged intake #1 of 'evidence.bin' (sha256: {digest}) custodian: Officer Ada\n")
    );

    let out = ws.run(&[
        "transfer",
        "evidence.bin",
        "--from",
        "Officer Ada",
        "--to",
        "Dr. Lee",
        "--notes",
        "lab handoff",
    ]);
    assert_success(&out);
    assert_eq!(
        stdout(&out),
        format!(
            "Logged transfer #2 of 'evidence.bin' from Officer Ada to Dr. Lee (sha256: {digest})\n"
        )
    );

    let out = ws.run(&["verify"]);
    assert_success(&out);
    assert_eq!(
        stdout(&out),
        "PASS  evidence.bin  (hash matches log)\nHash chain: PASS\nOverall: PASS\n"
    );

    let out = ws.run(&["report"]);
    assert_success(&out);
    let report = stdout(&out);
    assert!(report.starts_with("# Chain-of-Custody Report\n\n**Case:** CASE-CLI-1\n\n"));
    assert!(report.contains("**Total log entries:** 2\n"));
    assert!(report.contains("**Overall result: PASS**\n"));
    assert!(report.ends_with("**Overall result: PASS**\n"));

    let entries = custody::read_log(&ws.root).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].notes.as_deref(), Some("bag 7"));
    assert_eq!(entries[1].notes.as_deref(), Some("lab handoff"));
}

#[test]
fn cli_verify_on_empty_case_passes_without_file_lines() {
    let ws = Workspace::new();
    assert_success(&ws.run(&["init", "EMPTY-1"]));

    let out = ws.run(&["verify"]);
    assert_success(&out);
    assert_eq!(stdout(&out), "Hash chain: PASS\nOverall: PASS\n");

    let out = ws.run(&["report"]);
    assert_success(&out);
    assert!(stdout(&out).contains("**Total log entries:** 0\n"));
    assert!(stdout(&out).contains("**Overall result: PASS**\n"));
}

#[test]
fn cli_verify_exits_one_for_altered_and_missing_files() {
    let ws = Workspace::new();
    assert_success(&ws.run(&["init", "FILES-1"]));
    ws.write("a.bin", b"original a");
    ws.write("b.bin", b"original b");
    assert_success(&ws.run(&["intake", "a.bin", "--custodian", "Alice"]));
    assert_success(&ws.run(&["intake", "b.bin", "--custodian", "Alice"]));

    ws.write("a.bin", b"changed a");
    fs::remove_file(ws.root.join("b.bin")).unwrap();

    let out = ws.run(&["verify"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    assert_eq!(
        stdout(&out),
        concat!(
            "FAIL  a.bin  (hash mismatch — file altered since logging)\n",
            "FAIL  b.bin  (file missing)\n",
            "Hash chain: PASS\n",
            "Overall: FAIL\n"
        )
    );
}

#[test]
fn cli_verify_distinguishes_broken_chain_from_operational_errors() {
    let ws = Workspace::new();
    ws.write("item.bin", b"unchanged bytes");

    let out = ws.run(&["verify"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("Error:"));
    assert!(stderr(&out).contains("no custody log found at"));
    assert!(stderr(&out).contains("custody.jsonl"));

    for args in [
        &["report"][..],
        &["intake", "item.bin", "--custodian", "Alice"][..],
        &["transfer", "item.bin", "--from", "A", "--to", "B"][..],
    ] {
        let out = ws.run(args);
        assert_eq!(out.status.code(), Some(1), "args: {args:?}");
        assert_eq!(stdout(&out), "");
        assert!(stderr(&out).contains("no custody log found at"));
        assert!(!custody::custody_dir(&ws.root).exists());
    }

    assert_success(&ws.run(&["init", "CHAIN-1"]));
    assert_success(&ws.run(&["intake", "item.bin", "--custodian", "Alice"]));
    let log = custody::log_path(&ws.root);
    let text = fs::read_to_string(&log).unwrap();
    fs::write(&log, text.replacen("Alice", "Mallory", 1)).unwrap();

    let out = ws.run(&["verify"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "");
    assert!(stdout(&out).contains("PASS  item.bin  (hash matches log)\n"));
    assert!(stdout(&out).contains("Hash chain: FAIL\n"));
    assert!(
        stdout(&out).contains("  - entry_hash mismatch at seq 1: entry contents were altered\n")
    );
    assert!(stdout(&out).contains("Overall: FAIL\n"));
}

#[test]
fn cli_transfer_rejects_wrong_holder_without_appending() {
    let ws = Workspace::new();
    ws.write("item.bin", b"data");
    assert_success(&ws.run(&["init", "HOLD-1"]));
    assert_success(&ws.run(&["intake", "item.bin", "--custodian", "Alice"]));
    let before = fs::read(custody::log_path(&ws.root)).unwrap();

    let out = ws.run(&["transfer", "item.bin", "--from", "Bob", "--to", "Carol"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("cannot transfer item.bin from 'Bob': current custodian is 'Alice'")
    );
    assert_eq!(fs::read(custody::log_path(&ws.root)).unwrap(), before);

    let out = ws.run(&["transfer", "item.bin", "--from", "Alice", "--to", "Carol"]);
    assert_success(&out);
    assert!(
        stdout(&out).starts_with("Logged transfer #2 of 'item.bin' from Alice to Carol (sha256: ")
    );

    let raw = fs::read_to_string(custody::log_path(&ws.root)).unwrap();
    let second: serde_json::Value = serde_json::from_str(raw.lines().nth(1).unwrap()).unwrap();
    assert_eq!(second["action"], "transfer");
    assert_eq!(second["from"], "Alice");
    assert_eq!(second["to"], "Carol");
    assert!(second.get("custodian").is_none());
    assert!(second.get("notes").is_none());
}

#[test]
fn cli_init_and_missing_argument_errors_leave_filesystem_unchanged() {
    let ws = Workspace::new();

    for bad in ["", "   ", "BAD\nID", "BAD\rID"] {
        let out = ws.run(&["init", bad]);
        assert_eq!(out.status.code(), Some(1), "case id {bad:?}");
        assert_eq!(stdout(&out), "");
        assert!(!custody::custody_dir(&ws.root).exists());
    }

    assert_success(&ws.run(&["init", "KEEP-ME"]));
    ws.write("item.bin", b"data");
    assert_success(&ws.run(&["intake", "item.bin", "--custodian", "Alice"]));
    let log_before = fs::read(custody::log_path(&ws.root)).unwrap();

    let out = ws.run(&["init", "REPLACE-ME"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("already exists"));
    assert_eq!(custody::case_id(&ws.root).unwrap(), "KEEP-ME");
    assert_eq!(fs::read(custody::log_path(&ws.root)).unwrap(), log_before);

    let out = ws.run(&["intake", "item.bin"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("--custodian"));

    let out = ws.run(&["transfer", "item.bin", "--from", "Alice"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("--to"));

    let out = ws.run(&["unknown-subcommand"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stdout(&out), "");
    assert!(stderr(&out).contains("unrecognized subcommand"));
    assert_eq!(fs::read(custody::log_path(&ws.root)).unwrap(), log_before);

    fs::create_dir(ws.root.join("directory-item")).unwrap();
    let out = ws.run(&["intake", "directory-item", "--custodian", "Alice"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("file not found"));

    let missing_ws = Workspace::new();
    missing_ws.write("present.bin", b"bytes");
    let out = missing_ws.run(&["intake", "absent.bin", "--custodian", "Alice"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("file not found"));
    let out = missing_ws.run(&["intake", "present.bin", "--custodian", "   "]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("custodian must not be empty"));
    assert!(!custody::custody_dir(&missing_ws.root).exists());
}

#[test]
fn cli_help_and_version_do_not_create_a_case() {
    let ws = Workspace::new();

    let out = ws.run(&["--version"]);
    assert_success(&out);
    assert_eq!(
        stdout(&out),
        format!("custody {}\n", env!("CARGO_PKG_VERSION"))
    );

    let out = ws.run(&["--help"]);
    assert_success(&out);
    for subcommand in ["init", "intake", "transfer", "verify", "report"] {
        assert!(stdout(&out).contains(subcommand));
    }

    let out = ws.run(&["intake", "--help"]);
    assert_success(&out);
    assert!(stdout(&out).contains("--custodian"));
    assert!(stdout(&out).contains("--notes"));
    assert!(!custody::custody_dir(&ws.root).exists());
}

#[test]
fn cli_handles_paths_with_spaces_and_empty_notes() {
    let ws = Workspace::new();
    let nested = ws.root.join("case folder with spaces");
    fs::create_dir_all(nested.join("sub folder")).unwrap();
    fs::write(
        nested.join("sub folder/evidence bag.bin"),
        b"binary\x00data",
    )
    .unwrap();

    let init = Command::new(env!("CARGO_BIN_EXE_custody"))
        .args(["init", "SPACED-1"])
        .current_dir(&nested)
        .output()
        .unwrap();
    assert_success(&init);

    let file_arg = Path::new("sub folder").join("evidence bag.bin");
    let file_str = file_arg.to_str().unwrap();
    let out = ws.run_in(
        &nested,
        &[
            "intake",
            file_str,
            "--custodian",
            "Officer Spaces",
            "--notes",
            "",
        ],
    );
    assert_success(&out);

    let entries = custody::read_log(&nested).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].file, file_str);
    assert_eq!(entries[0].notes.as_deref(), Some(""));
    assert!(custody::verify(&nested).unwrap().ok());
}
