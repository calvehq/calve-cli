//! Paths with spaces, non-ASCII characters and both, end to end on every supported OS: the
//! machine data root, Project initialization and registration, Workspace membership, catalog
//! extension install and execution, capture, promotion, Baseline materialization, product
//! backup and restore, recovery inspection, adoption of a copy, authority export and import on
//! another machine, and relative paths resolved from the caller's directory. The names use only
//! characters every supported filesystem stores as given (nothing Windows reserves).
//! The daemon route of the same paths is in `daemon.rs` / `daemon_windows.rs`.

use calve_testkit::Isolated;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn calve(machine: &Path, cwd: &Path, args: &[&str]) -> (bool, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(machine.join("d"), machine.join("c"))
        .current_dir(cwd)
        .args(["--json", "--no-daemon-start"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.success(),
        calve_testkit::json_data(&output.stdout),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn same(a: &Path, b: &Path) -> bool {
    fs::canonicalize(a).unwrap() == fs::canonicalize(b).unwrap()
}

fn flow(name: &str) {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().join(format!("base {name}"));
    fs::create_dir(&base).unwrap();
    let machine = base.join(format!("machine {name}"));
    let ok = |cwd: &Path, args: &[&str]| -> Value {
        let (success, value, stderr) = calve(&machine, cwd, args);
        assert!(success, "{name}: {args:?}: {stderr}");
        value
    };
    let root = base.join(format!("Project {name}"));
    let p = root.to_str().unwrap();

    // Initialization and registration under the non-ASCII path and data root.
    let init = ok(&base, &["init", p]);
    assert!(
        same(Path::new(init["root"].as_str().unwrap()), &root),
        "{init}"
    );
    let id = init["project_id"].as_str().unwrap().to_owned();
    let listed = ok(&base, &["project", "list"]);
    let entry = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["project_id"] == id.as_str())
        .unwrap_or_else(|| panic!("{listed}"));
    assert!(
        same(Path::new(entry["path"].as_str().unwrap()), &root),
        "{entry}"
    );
    assert!(machine.join("d/calve").is_dir());

    // A relative path means the caller's directory.
    let relative = format!("Project {name}");
    assert_eq!(
        ok(&base, &["project", "show", &relative])["project_id"],
        id.as_str()
    );

    // Workspace membership by path.
    ok(&base, &["workspace", "create", "team"]);
    let team = ok(&base, &["workspace", "add-project", "team", &relative]);
    assert_eq!(team["projects"][0]["project_id"], id.as_str(), "{team}");

    // Extension install from the signed fixture catalog, and its execution below.
    let catalog = calve_testkit::ToyCatalog::new();
    ok(
        &base,
        &catalog
            .add_args()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    ok(
        &base,
        &[&["--project", p][..], &calve_testkit::ENABLE_TOY[..]].concat(),
    );

    // Capture, extension verification and promotion of a file under non-ASCII directories.
    let rel = format!("dír {name}/fïle {name}.txt");
    let contents = format!("contents of {name}\n");
    fs::create_dir_all(root.join(format!("dír {name}"))).unwrap();
    fs::write(root.join(&rel), &contents).unwrap();
    let digest = openaevc::crypto::sha256(contents.as_bytes()).to_string();
    let pack = ok(
        &base,
        &[
            "--project",
            p,
            "pack",
            "create",
            "change",
            "--require-snapshot-verification",
        ],
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &base,
        &[
            "--project",
            p,
            "pack",
            "capture-tree",
            &pack,
            ".",
            "--generation",
            "1",
        ],
    );
    let g = ok(&base, &["--project", p, "pack", "show", &pack])["generation"].to_string();
    ok(
        &base,
        &["--project", p, "pack", "seal", &pack, "--generation", &g],
    );
    ok(
        &base,
        &[
            "--project",
            p,
            "pack",
            "verify",
            &pack,
            "--generation",
            &g,
            "--path",
            &rel,
            "--digest",
            &digest,
        ],
    );
    ok(
        &base,
        &["--project", p, "pack", "qualify", &pack, "--generation", &g],
    );
    let promoted = ok(
        &base,
        &["--project", p, "pack", "promote", &pack, "--generation", &g],
    );
    let promoted = promoted["promoted_digest"].as_str().unwrap().to_owned();
    let baseline = ok(
        &base,
        &["--project", p, "baseline", "create", "v1", &promoted],
    );
    let baseline = baseline["id"].as_str().unwrap().to_owned();

    // Baseline materialization restores the removed non-ASCII file and directory.
    fs::remove_dir_all(root.join(format!("dír {name}"))).unwrap();
    let applied = ok(
        &base,
        &[
            "--project",
            p,
            "baseline",
            "materialize",
            &baseline,
            "--apply",
        ],
    );
    assert_eq!(applied["applied"], true, "{applied}");
    assert_eq!(fs::read_to_string(root.join(&rel)).unwrap(), contents);

    // Product backup and restore, then recovery inspection.
    let inspect = ok(&base, &["--project", p, "recover", "inspect"]);
    let backup = inspect["backups"][0]["file"]
        .as_str()
        .unwrap_or_else(|| panic!("a daily backup: {inspect}"))
        .to_owned();
    assert_eq!(inspect["backups"][0]["integrity"], "ok", "{inspect}");
    ok(
        &base,
        &[
            "--project",
            p,
            "recover",
            "apply",
            "--restore-backup",
            &backup,
            "--yes",
        ],
    );
    let after = ok(&base, &["--project", p, "recover", "inspect"]);
    assert!(
        same(Path::new(after["root"].as_str().unwrap()), &root),
        "{after}"
    );
    assert_eq!(
        ok(&base, &["--project", p, "pack", "show", &pack])["state"],
        "PROMOTED"
    );
    assert_eq!(
        ok(&base, &["--project", p, "maintenance", "verify-store"])["ok"],
        true
    );

    // A copy is adopted with its own identity and writes.
    let copy = base.join(format!("Kopie {name}"));
    calve_testkit::copy_tree(&root, &copy);
    let c = copy.to_str().unwrap();
    let adopted = ok(&base, &["project", "adopt-copy", c]);
    assert_ne!(adopted["project_id"], id.as_str(), "{adopted}");
    ok(
        &base,
        &["--project", c, "intent", "create", "adopted writer"],
    );

    // Authority export, and import for a copy on another machine.
    let bundle = base.join(format!("authority {name}.json"));
    ok(
        &base,
        &[
            "project",
            "authority-export",
            p,
            bundle.to_str().unwrap(),
            "--yes",
        ],
    );
    let there: PathBuf = base.join(format!("other machine {name}"));
    let moved = base.join(format!("elsewhere {name}"));
    calve_testkit::copy_tree(&root, &moved);
    let m = moved.to_str().unwrap();
    let on_there = |args: &[&str]| calve(&there, &base, args);
    let (refused, _, stderr) = on_there(&["--project", m, "intent", "create", "no authority"]);
    assert!(!refused, "opened without its authority");
    assert!(stderr.contains("no authority"), "{stderr}");
    let (imported, value, stderr) =
        on_there(&["project", "authority-import", m, bundle.to_str().unwrap()]);
    assert!(imported, "{stderr}");
    assert!(
        same(Path::new(value["root"].as_str().unwrap()), &moved),
        "{value}"
    );
    let (written, _, stderr) = on_there(&["--project", m, "intent", "create", "imported"]);
    assert!(written, "{stderr}");
}

#[test]
fn paths_with_spaces() {
    flow("with space");
}

#[test]
fn paths_with_unicode() {
    flow("ünïcødé-日本");
}

#[test]
fn paths_with_spaces_and_unicode() {
    flow("Mïxed Prøjekt 日本 ✓");
}
