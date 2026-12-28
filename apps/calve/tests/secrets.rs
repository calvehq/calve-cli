//! Secret redaction across every sink (PLAN §16.1, ADR 0015, N16): a worker that prints its
//! secret raw, in 1-byte writes, as base64 (standard and URL-safe at offsets 1 and 2),
//! JSON-escaped, percent-encoded and as hex, then fails. Afterwards no encoded form of the secret
//! exists in any CLI output, error, log, product or OpenAEVC store file, journal or diagnostics
//! bundle. The documented residual — a secret split across stdout and stderr — is asserted too.
//! Every assertion runs on Unix and Windows; the owner-only checks of the content sinks are mode
//! bits on Unix and the DACL on Windows (user and SYSTEM only, `calve_win_sec`).

use calve_testkit::Isolated;
use std::fs;
use std::path::Path;
use std::process::Command;

const SECRET: &str = "Sup3r-S3cret/Token+Value=42";

fn calve(data: &Path, args: &[&str]) -> (bool, serde_json::Value, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(data.join("d"), data.join("c"))
        .env("CALVE_TEST_SECRET", SECRET)
        .args(["--json", "--no-daemon-start"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.success(),
        calve_testkit::json_data(&output.stdout),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn ok(data: &Path, args: &[&str]) -> (serde_json::Value, String) {
    let (success, value, stdout, stderr) = calve(data, args);
    assert!(success, "{args:?}: {stderr}");
    (value, stdout + &stderr)
}

/// Every encoded form the redactor must remove (fragments under 6 bytes are skipped: they
/// match unrelated text).
fn forms() -> Vec<Vec<u8>> {
    calve_app::redact::patterns(SECRET.as_bytes())
        .into_iter()
        .filter(|p| p.len() >= 6)
        .collect()
}

fn leaks(bytes: &[u8]) -> Vec<String> {
    forms()
        .into_iter()
        .filter(|f| bytes.windows(f.len()).any(|w| w == f.as_slice()))
        .map(|f| String::from_utf8_lossy(&f).into_owned())
        .collect()
}

fn scan_tree(dir: &Path, found: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let meta = fs::symlink_metadata(&p).unwrap();
        if meta.is_dir() {
            scan_tree(&p, found);
        } else if meta.is_file()
            && let Ok(bytes) = fs::read(&p)
        {
            for l in leaks(&bytes) {
                found.push(format!("{}: {l}", p.display()));
            }
        }
    }
}

const WORKER: &str = r#"
import os, sys, base64, json, binascii, urllib.parse
t = os.environ["TOKEN"].encode()
o, e = sys.stdout.buffer, sys.stderr.buffer
o.write(b"raw " + t + b"\n"); o.flush()
for c in b"slow " + t + b"\n":
    o.write(bytes([c])); o.flush()
e.write(b"b64 " + base64.b64encode(b"x" + t) + b"\n"); e.flush()
e.write(b"url " + base64.urlsafe_b64encode(b"xy" + t) + b"\n"); e.flush()
o.write(b"json " + json.dumps({"k": t.decode()}).encode() + b"\n")
o.write(b"pct " + urllib.parse.quote(t.decode(), safe="").encode() + b"\n")
e.write(b"hex " + binascii.hexlify(t).upper() + b"\n")
o.write(b"split " + t[:10] + b"\n"); o.flush()
e.write(t[10:] + b" tail\n"); e.flush()
sys.exit(4)
"#;

/// The interpreter for the leaking worker: `python3` on Unix; Windows installs name it
/// `python` (a `python3` there may be the Store alias, which does not run), so the first that
/// runs is used.
fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|p| {
        Command::new(p)
            .arg("-V")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

/// Windows counterpart of the Unix mode checks: every ACE of `path`'s DACL allows the user or
/// SYSTEM, nobody else (`calve_win_sec::create_private_dir`); `protected`: a directory Calve made
/// private itself, so nothing is inherited from above it.
#[cfg(windows)]
fn assert_owner_only(path: &Path, protected: bool) {
    let script = format!(
        "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; (Get-Acl -LiteralPath '{}').Sddl",
        path.display().to_string().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}: {text}", path.display());
    let mut lines = text.lines().map(str::trim);
    let (sid, sddl) = (lines.next().unwrap(), lines.next().unwrap());
    // SDDL names the built-in Administrator (RID 500, which CI runners use) by its alias `LA`.
    let user = |t: &str| t == sid || (sid.ends_with("-500") && t == "LA");
    let dacl = &sddl[sddl.find("D:").unwrap_or_else(|| panic!("{sddl}")) + 2..];
    let open = dacl.find('(').unwrap_or_else(|| panic!("no ACE: {sddl}"));
    let close = dacl.rfind(')').unwrap();
    if protected {
        assert!(
            dacl[..open].contains('P'),
            "not protected: {} {sddl}",
            path.display()
        );
    }
    let aces: Vec<&str> = dacl[open + 1..close].split(")(").collect();
    let trustee = |ace: &str| ace.rsplit(';').next().unwrap().to_owned();
    assert!(
        aces.iter().any(|a| user(&trustee(a))),
        "{}: {sddl}",
        path.display()
    );
    for ace in aces {
        assert!(
            ace.starts_with("A;") && (user(&trustee(ace)) || trustee(ace) == "SY"),
            "{}: ACE {ace} in {sddl}",
            path.display()
        );
    }
}

#[test]
fn secrets_never_reach_any_sink() {
    let Some(python) = python() else {
        // CI runners provide Python: there a missing interpreter is a failure, not a skip.
        assert!(std::env::var_os("CI").is_none(), "python is required in CI");
        eprintln!("python3 not available; skipping");
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let root = data.join("project");
    let p = root.to_str().unwrap();
    let mut seen = String::new();
    seen += &ok(data, &["init", p]).1;
    let catalog = calve_testkit::ToyCatalog::new();
    let add = catalog.add_args();
    seen += &ok(data, &add.iter().map(String::as_str).collect::<Vec<_>>()).1;
    seen += &ok(
        data,
        &[&["--project", p][..], &calve_testkit::ENABLE_TOY[..]].concat(),
    )
    .1;
    let mut provider = vec![
        "provider",
        "add",
        "py",
        "--kind",
        "local-process",
        "--executable",
        python,
        "--secret",
        "TOKEN=env:CALVE_TEST_SECRET",
    ];
    // Workers start with a cleared environment; Python on Windows needs `SYSTEMROOT`.
    if cfg!(windows) {
        provider.extend(["--env", "SYSTEMROOT"]);
    }
    seen += &ok(data, &provider).1;
    let (config, _) = ok(
        data,
        &["--project", p, "config", "edit-path", "--scope", "project"],
    );
    fs::write(
        config["path"].as_str().unwrap(),
        format!(
            "format_version = 1\n[harnesses.leak]\nprovider = \"py\"\nmode = \"check\"\ncommand = [\"-c\", '''{WORKER}''']\n"
        ),
    )
    .unwrap();
    ok(data, &["--project", p, "config", "approve"]);
    let (pack, out) = ok(data, &["--project", p, "pack", "create", "Leak"]);
    seen += &out;
    let pack = pack["id"].as_str().unwrap().to_owned();
    let (failed, value, stdout, stderr) = calve(
        data,
        &[
            "--project",
            p,
            "execution",
            "start",
            &pack,
            "--harness",
            "leak",
            "--generation",
            "1",
        ],
    );
    seen += &stdout;
    seen += &stderr;
    let id = value["id"]
        .as_str()
        .or_else(|| value["execution"].as_str())
        .unwrap_or_else(|| panic!("execution id (success={failed}): {stdout} {stderr}"))
        .to_owned();
    let (logs, out) = ok(data, &["--project", p, "execution", "logs", &id]);
    seen += &out;
    // The log lines live in `org.calve.harness.log` observations; read them through OpenAEVC.
    let digests: Vec<String> = logs["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["kind"] == "observation.appended" && e["body"]["kind"] == "org.calve.harness.log"
        })
        .filter_map(|e| e["body"]["digest"].as_str().map(str::to_owned))
        .collect();
    assert!(!digests.is_empty(), "{logs}");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let text = rt.block_on(async {
        use openaevc_sdk::OpenAevcClient as _;
        calve_app::authority::use_data_root(&data.join("d/calve"));
        let project = calve_app::Project::open(&root).unwrap();
        let mut all = String::new();
        for d in &digests {
            let digest: openaevc::protocol::Digest = d.parse().unwrap();
            let o = project
                .client
                .query(openaevc::protocol::Query::GetObject { digest })
                .await
                .unwrap();
            all += &o.to_string();
        }
        all
    });
    seen += &text;
    assert!(text.contains("[REDACTED]"), "{text}");
    for line in [
        "raw [REDACTED]",
        "slow [REDACTED]",
        "pct [REDACTED]",
        "hex [REDACTED]",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    // Residual (user-approved, ADR 0015): halves split across stdout and stderr stay visible.
    assert!(
        text.contains(&SECRET[..10]) && text.contains(&SECRET[10..]),
        "the cross-stream split is a documented residual: {text}"
    );
    for args in [
        &["--project", p, "execution", "show", &id][..],
        &["--project", p, "activity"],
        &["--project", p, "inbox", "list"],
        &["--project", p, "status"],
    ] {
        seen += &ok(data, args).1;
    }
    let bundle = data.join("bundle");
    seen += &ok(
        data,
        &[
            "--project",
            p,
            "doctor",
            "--bundle",
            bundle.to_str().unwrap(),
            "--yes",
        ],
    )
    .1;
    // Human output and errors go through the same redaction.
    let human = Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(data.join("d"), data.join("c"))
        .args([
            "--no-daemon-start",
            "--project",
            p,
            "execution",
            "logs",
            &id,
        ])
        .output()
        .unwrap();
    seen += &String::from_utf8_lossy(&human.stdout);
    seen += &String::from_utf8_lossy(&human.stderr);

    let mut found: Vec<String> = leaks(seen.as_bytes())
        .into_iter()
        .map(|l| format!("CLI output: {l}"))
        .collect();
    scan_tree(&data.join("d"), &mut found);
    scan_tree(&data.join("c"), &mut found);
    scan_tree(&root, &mut found);
    scan_tree(&bundle, &mut found);
    assert!(
        found.is_empty(),
        "secret leaked into:\n{}",
        found.join("\n")
    );
}

/// M4 sinks (requirement 3). File content the user captures is kept intentionally: it is the
/// product's data, stored verbatim in capture spools, journals (exact signed envelopes), chunk
/// staging, OpenAEVC, materialization backups and conflict artifacts, all owner-only. It is
/// never part of a diagnostic surface: logs, the request log, errors, listings, the GC plan,
/// recovery inspection and diagnostic bundles stay free of it.
#[test]
fn captured_content_stays_in_content_sinks_only() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let root = data.join("project");
    let p = root.to_str().unwrap();
    let catalog = calve_testkit::ToyCatalog::new();
    ok(data, &["init", p]);
    ok(
        data,
        &catalog
            .add_args()
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    ok(
        data,
        &[&["--project", p][..], &calve_testkit::ENABLE_TOY[..]].concat(),
    );
    fs::write(root.join("cred.txt"), format!("api_key = {SECRET}\n")).unwrap();
    let (pack, _) = ok(data, &["--project", p, "pack", "create", "C"]);
    let pack = pack["id"].as_str().unwrap().to_owned();
    // An interrupted capture leaves its spool and journal; resume finishes it.
    let crash = Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(data.join("d"), data.join("c"))
        .env("CALVE_FAULT", "capture.submit.1.0.after_intent")
        .args([
            "--json",
            "--no-daemon-start",
            "--project",
            p,
            "pack",
            "capture-tree",
            "--accept-deletions",
            &pack,
            ".",
            "--generation",
            "1",
        ])
        .output()
        .unwrap();
    assert!(!crash.status.success());
    let capture = root.join(".calve/run/capture");
    let mut content_sinks = vec![];
    scan_tree(&capture, &mut content_sinks);
    assert!(
        !content_sinks.is_empty(),
        "the spool and journal hold the captured bytes (intentional)"
    );
    let mut seen = String::new();
    let (list, out) = ok(data, &["--project", p, "capture", "list"]);
    seen += &out;
    let session = list[0]["session"].as_str().unwrap().to_owned();
    seen += &ok(data, &["--project", p, "capture", "resume", &session]).1;
    // A materialization conflict keeps both versions as artifacts.
    let g = ok(data, &["--project", p, "pack", "show", &pack]).0["generation"].to_string();
    for s in ["seal", "qualify"] {
        seen += &ok(
            data,
            &["--project", p, "pack", s, &pack, "--generation", &g],
        )
        .1;
    }
    fs::write(root.join("cred.txt"), "local edit\n").unwrap();
    let conflict = Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(data.join("d"), data.join("c"))
        .env(
            "CALVE_TEST_WRITE",
            format!("f1.after_backup={}", root.join("cred.txt").display()),
        )
        .args([
            "--json",
            "--no-daemon-start",
            "--project",
            p,
            "resource",
            "materialize",
            "cred.txt",
            "--from",
            &pack,
            "--apply",
            "--discard",
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    seen += &String::from_utf8_lossy(&conflict.stderr);
    for args in [
        &["--project", p, "materialize", "list"][..],
        &["--project", p, "inbox", "list"],
        &["--project", p, "status"],
        &["--project", p, "recover", "inspect"],
        &["--project", p, "recover", "plan"],
        &["--project", p, "maintenance", "gc", "--dry-run"],
        &["--project", p, "activity"],
    ] {
        seen += &ok(data, args).1;
    }
    let bundle = data.join("bundle");
    seen += &ok(
        data,
        &[
            "--project",
            p,
            "doctor",
            "--bundle",
            bundle.to_str().unwrap(),
            "--yes",
        ],
    )
    .1;
    assert!(
        leaks(seen.as_bytes()).is_empty(),
        "diagnostic output: {seen}"
    );
    let mut diagnostic = vec![];
    for dir in [
        bundle.clone(),
        root.join(".calve/logs"),
        data.join("d/calve/logs"),
    ] {
        scan_tree(&dir, &mut diagnostic);
    }
    assert!(diagnostic.is_empty(), "{diagnostic:?}");
    // The content sinks are owner-only.
    let conflicts = root.join(".calve/conflicts");
    let op = fs::read_dir(&conflicts)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let run = root
        .join(".calve/run/materialize")
        .join(op.file_name().unwrap());
    let backups = root.join(".calve/backups");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root.join(".calve")), 0o700);
        assert_eq!(mode(&op.join("f1")), 0o700);
        for f in ["displaced", "ours", "meta.json"] {
            assert_eq!(mode(&op.join("f1").join(f)), 0o600, "{f}");
        }
        assert_eq!(mode(&run), 0o700);
        assert_eq!(mode(&run.join("f1.backup")), 0o600);
        if backups.exists() {
            assert_eq!(mode(&backups), 0o700);
        }
    }
    #[cfg(windows)]
    {
        assert_owner_only(&root.join(".calve"), true);
        assert_owner_only(&op.join("f1"), true);
        for f in ["displaced", "ours", "meta.json"] {
            assert_owner_only(&op.join("f1").join(f), false);
        }
        assert_owner_only(&run, true);
        assert_owner_only(&run.join("f1.backup"), false);
        if backups.exists() {
            assert_owner_only(&backups, true);
        }
    }
}

/// Authority material: the Project's signing keys and local identities live only under the
/// machine data root, owner-only (mode bits on Unix, DACL on Windows), and no encoding of any
/// seed reaches command output, errors, logs or a diagnostics bundle, failed commands included.
#[test]
fn authority_keys_are_owner_only_and_never_printed() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path();
    let root = data.join("project");
    let p = root.to_str().unwrap();
    let mut seen = ok(data, &["init", p]).1;
    seen += &ok(
        data,
        &["--project", p, "authority", "identity-add", "reviewer"],
    )
    .1;
    let authority = data.join("d/calve/authority");
    let dirs: Vec<_> = fs::read_dir(&authority)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    let dir = dirs[0].clone();
    let identity = dir.join("identities").join("reviewer.toml");
    // Every seed: the integer arrays of keys.toml and the identity file.
    let mut seeds: Vec<Vec<u8>> = vec![];
    for file in [dir.join("keys.toml"), identity.clone()] {
        let doc: toml::Table = toml::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        for (key, value) in doc {
            if key.ends_with("seed") {
                let bytes = value.as_array().unwrap_or_else(|| panic!("{key}"));
                seeds.push(
                    bytes
                        .iter()
                        .map(|b| b.as_integer().unwrap() as u8)
                        .collect(),
                );
            }
        }
    }
    assert!(
        seeds.len() >= 3,
        "root, admin and runtime seeds plus the identity's"
    );
    for args in [
        &["--project", p, "status"][..],
        &["--project", p, "authority", "principals"],
        &["--project", p, "authority", "grants"],
        &["--project", p, "authority", "identities"],
        &["--project", p, "recover", "inspect"],
        &["--project", p, "maintenance", "verify-store"],
    ] {
        seen += &ok(data, args).1;
    }
    // A refused command (the identity exists) and the human error path.
    let (success, _, stdout, stderr) = calve(
        data,
        &["--project", p, "authority", "identity-add", "reviewer"],
    );
    assert!(!success, "{stdout}");
    seen += &(stdout + &stderr);
    let bundle = data.join("bundle");
    seen += &ok(
        data,
        &[
            "--project",
            p,
            "doctor",
            "--bundle",
            bundle.to_str().unwrap(),
            "--yes",
        ],
    )
    .1;
    let mut found = vec![];
    for seed in &seeds {
        let mut forms: Vec<Vec<u8>> = calve_app::redact::patterns(seed)
            .into_iter()
            .filter(|f| f.len() >= 6)
            .collect();
        // As TOML or JSON would print it: decimal bytes.
        let decimal: Vec<String> = seed.iter().take(8).map(u8::to_string).collect();
        forms.push(decimal.join(", ").into_bytes());
        forms.push(decimal.join(",").into_bytes());
        let mut hits = |what: &str, bytes: &[u8]| {
            for f in &forms {
                if bytes.windows(f.len()).any(|w| w == f.as_slice()) {
                    found.push(format!("{what}: {}", String::from_utf8_lossy(f)));
                }
            }
        };
        hits("CLI output", seen.as_bytes());
        let mut files = vec![];
        for d in [
            bundle.clone(),
            root.join(".calve"),
            data.join("d/calve/logs"),
            data.join("c"),
        ] {
            collect_files(&d, &mut files);
        }
        for f in files {
            hits(&f.display().to_string(), &fs::read(&f).unwrap_or_default());
        }
    }
    assert!(
        found.is_empty(),
        "seed material leaked into:\n{}",
        found.join("\n")
    );
    assert!(!root.join(".calve/keys.toml").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("keys.toml")), 0o600);
        assert_eq!(mode(&dir.join("identities")), 0o700);
        assert_eq!(mode(&identity), 0o600);
    }
    #[cfg(windows)]
    {
        assert_owner_only(&authority, true);
        assert_owner_only(&dir, true);
        assert_owner_only(&dir.join("keys.toml"), false);
        assert_owner_only(&dir.join("identities"), true);
        assert_owner_only(&identity, false);
    }
}

fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let meta = fs::symlink_metadata(&p).unwrap();
        if meta.is_dir() {
            collect_files(&p, out);
        } else if meta.is_file() {
            out.push(p);
        }
    }
}
