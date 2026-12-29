//! §57 scenarios that need fixture catalogs or fault injection, each one complete run through
//! the real binary: G (capability denial), H (permission widening), L (crash during install),
//! N (third-party extension), P (version incompatibility).

use std::fs;

use calve_testkit::Env;

// Only Scenario G (Unix) drives a project through P.
#[cfg(unix)]
struct P<'a> {
    env: &'a Env,
    root: String,
}

#[cfg(unix)]
impl P<'_> {
    fn ok(&self, args: &[&str]) -> serde_json::Value {
        self.env
            .ok(&[&["--project", self.root.as_str()][..], args].concat())
    }
    fn run(&self, args: &[&str]) -> calve_testkit::Run {
        self.env
            .run(&[&["--project", self.root.as_str()][..], args].concat())
    }
    /// A sealed pack holding one file.
    fn sealed(&self, title: &str, file: &str) -> (String, String) {
        let id = self.ok(&["pack", "create", title])["id"]
            .as_str()
            .unwrap()
            .to_owned();
        fs::write(std::path::Path::new(&self.root).join(file), "content\n").unwrap();
        self.ok(&["pack", "capture", &id, file, "--generation", "1"]);
        let g = self.ok(&["pack", "show", &id])["generation"].to_string();
        self.ok(&["pack", "seal", &id, "--generation", &g]);
        (id, g)
    }
}

/// §57 G: an extension without `process.execute` is denied by OpenAEVC, Calve explains the
/// missing capability, a scoped grant makes the retry succeed, and a revoke denies it again.
#[test]
#[cfg(unix)]
fn scenario_g_capability_denial() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let project = root.to_str().unwrap().to_owned();
    env.ok(&["init", &project]);
    // 1. The extension requests process.execute and holds no grant.
    env.enable_toy(&root);
    let p = P {
        root: project,
        env: &env,
    };
    let permissions = p.ok(&["extension", "permissions", "org.example.toy"]);
    assert_eq!(
        permissions["requested_host_capabilities"],
        serde_json::json!(["process.execute"]),
        "{permissions}"
    );
    assert_eq!(
        permissions["granted_host_capabilities"],
        serde_json::json!([]),
        "{permissions}"
    );
    // 2–4. The execution attempt is denied by OpenAEVC and Calve names what is missing.
    let (pack, g) = p.sealed("probe", "process-probe.toy");
    let denied = p.run(&["pack", "verify", &pack, "--generation", &g]);
    assert!(!denied.success);
    println!("denied: {}", denied.stderr);
    assert!(
        denied.stderr.contains("process.execute"),
        "{}",
        denied.stderr
    );
    assert!(
        denied.stderr.contains("extension grant"),
        "{}",
        denied.stderr
    );
    // 5–6. A scoped grant: the retry succeeds.
    p.ok(&["extension", "grant", "org.example.toy", "process.execute"]);
    assert_eq!(
        p.ok(&["pack", "verify", &pack, "--generation", &g])["status"],
        "PASS"
    );
    // 7. Revoked: a future operation is denied again.
    p.ok(&["extension", "revoke", "org.example.toy", "process.execute"]);
    let again = p.run(&["pack", "verify", &pack, "--generation", &g]);
    assert!(
        !again.success && again.stderr.contains("process.execute"),
        "{}",
        again.stderr
    );
}

/// §57 P: against an unsupported OpenAEVC protocol, writes are blocked before any mutation and
/// doctor reports the exact mismatch and the supported range.
#[test]
fn scenario_p_version_incompatibility() {
    let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("p");
    let project = root.to_str().unwrap().to_owned();
    env.ok(&["init", &project]);
    env.ok(&["--project", &project, "pack", "create", "before"]);
    let events = |env: &Env| {
        env.ok(&["--project", &project, "activity"])
            .as_array()
            .unwrap()
            .len()
    };
    let before = events(&env);
    // 1. An unsupported runtime (debug-only report override; the real check runs on it).
    env.vars
        .push(("CALVE_TEST_RUNTIME_PROTOCOL".into(), "9".into()));
    // 2. Writes are blocked before mutation.
    let write = env.run(&["--project", &project, "pack", "create", "after"]);
    assert!(!write.success);
    assert!(
        write.stderr.contains("OPENAEVC_INCOMPATIBLE"),
        "{}",
        write.stderr
    );
    // 3. Doctor reports the exact mismatch and the supported range.
    let doctor = env.run(&["--project", &project, "doctor"]);
    assert!(!doctor.success);
    assert!(
        doctor.stderr.contains("runtime 9.0.0..=9.0.0"),
        "{}",
        doctor.stderr
    );
    assert!(
        // The SDK's own supported range (protocol 0.1 and 0.2 with the v0.2 SDK).
        doctor.stderr.contains("Calve SDK 0.1.0..=0.2.0"),
        "{}",
        doctor.stderr
    );
    // Nothing changed: with the supported runtime the Project is exactly as it was.
    env.vars.clear();
    assert_eq!(events(&env), before, "no event from the refused write");
    let packs = env.ok(&["--project", &project, "pack", "list"]);
    assert_eq!(packs.as_array().unwrap().len(), 1, "{packs}");
}

/// §60 Test L: a copy cannot quietly become a second writer with the same identity, registered
/// or not. The boundary is this machine: another machine holds no authority until it imports one.
#[test]
fn test_l_a_copy_is_inactive_until_adopted() {
    let env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("original");
    env.ok(&["init", root.to_str().unwrap(), "--no-register"]);
    let original = root.to_str().unwrap();
    let copy = env.path().join("copy");
    calve_testkit::copy_tree(&root, &copy);
    let copied = copy.to_str().unwrap();

    // The copy reads, and every write is refused before it changes anything.
    env.ok(&["--project", copied, "intent", "list"]);
    let refused = env.fails(&["--project", copied, "intent", "create", "second writer"]);
    assert!(refused.contains("PROJECT_IDENTITY_CONFLICT"), "{refused}");
    assert!(refused.contains("adopt-copy"), "{refused}");
    assert_eq!(
        env.ok(&["--project", copied, "intent", "list"])
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // The active instance is unaffected, also after unregistering.
    env.ok(&["--project", original, "intent", "create", "first writer"]);

    // Adoption gives the copy its own identity, and both then write.
    let adopted = env.ok(&["project", "adopt-copy", copied]);
    let new_id = adopted["project_id"].as_str().unwrap();
    let original_identity = fs::read_to_string(root.join(".calve/project.toml")).unwrap();
    assert!(!original_identity.contains(new_id), "{adopted}");
    env.ok(&["--project", copied, "intent", "create", "own writer"]);
    env.ok(&["--project", original, "intent", "create", "still writing"]);
}

/// A moved Project keeps its identity: the authority follows when the old root is gone.
#[test]
fn test_l_a_moved_project_stays_active() {
    let env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("before");
    env.ok(&["init", root.to_str().unwrap(), "--no-register"]);
    let moved = env.path().join("after");
    std::fs::rename(&root, &moved).unwrap();
    env.ok(&[
        "--project",
        moved.to_str().unwrap(),
        "intent",
        "create",
        "moved",
    ]);
}

/// Another machine: no authority, so nothing opens as this Project until it is imported.
#[test]
fn test_l_another_machine_needs_the_authority() {
    let here = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = here.path().join("project");
    let p = root.to_str().unwrap();
    here.ok(&["init", p, "--no-register"]);
    let file = here.path().join("authority.json");
    here.fails(&["project", "authority-export", p, file.to_str().unwrap()]);
    here.ok(&[
        "project",
        "authority-export",
        p,
        file.to_str().unwrap(),
        "--yes",
    ]);

    let there = Env::new(env!("CARGO_BIN_EXE_clv"));
    let copy = there.path().join("project");
    calve_testkit::copy_tree(&root, &copy);
    let c = copy.to_str().unwrap();
    let refused = there.fails(&["--project", c, "intent", "create", "no authority"]);
    assert!(refused.contains("no authority"), "{refused}");
    there.ok(&["project", "authority-import", c, file.to_str().unwrap()]);
    there.ok(&["--project", c, "intent", "create", "imported"]);
}

/// No key material stays where a worker works.
#[test]
fn the_project_directory_holds_no_authority() {
    let env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    env.ok(&["--project", p, "authority", "identity-add", "reviewer"]);
    assert!(!root.join(".calve/keys.toml").exists());
    assert!(!root.join(".calve/identities").exists());
}

/// Keys of a Project from before they moved leave the directory on first open.
#[test]
fn legacy_keys_move_out_on_first_open() {
    let env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    let id = env.ok(&["project", "list"])[0]["project_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let keys = env
        .path()
        .join("d/calve/authority")
        .join(&id)
        .join("keys.toml");
    std::fs::rename(&keys, root.join(".calve/keys.toml")).unwrap();
    env.ok(&["--project", p, "intent", "create", "still works"]);
    assert!(keys.is_file() && !root.join(".calve/keys.toml").exists());
}

/// §57 P, runtime side, SIMULATED: a debug-only report stands in for another OpenAEVC and feeds
/// the real check. Lower, higher and malformed reports block writes before any mutation, and
/// ranges touching the supported version pass.
#[test]
fn scenario_p_simulated_runtime_ranges() {
    for (range, compatible) in [
        ("0.0", false),
        // The v0.2 SDK speaks protocol 0.1 and 0.2; the first higher version is 0.3.
        ("0.2", true),
        ("0.3", false),
        ("9", false),
        ("garbage", false),
        ("0.3-0.0", false),
        ("0.0-0.1", true),
        ("0.1-0.2", true),
    ] {
        let mut env = Env::new(env!("CARGO_BIN_EXE_clv"));
        let root = env.path().join("p");
        let p = root.to_str().unwrap().to_owned();
        env.ok(&["init", &p]);
        env.ok(&["--project", &p, "pack", "create", "before"]);
        let before = env.ok(&["--project", &p, "pack", "list"]).to_string();
        env.vars
            .push(("CALVE_TEST_RUNTIME_PROTOCOL".into(), range.into()));
        let write = env.run(&["--project", &p, "pack", "create", "after"]);
        assert_eq!(write.success, compatible, "{range}: {}", write.stderr);
        if !compatible {
            assert!(
                write.stderr.contains("OPENAEVC_INCOMPATIBLE"),
                "{range}: {}",
                write.stderr
            );
            env.vars.clear();
            assert_eq!(
                env.ok(&["--project", &p, "pack", "list"]).to_string(),
                before,
                "{range}"
            );
        }
    }
}

/// §60 Test D: losing the product database with no backup loses product records, never history.
#[test]
fn test_d_product_state_rebuilds_without_a_backup() {
    let env = Env::new(env!("CARGO_BIN_EXE_clv"));
    let root = env.path().join("project");
    let p = root.to_str().unwrap();
    env.ok(&["init", p]);
    let pack = env.ok(&["--project", p, "pack", "create", "accepted"])["id"]
        .as_str()
        .unwrap()
        .to_owned();
    env.ok(&["--project", p, "pack", "seal", &pack, "--generation", "1"]);
    env.ok(&[
        "--project",
        p,
        "pack",
        "qualify",
        &pack,
        "--generation",
        "1",
    ]);
    let digest = env.ok(&[
        "--project",
        p,
        "pack",
        "promote",
        &pack,
        "--generation",
        "1",
    ])["promoted_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    env.ok(&["--project", p, "intent", "create", "product only"]);
    for entry in fs::read_dir(root.join(".calve")).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("product.sqlite3") || name == "backups" {
            let _ = fs::remove_file(entry.path()).or_else(|_| fs::remove_dir_all(entry.path()));
        }
    }
    assert!(
        env.fails(&["--project", p, "intent", "list"])
            .contains("CORRUPT_PRODUCT_STATE")
    );
    env.fails(&["--project", p, "recover", "apply", "--rebuild-product"]);
    let rebuilt = env.ok(&[
        "--project",
        p,
        "recover",
        "apply",
        "--rebuild-product",
        "--yes",
    ]);
    assert!(rebuilt["lost"].to_string().contains("intents"), "{rebuilt}");
    // Accepted history is whole, verifiable and usable; product records are gone, as stated.
    assert_eq!(
        env.ok(&["--project", p, "pack", "show", &pack])["state"],
        "PROMOTED"
    );
    assert_eq!(
        env.ok(&["--project", p, "intent", "list"])
            .as_array()
            .unwrap()
            .len(),
        0
    );
    env.ok(&["--project", p, "maintenance", "verify-store"]);
    env.ok(&["--project", p, "baseline", "create", "after", &digest]);
    // A database that exists is never replaced this way.
    let again = env.fails(&[
        "--project",
        p,
        "recover",
        "apply",
        "--rebuild-product",
        "--yes",
    ]);
    assert!(again.contains("exists"), "{again}");
}

/// D-12: `project authority-import` checks the whole bundle against the Project before it writes
/// anything. Empty, malformed or mismatched keys and identities are refused with no key material in
/// the error and nothing persisted, so the genuine bundle then imports without manual cleanup and
/// the Project opens with its authority. An authority already held here is never replaced.
#[test]
fn authority_import_validates_the_bundle_before_writing() {
    let here = Env::new(env!("CARGO_BIN_EXE_clv"));
    let export = |name: &str| {
        let root = here.path().join(name);
        let p = root.to_str().unwrap();
        here.ok(&["init", p, "--no-register"]);
        here.ok(&["--project", p, "authority", "identity-add", "reviewer"]);
        here.ok(&["--project", p, "authority", "identity-add", "auditor"]);
        let file = here.path().join(format!("{name}.json"));
        here.ok(&[
            "project",
            "authority-export",
            p,
            file.to_str().unwrap(),
            "--yes",
        ]);
        let bundle: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        (root, bundle)
    };
    let (root, genuine) = export("project");
    let (_, other) = export("other");
    let id = genuine["project_id"].as_str().unwrap().to_owned();

    let there = Env::new(env!("CARGO_BIN_EXE_clv"));
    let copy = there.path().join("project");
    calve_testkit::copy_tree(&root, &copy);
    let c = copy.to_str().unwrap();
    let authority = there.path().join("d/calve/authority").join(&id);
    let held = || -> Vec<String> {
        let mut files: Vec<String> = walk(&authority);
        files.sort();
        files
    };
    fn walk(dir: &std::path::Path) -> Vec<String> {
        let Ok(entries) = fs::read_dir(dir) else {
            return vec![];
        };
        entries
            .flatten()
            .flat_map(|e| {
                let path = e.path();
                if path.is_dir() {
                    walk(&path)
                } else {
                    vec![path.display().to_string()]
                }
            })
            .collect()
    }
    let edit_toml = |text: &str, key: &str, value: toml::Value| -> String {
        let mut doc: toml::Table = text.parse().unwrap();
        doc.insert(key.into(), value);
        toml::to_string(&doc).unwrap()
    };
    let field = |text: &str, key: &str| -> toml::Value {
        text.parse::<toml::Table>().unwrap()[key].clone()
    };
    let keys = genuine["keys"].as_str().unwrap();
    let identity = genuine["identities"]["reviewer.toml"].as_str().unwrap();
    let other_identity = other["identities"]["reviewer.toml"].as_str().unwrap();
    let with_keys = |k: &str| {
        let mut b = genuine.clone();
        b["keys"] = k.into();
        b
    };
    let with_identities = |ids: serde_json::Value| {
        let mut b = genuine.clone();
        b["identities"] = ids;
        b
    };
    let short_seed = toml::Value::Array(vec![toml::Value::Integer(1); 31]);
    let cases = [
        (
            "empty keys",
            "its keys are not a Calve key file",
            with_keys(""),
        ),
        (
            "malformed keys",
            "its keys are not a Calve key file",
            with_keys("admin_seed = [1, 2"),
        ),
        (
            "missing key field",
            "its keys are not a Calve key file",
            with_keys(&{
                let mut doc: toml::Table = keys.parse().unwrap();
                doc.remove("runtime_seed");
                toml::to_string(&doc).unwrap()
            }),
        ),
        (
            "short root seed",
            "its root seed is not a key",
            with_keys(&edit_toml(keys, "root_seed", short_seed.clone())),
        ),
        (
            "short admin seed",
            "its admin seed is not a key",
            with_keys(&edit_toml(keys, "admin_seed", short_seed.clone())),
        ),
        (
            "another Project's root seed",
            "its root key is not this Project's",
            with_keys(&edit_toml(
                keys,
                "root_seed",
                field(other["keys"].as_str().unwrap(), "root_seed"),
            )),
        ),
        (
            "another Project's runtime seed",
            "its runtime key did not sign this Project's receipts",
            with_keys(&edit_toml(
                keys,
                "runtime_seed",
                field(other["keys"].as_str().unwrap(), "runtime_seed"),
            )),
        ),
        (
            "identity seed of another principal",
            "holds a key that is not its principal's",
            with_identities(serde_json::json!({
                "reviewer.toml": edit_toml(identity, "seed", field(other_identity, "seed"))
            })),
        ),
        (
            "valid and invalid identities",
            "has a seed that is not a key",
            with_identities(serde_json::json!({
                "auditor.toml": genuine["identities"]["auditor.toml"],
                "reviewer.toml": edit_toml(identity, "seed", short_seed.clone()),
            })),
        ),
        (
            "identity file named for another identity",
            "is named for another identity",
            with_identities(serde_json::json!({
                "someone.toml": identity
            })),
        ),
        (
            "identity that is not TOML",
            "is not an identity file",
            with_identities(serde_json::json!({
                "reviewer.toml": "seed = ["
            })),
        ),
    ];
    let secrets = [keys.to_owned(), identity.to_owned()];
    // The Project's own state, less what merely opening a store touches (its lock, SQLite's WAL).
    let project_state = || -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = walk(&copy.join(".calve"))
            .into_iter()
            .filter(|f| !f.ends_with(".lock") && !f.ends_with("-wal") && !f.ends_with("-shm"))
            .map(|f| {
                let bytes = fs::read(&f).unwrap();
                (f, bytes)
            })
            .collect();
        files.sort();
        files
    };
    let state_before = project_state();
    assert!(!state_before.is_empty());
    for (case, reason, bundle) in cases {
        let file = there.path().join("bundle.json");
        fs::write(&file, serde_json::to_vec(&bundle).unwrap()).unwrap();
        let refused = there.run(&["project", "authority-import", c, file.to_str().unwrap()]);
        assert!(!refused.success, "{case}: imported");
        assert!(
            refused.stderr.contains(reason) && refused.stderr.contains("nothing was imported"),
            "{case}: {}",
            refused.stderr
        );
        for secret in &secrets {
            for line in secret.lines().filter(|l| l.contains("seed")) {
                let digits = line.split('=').nth(1).unwrap().trim();
                assert!(
                    !refused.stderr.contains(digits),
                    "{case}: key material in {}",
                    refused.stderr
                );
            }
        }
        assert_eq!(
            held(),
            Vec::<String>::new(),
            "{case}: persisted authority files"
        );
        assert!(
            project_state() == state_before,
            "{case}: changed the Project's state"
        );
        let closed = there.fails(&["--project", c, "intent", "create", "no authority"]);
        assert!(closed.contains("no authority"), "{case}: {closed}");
    }

    // A write that fails part-way removes only what this import wrote; a file that was there is
    // neither replaced nor deleted. Identities are written in bundle order, so `reviewer.toml` is
    // written before the write of `auditor.toml` meets the file already at its path.
    let file = there.path().join("genuine.json");
    let ordered = with_identities(serde_json::json!({
        "reviewer.toml": identity,
        "auditor.toml": genuine["identities"]["auditor.toml"],
    }));
    fs::write(&file, serde_json::to_vec(&ordered).unwrap()).unwrap();
    // Joined per component: `held` lists paths with the platform separator.
    let leftover = authority.join("identities").join("auditor.toml");
    fs::create_dir_all(leftover.parent().unwrap()).unwrap();
    fs::write(&leftover, "left here by hand").unwrap();
    let failed = there.run(&["project", "authority-import", c, file.to_str().unwrap()]);
    assert!(!failed.success, "imported over an existing identity file");
    assert!(
        !failed.stderr.contains("nothing was imported"),
        "refused before writing: {}",
        failed.stderr
    );
    assert_eq!(held(), vec![leftover.display().to_string()]);
    assert_eq!(fs::read_to_string(&leftover).unwrap(), "left here by hand");
    fs::remove_file(&leftover).unwrap();
    fs::write(&file, serde_json::to_vec(&genuine).unwrap()).unwrap();

    // The genuine bundle imports right after the refusals, and the Project works with it.
    there.ok(&["project", "authority-import", c, file.to_str().unwrap()]);
    there.ok(&["--project", c, "intent", "create", "imported"]);
    let reviewer = there.ok(&[
        "--project",
        c,
        "--as",
        "reviewer",
        "authority",
        "principals",
    ]);
    assert!(
        reviewer.as_array().is_some_and(|p| !p.is_empty()),
        "{reviewer}"
    );

    // An authority held here is kept, whatever is offered.
    let before: Vec<(String, Vec<u8>)> = held()
        .into_iter()
        .map(|f| {
            let b = fs::read(&f).unwrap();
            (f, b)
        })
        .collect();
    for bundle in [genuine.clone(), with_keys("")] {
        fs::write(&file, serde_json::to_vec(&bundle).unwrap()).unwrap();
        let again = there.run(&["project", "authority-import", c, file.to_str().unwrap()]);
        assert!(!again.success);
        assert!(again.stderr.contains("ALREADY_EXISTS"), "{}", again.stderr);
        let after: Vec<(String, Vec<u8>)> = held()
            .into_iter()
            .map(|f| {
                let b = fs::read(&f).unwrap();
                (f, b)
            })
            .collect();
        assert_eq!(before, after, "the held authority changed");
    }

    // An invalid authority an earlier Calve accepted is not repaired: the Project still fails
    // closed and an import is refused. The documented recovery (move the imported authority
    // directory aside, then import the genuine file) works.
    let third = Env::new(env!("CARGO_BIN_EXE_clv"));
    let copy3 = third.path().join("project");
    calve_testkit::copy_tree(&root, &copy3);
    let c3 = copy3.to_str().unwrap();
    let damaged = third.path().join("d/calve/authority").join(&id);
    fs::create_dir_all(&damaged).unwrap();
    let keys3 = damaged.join("keys.toml");
    fs::write(&keys3, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys3, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let open = third.fails(&["--project", c3, "intent", "create", "damaged"]);
    assert!(open.contains("INVALID_CONFIGURATION"), "{open}");
    let refused = third.run(&["project", "authority-import", c3, file.to_str().unwrap()]);
    assert!(
        refused.stderr.contains("ALREADY_EXISTS"),
        "{}",
        refused.stderr
    );
    assert_eq!(fs::read(&keys3).unwrap(), b"");
    let aside = third.path().join("authority-aside");
    fs::rename(&damaged, &aside).unwrap();
    fs::write(&file, serde_json::to_vec(&genuine).unwrap()).unwrap();
    third.ok(&["project", "authority-import", c3, file.to_str().unwrap()]);
    third.ok(&["--project", c3, "intent", "create", "recovered"]);
}
