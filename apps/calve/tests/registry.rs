#[cfg(unix)] // only the Unix guard tests start clv with isolated roots
use calve_testkit::Isolated;
use std::fs;
use std::path::Path;

use calve_app::Project;
use calve_app::registry::Registry;

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let destination = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_tree(&item.path(), &destination);
        } else {
            fs::copy(item.path(), destination).unwrap();
        }
    }
}

#[tokio::test]
async fn workspace_membership_does_not_duplicate_project_state() {
    let temp = tempfile::tempdir().unwrap();
    let project_path = temp.path().join("project");
    let project = Project::init(&project_path, Some("Shared")).await.unwrap();
    let id = project.identity.project_id.clone();
    let mut registry = Registry::open_at(&temp.path().join("data")).unwrap();
    registry.register_project(&project.info(), None).unwrap();
    let second = registry.create("team").unwrap();
    registry.add_project(&second.id, &id).unwrap();
    registry.set_default_project(&second.id, &id).unwrap();
    assert_eq!(registry.show("default").unwrap().projects.len(), 1);
    assert_eq!(registry.show("team").unwrap().projects.len(), 1);
    assert_eq!(
        registry
            .show("team")
            .unwrap()
            .workspace
            .default_project_id
            .as_deref(),
        Some(id.as_str())
    );
    registry.select("team").unwrap();
    drop(registry);
    let mut reopened = Registry::open_at(&temp.path().join("data")).unwrap();
    assert_eq!(reopened.selected().unwrap().workspace.id, second.id);
    reopened.delete("team", true).unwrap();
    assert_eq!(reopened.selected().unwrap().workspace.id, "wsp_default");
    assert_eq!(reopened.projects().unwrap().len(), 1);
    drop(project);
    assert_eq!(
        Project::open(&project_path).unwrap().identity.project_id,
        id
    );
}

/// F-04: a registered path names its Project, and the membership is by Project ID.
#[tokio::test]
async fn a_workspace_adds_a_project_by_its_registered_path() {
    let temp = tempfile::tempdir().unwrap();
    let project_path = temp.path().join("project");
    let project = Project::init(&project_path, Some("ByPath")).await.unwrap();
    let id = project.identity.project_id.clone();
    let mut registry = Registry::open_at(&temp.path().join("data")).unwrap();
    registry.register_project(&project.info(), None).unwrap();
    let team = registry.create("team").unwrap();
    let path = project_path.to_str().unwrap();
    let view = registry.add_project(&team.id, path).unwrap();
    let members: Vec<_> = view
        .projects
        .iter()
        .map(|p| p.project_id.as_str())
        .collect();
    assert_eq!(members, [id.as_str()]);
    // Adding it again, by ID, changes nothing.
    assert_eq!(
        registry.add_project(&team.id, &id).unwrap().projects.len(),
        1
    );
}

#[tokio::test]
async fn copied_identity_is_blocked_until_original_is_relocated() {
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("original");
    let copy = temp.path().join("copy");
    let project = Project::init(&original, None).await.unwrap();
    let id = project.identity.project_id.clone();
    let mut registry = Registry::open_at(&temp.path().join("data")).unwrap();
    registry.register_project(&project.info(), None).unwrap();
    drop(project);
    copy_tree(&original, &copy);
    let copied = Project::open(&copy).unwrap();
    assert!(
        registry
            .ensure_project_path(&copied.identity, &copied.root)
            .is_err()
    );
    assert!(registry.register_project(&copied.info(), None).is_err());
    assert!(registry.relocate(&id, &copy).is_err());
    drop(copied);
    fs::remove_dir_all(&copy).unwrap();
    fs::rename(&original, &copy).unwrap();
    let relocated = registry.relocate(&id, &copy).unwrap();
    // Registered paths are canonical (macOS temp dirs live under /private/var).
    assert_eq!(relocated.path, fs::canonicalize(&copy).unwrap());
}

#[tokio::test]
async fn project_display_name_is_mutable_product_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("project");
    let mut project = Project::init(&path, Some("Original")).await.unwrap();
    let id = project.identity.project_id.clone();
    assert_eq!(project.identity.format_version, 2);
    assert!(project.identity.name.is_none());
    let identity_file = fs::read_to_string(path.join(".calve/project.toml")).unwrap();
    assert!(!identity_file.contains("name ="));
    let mut registry = Registry::open_at(&temp.path().join("data")).unwrap();
    registry.register_project(&project.info(), None).unwrap();
    let workspace = registry.create("secondary").unwrap();
    registry.add_project(&workspace.id, &id).unwrap();
    registry.rename_project(&id, "Updated").unwrap();
    project.rename("Updated").unwrap();
    assert!(project.rename("  ").is_err());
    assert!(registry.rename_project(&id, "  ").is_err());
    assert_eq!(registry.project(&id).unwrap().name, "Updated");
    assert_eq!(
        registry.show(&workspace.id).unwrap().projects[0].name,
        "Updated"
    );
    drop(project);
    assert_eq!(Project::open(&path).unwrap().display_name, "Updated");
    assert_eq!(
        fs::read_to_string(path.join(".calve/project.toml")).unwrap(),
        identity_file
    );
}

#[tokio::test]
async fn legacy_project_name_remains_readable_after_rename() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("project");
    let project = Project::init(&path, Some("Original")).await.unwrap();
    drop(project);
    let identity_path = path.join(".calve/project.toml");
    let mut identity: toml::Value =
        toml::from_str(&fs::read_to_string(&identity_path).unwrap()).unwrap();
    identity["format_version"] = toml::Value::Integer(1);
    identity
        .as_table_mut()
        .unwrap()
        .insert("name".into(), toml::Value::String("Original".into()));
    fs::write(&identity_path, toml::to_string(&identity).unwrap()).unwrap();
    let db = rusqlite::Connection::open(path.join(".calve/product.sqlite3")).unwrap();
    db.execute(
        "DELETE FROM preferences WHERE key='project.display_name'",
        [],
    )
    .unwrap();
    drop(db);
    let mut reopened = Project::open(&path).unwrap();
    assert_eq!(reopened.display_name, "Original");
    reopened.rename("Updated").unwrap();
    drop(reopened);
    let reopened = Project::open(&path).unwrap();
    assert_eq!(reopened.display_name, "Updated");
    assert_eq!(reopened.identity.name.as_deref(), Some("Original"));
}

/// The test guard: under cargo a debug `clv` refuses a data root outside the test roots, so
/// a test can never read or write a real user's Calve state. The same command with roots in
/// the temp directory is not refused, so the refusal is the guard and nothing else.
#[cfg(unix)]
#[test]
fn the_binary_refuses_real_user_state_under_test() {
    assert!(
        std::env::var_os("CALVE_TEST_GUARD").is_some(),
        "cargo sets the guard"
    );
    let temp = tempfile::tempdir().unwrap();
    let inside = temp.path();
    let calve = |data: &Path, config: &Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_clv"))
            .args(["config", "list", "--json"])
            .isolated(data, config)
            .env("HOME", inside)
            .env_remove("XDG_RUNTIME_DIR")
            .output()
            .unwrap()
    };
    // Paths no user has, standing in for a real user's directories.
    let outside = Path::new("/calve-test-guard-outside");
    for (data, config) in [(outside, inside), (inside, outside)] {
        let out = calve(&data.join("share"), &config.join("config"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains("test guard"), "{stderr}");
    }
    let out = calve(&inside.join("share"), &inside.join("config"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Linux: the native lookup (XDG, no override) is guarded the same way.
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_clv"))
            .args(["config", "list", "--json"])
            .env("XDG_DATA_HOME", outside.join("share"))
            .env("XDG_CONFIG_HOME", inside.join("config"))
            .env("HOME", inside)
            .env_remove("XDG_RUNTIME_DIR")
            // The native lookup, not the overrides every test process inherits.
            .env_remove("CALVE_TEST_DATA_ROOT")
            .env_remove("CALVE_TEST_CONFIG_ROOT")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("test guard"),
            "{stderr}"
        );
    }
    assert!(!outside.exists());
}

/// The test-only root override fails closed: without the guard, or as a relative path, it is
/// refused rather than ignored (release builds never read it).
#[test]
fn the_test_root_override_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let calve = |data: &std::ffi::OsStr, guarded: bool| {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_clv"));
        cmd.args(["config", "list", "--json"])
            .env("CALVE_TEST_DATA_ROOT", data)
            .env("CALVE_TEST_CONFIG_ROOT", temp.path().join("c/calve"));
        if !guarded {
            cmd.env_remove("CALVE_TEST_GUARD");
        }
        let out = cmd.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let inside = temp.path().join("d/calve");
    let (ok, stderr) = calve(inside.as_os_str(), false);
    assert!(!ok && stderr.contains("needs CALVE_TEST_GUARD"), "{stderr}");
    let (ok, stderr) = calve("relative/calve".as_ref(), true);
    assert!(!ok && stderr.contains("absolute"), "{stderr}");
    let (ok, stderr) = calve(inside.as_os_str(), true);
    assert!(ok, "{stderr}");
}

/// No other path leads out of the guard: a runtime directory inside the test root does not
/// admit an outside data root, a symlink or `..` inside the root does not lead out of it, and
/// an explicit daemon endpoint outside is refused too.
#[cfg(unix)]
#[test]
fn the_guard_has_no_runtime_link_or_endpoint_escape() {
    let temp = tempfile::tempdir().unwrap();
    let allowed = temp.path().join("allowed");
    std::fs::create_dir_all(&allowed).unwrap();
    // Stands in for a real user's directory: outside every root the child is given.
    let outside = tempfile::tempdir().unwrap();
    let real = outside.path().join("share");
    std::os::unix::fs::symlink(outside.path(), allowed.join("link")).unwrap();
    let calve = |data: &Path, extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_clv"))
            .args(extra)
            .args(["config", "list", "--json"])
            .env("CALVE_TEST_GUARD", &allowed)
            .env("TMPDIR", temp.path().join("no-temp"))
            .isolated(data, allowed.join("config"))
            .env("XDG_RUNTIME_DIR", &allowed)
            .env("HOME", &allowed)
            .output()
            .unwrap()
    };
    let refused = |out: std::process::Output| {
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{stderr}");
        assert!(stderr.contains("test guard"), "{stderr}");
    };
    refused(calve(&real, &[]));
    refused(calve(&allowed.join("link/share"), &[]));
    refused(calve(&allowed.join("x/../../escape"), &[]));
    let sock = real.join("daemon.sock");
    refused(calve(
        &allowed.join("share"),
        &["--endpoint", sock.to_str().unwrap()],
    ));
    let ok = calve(&allowed.join("share"), &[]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!real.exists(), "nothing was created outside");
}

/// A registered Project is found by any spelling of its directory, not only the canonical one
/// the registry stores: here a symlink; on macOS `/var` (→ `/private/var`) and on Windows an
/// 8.3 short name take the same path.
#[cfg(unix)]
#[test]
fn a_project_is_found_by_another_spelling_of_its_path() {
    let mut env = calve_testkit::Env::new(env!("CARGO_BIN_EXE_clv"));
    let real = env.path().join("project");
    env.ok(&["init", real.to_str().unwrap()]);
    let link = env.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let by_real = env.ok(&["project", "identity", real.to_str().unwrap()]);
    let by_link = env.ok(&["project", "identity", link.to_str().unwrap()]);
    assert_eq!(by_link["project_id"], by_real["project_id"], "{by_link}");
    let _ = &mut env;
}

/// Windows: a junction and the 8.3 short name of the Project directory find the same Project,
/// and responses show the plain drive path, never the internal `\\?\` form.
#[cfg(windows)]
#[test]
fn a_project_is_found_by_another_spelling_of_its_path() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let env = calve_testkit::Env::new(env!("CARGO_BIN_EXE_clv"));
    let real = env.path().join("project-with-a-long-name");
    let init = env.ok(&["init", real.to_str().unwrap()]);
    let root = init["root"].as_str().unwrap();
    assert!(!root.starts_with(r"\\?\"), "{root}");
    assert_eq!(
        Path::new(root).canonicalize().unwrap(),
        real.canonicalize().unwrap()
    );
    let link = env.path().join("link");
    let junction = Command::new("cmd")
        .arg("/c")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&real)
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");
    // `%~sI`: the 8.3 spelling Windows itself gives (CI's temp dir is under `RUNNER~1`).
    let short = Command::new("cmd")
        .raw_arg(format!(
            r#"/c for %I in ("{}") do @echo %~sI"#,
            real.display()
        ))
        .output()
        .unwrap();
    let short = String::from_utf8(short.stdout).unwrap().trim().to_owned();
    assert!(
        short.contains('~'),
        "8.3 names are disabled on this volume: {short}"
    );
    let by_real = env.ok(&["project", "identity", real.to_str().unwrap()]);
    for other in [link.to_str().unwrap(), short.as_str()] {
        let by_other = env.ok(&["project", "identity", other]);
        assert_eq!(by_other["project_id"], by_real["project_id"], "{other}");
    }
}
