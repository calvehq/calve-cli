//! Native Windows daemon IPC (§16.2): the named pipe accepts this user's client, a daemon from
//! another image path is refused, a second daemon cannot take the pipe, and `daemon stop` uses
//! the IPC shutdown frame. Relative paths keep the client's meaning through the daemon (D-13,
//! F-04), and only an unserved pipe reads as no daemon (D-14). Cross-built binaries carry Linux paths in `CARGO_BIN_EXE_*`, so the
//! runner points `CALVE_WIN_BIN` at the directory holding `clv.exe` and `calved.exe`.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::Duration;

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bin(name: &str) -> PathBuf {
    match std::env::var_os("CALVE_WIN_BIN") {
        Some(dir) => PathBuf::from(dir).join(name),
        None => PathBuf::from(match name {
            "clv.exe" => env!("CARGO_BIN_EXE_clv"),
            _ => env!("CARGO_BIN_EXE_calved"),
        }),
    }
}

fn daemon(exe: &Path, data: &Path, pipe: &str) -> Daemon {
    Daemon(
        Command::new(exe)
            .env("LOCALAPPDATA", data)
            .arg("--endpoint")
            .arg(pipe)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

fn cli(data: &Path, pipe: &str, args: &[&str]) -> Output {
    Command::new(bin("clv.exe"))
        .env("LOCALAPPDATA", data)
        .args(["--endpoint", pipe, "--json"])
        .args(args)
        .output()
        .unwrap()
}

fn data(out: &Output) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    v["data"].clone()
}

fn wait_running(data_root: &Path, pipe: &str) {
    for _ in 0..100 {
        let out = cli(data_root, pipe, &["version"]);
        if out.status.success() {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("daemon on {pipe} never answered");
}

fn unique_pipe() -> String {
    format!(
        r"\\.\pipe\calve-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[test]
fn same_user_client_is_served_and_stop_uses_the_pipe() {
    let temp = tempfile::tempdir().unwrap();
    let pipe = unique_pipe();
    let mut d = daemon(&bin("calved.exe"), temp.path(), &pipe);
    wait_running(temp.path(), &pipe);

    // FILE_FLAG_FIRST_PIPE_INSTANCE: a second daemon cannot take the same pipe.
    let second = Command::new(bin("calved.exe"))
        .env("LOCALAPPDATA", temp.path())
        .args(["--endpoint", &pipe])
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("already running"),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );

    let status = cli(temp.path(), &pipe, &["daemon", "status"]);
    assert_eq!(data(&status)["running"], true);

    let stopped = cli(temp.path(), &pipe, &["daemon", "stop"]);
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let stopped = data(&stopped);
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["stopped_pid"], d.0.id().to_string());
    let exit = d.0.wait().unwrap();
    assert!(exit.success(), "{exit}");
    let after = cli(temp.path(), &pipe, &["daemon", "status"]);
    assert_eq!(data(&after)["running"], false);
}

#[test]
fn a_daemon_from_another_image_path_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    let stale = temp.path().join("stale");
    std::fs::create_dir_all(&stale).unwrap();
    let copy = stale.join("calved.exe");
    std::fs::copy(bin("calved.exe"), &copy).unwrap();
    let pipe = unique_pipe();
    let _d = daemon(&copy, temp.path(), &pipe);
    let mut refused = None;
    for _ in 0..100 {
        let out = cli(temp.path(), &pipe, &["version"]);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if stderr.contains("DAEMON_INCOMPATIBLE") {
            refused = Some(out);
            break;
        }
        assert!(!out.status.success(), "a stale daemon was trusted");
        thread::sleep(Duration::from_millis(100));
    }
    let out = refused.expect("client never reached the stale daemon");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing the daemon pipe"), "{stderr}");
    eprintln!("refusal: {stderr}");
}

/// Regression: `calved` inherited the caller's standard handles, so `daemon start` with a piped
/// stdout (a script, CI, `Command::output`) waited for the daemon to exit.
#[test]
fn daemon_start_with_piped_output_returns_while_the_daemon_runs() {
    let temp = tempfile::tempdir().unwrap();
    let pipe = unique_pipe();
    let start = Command::new(bin("clv.exe"))
        .env("LOCALAPPDATA", temp.path())
        .args(["--endpoint", &pipe, "--json", "daemon", "start"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(start.wait_with_output()));
    let out = rx.recv_timeout(Duration::from_secs(60));
    let status = cli(temp.path(), &pipe, &["daemon", "status"]);
    cli(temp.path(), &pipe, &["daemon", "stop"]);
    let out = out
        .expect("daemon start held its output pipe open until the daemon exited")
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(data(&out)["running"], true);
    assert_eq!(data(&status)["running"], true, "the daemon outlives start");
}

/// One machine's roots. Cargo's `[env]` sets `CALVE_TEST_DATA_ROOT` for every test process and
/// debug builds prefer it to `%LOCALAPPDATA%`, so a test with two machines must set both.
fn machine(data: &Path) -> [(&'static str, PathBuf); 3] {
    [
        ("LOCALAPPDATA", data.to_path_buf()),
        ("CALVE_TEST_DATA_ROOT", data.join("Calve")),
        ("CALVE_TEST_CONFIG_ROOT", data.join("config")),
    ]
}

/// `calved.exe` started in `cwd`, as an earlier command would have left it.
fn daemon_in(data: &Path, pipe: &str, cwd: &Path) -> Daemon {
    Daemon(
        Command::new(bin("calved.exe"))
            .envs(machine(data))
            .current_dir(cwd)
            .args(["--endpoint", pipe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// D-13 and F-04 on Windows: relative Project and file paths keep the client's meaning when
/// `calved.exe` runs the command from another directory.
#[test]
fn relative_paths_keep_the_clients_meaning_through_the_daemon() {
    relative_paths_through_the_daemon(["data", "a", "b", "there", "elsewhere", "copy"]);
}

/// The same through directories whose names hold spaces and non-ASCII characters: the
/// client resolves them, and the daemon, running elsewhere, uses them as given.
#[test]
fn paths_with_spaces_and_unicode_keep_their_meaning_through_the_daemon() {
    relative_paths_through_the_daemon([
        "dåta ✓",
        "Prøjekt a",
        "Prøjekt b 日本",
        "thére",
        "else where",
        "cöpy ✓",
    ]);
}

fn relative_paths_through_the_daemon([data, a, b, there, elsewhere, copy]: [&str; 6]) {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join(data);
    let (a, b) = (temp.path().join(a), temp.path().join(b));
    let run = |data: &Path, cwd: &Path, args: &[&str]| -> (serde_json::Value, String) {
        let out = Command::new(bin("clv.exe"))
            .envs(machine(data))
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {stderr}");
        (serde_json::from_slice(&out.stdout).unwrap(), stderr)
    };
    let via_daemon = |data: &Path, pipe: &str, cwd: &Path, args: &[&str]| {
        let (value, stderr) = run(
            data,
            cwd,
            &[&["--endpoint", pipe, "--json", "--verbose"], args].concat(),
        );
        assert!(stderr.contains("backend=daemon"), "{args:?}: {stderr}");
        value
    };
    let id = |project: &Path| -> String {
        let text = std::fs::read_to_string(project.join(".calve/project.toml")).unwrap();
        text.parse::<toml::Table>().unwrap()["project_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    for (dir, name) in [(&a, "alpha"), (&b, "beta")] {
        let p = dir.to_str().unwrap();
        run(
            &data,
            temp.path(),
            &["--json", "--direct", "init", p, "--name", name],
        );
    }
    let pipe = unique_pipe();
    let _d = daemon_in(&data, &pipe, &a);
    wait_running(&data, &pipe);

    via_daemon(
        &data,
        &pipe,
        &b,
        &["project", "authority-export", ".", "out.json", "--yes"],
    );
    assert!(
        !a.join("out.json").exists(),
        "written into the daemon's directory"
    );
    let bundle: serde_json::Value =
        serde_json::from_slice(&std::fs::read(b.join("out.json")).unwrap()).unwrap();
    assert_eq!(bundle["project_id"], id(&b).as_str());

    via_daemon(&data, &pipe, &b, &["project", "rename", ".", "renamed"]);
    let shown = via_daemon(&data, &pipe, &b, &["project", "show", "."]);
    assert_eq!(shown["data"]["name"], "renamed", "{shown}");
    let a_shown = via_daemon(&data, &pipe, &b, &["project", "show", a.to_str().unwrap()]);
    assert_eq!(a_shown["data"]["name"], "alpha", "{a_shown}");
    // F-04: a Workspace takes a registered Project by its path, the client's path.
    via_daemon(&data, &pipe, &b, &["workspace", "create", "team"]);
    let team = via_daemon(&data, &pipe, &b, &["workspace", "add-project", "team", "."]);
    let members: Vec<&str> = team["data"]["projects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["project_id"].as_str().unwrap())
        .collect();
    assert_eq!(members, [id(&b).as_str()], "{team}");

    // Another machine whose daemon started elsewhere: a relative import installs the authority
    // for the copy the client is in.
    let there = temp.path().join(there);
    let (elsewhere, copy) = (temp.path().join(elsewhere), temp.path().join(copy));
    std::fs::create_dir(&elsewhere).unwrap();
    calve_testkit::copy_tree(&b, &copy);
    std::fs::rename(copy.join("out.json"), copy.join("bundle.json")).unwrap();
    let pipe_there = unique_pipe();
    let _d_there = daemon_in(&there, &pipe_there, &elsewhere);
    wait_running(&there, &pipe_there);
    let imported = via_daemon(
        &there,
        &pipe_there,
        &copy,
        &["project", "authority-import", ".", "bundle.json"],
    );
    assert_eq!(
        std::fs::canonicalize(imported["data"]["root"].as_str().unwrap()).unwrap(),
        std::fs::canonicalize(&copy).unwrap(),
        "{imported}"
    );
    via_daemon(
        &there,
        &pipe_there,
        &copy,
        &["intent", "create", "after import"],
    );
}

/// D-14 on Windows: only a pipe nobody serves means no daemon. A daemon this client refuses
/// (another image path) is reported as an error by `status` and `stop`, never as "not running",
/// and `stop` leaves it running.
#[test]
fn status_and_stop_read_only_an_unserved_pipe_as_no_daemon() {
    let temp = tempfile::tempdir().unwrap();
    let absent = unique_pipe();
    for command in ["status", "stop"] {
        let out = cli(temp.path(), &absent, &["daemon", command]);
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(data(&out)["running"], false, "{command}");
    }

    let stale = temp.path().join("stale");
    std::fs::create_dir_all(&stale).unwrap();
    let copy = stale.join("calved.exe");
    std::fs::copy(bin("calved.exe"), &copy).unwrap();
    let pipe = unique_pipe();
    let mut d = daemon(&copy, temp.path(), &pipe);
    let mut listening = false;
    for _ in 0..100 {
        let out = cli(temp.path(), &pipe, &["version"]);
        if String::from_utf8_lossy(&out.stderr).contains("DAEMON_INCOMPATIBLE") {
            listening = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(listening, "client never reached the refused daemon");
    for command in ["status", "stop"] {
        let out = cli(temp.path(), &pipe, &["daemon", command]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{command} read a refused daemon as no daemon: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stdout.is_empty(), "{command}");
        assert!(
            stderr.contains("DAEMON_INCOMPATIBLE"),
            "{command}: {stderr}"
        );
    }
    assert!(
        d.0.try_wait().unwrap().is_none(),
        "stop ended a daemon it refused"
    );
}

/// F-17 on Windows: the pipe closes before the daemon exits, and `daemon stop` waits for the
/// process, so a direct command right after it finds the Project released. The pause holds the
/// exiting daemon, its Project still open, after the pipe is gone.
#[test]
fn a_direct_command_right_after_stop_finds_the_project_released() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let project = temp.path().join("project");
    let p = project.to_str().unwrap();
    let pipe = unique_pipe();
    let clv = |args: &[&str]| {
        let out = Command::new(bin("clv.exe"))
            .envs(machine(&data))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    clv(&["--json", "--direct", "init", p]);
    let _d = Daemon(
        Command::new(bin("calved.exe"))
            .envs(machine(&data))
            .env("CALVE_TEST_PAUSE", "daemon.exit=1500")
            .args(["--endpoint", &pipe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_running(&data, &pipe);
    // Served by the daemon, which now holds the Project open.
    clv(&[
        "--endpoint",
        &pipe,
        "--json",
        "--no-daemon-start",
        "--project",
        p,
        "status",
    ]);
    clv(&["--endpoint", &pipe, "--json", "daemon", "stop"]);
    clv(&[
        "--json",
        "--direct",
        "--project",
        p,
        "maintenance",
        "verify-store",
    ]);
}
