#![cfg(unix)]

use calve_testkit::Isolated;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use calve_app::app::{Action, IntentCommand, Outcome, Request, RequestScope};

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cli(data: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(data, data.join("config"))
        .env_remove("XDG_RUNTIME_DIR")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn daemon_ipc_and_project_writer() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let endpoint = data.join("calve/daemon.sock");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_calved"))
            .isolated(&data, data.join("config"))
            .env_remove("XDG_RUNTIME_DIR")
            .arg("--endpoint")
            .arg(&endpoint)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    for _ in 0..300 {
        if endpoint.exists() {
            break;
        }
        if let Some(status) = daemon.0.try_wait().unwrap() {
            let mut stderr = String::new();
            daemon
                .0
                .stderr
                .as_mut()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            panic!("daemon exited before binding: {status}: {stderr}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(endpoint.exists());

    let version = cli(
        &data,
        &[
            "--endpoint",
            endpoint.to_str().unwrap(),
            "--json",
            "version",
        ],
    );
    assert!(
        version.status.success(),
        "{}",
        String::from_utf8_lossy(&version.stderr)
    );
    let version = calve_testkit::json_data(&version.stdout);
    assert_eq!(version["api_version"], 1);

    let mut socket = UnixStream::connect(&endpoint).unwrap();
    let hello =
        serde_json::json!({"kind":"hello","payload":{"api_version":999,"product_version":"test"}})
            .to_string();
    socket
        .write_all(&(hello.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(hello.as_bytes()).unwrap();
    let mut size = [0; 4];
    socket.read_exact(&mut size).unwrap();
    let mut body = vec![0; u32::from_be_bytes(size) as usize];
    socket.read_exact(&mut body).unwrap();
    let ack: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ack["payload"]["accepted"], false);

    let second = Command::new(env!("CARGO_BIN_EXE_calved"))
        .arg("--endpoint")
        .arg(&endpoint)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already running"));

    let project = temp.path().join("project");
    let init = cli(&data, &["--json", "init", project.to_str().unwrap()]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let request = Request::local(
        RequestScope {
            project: Some(project.clone()),
            workspace: None,
            config_file: None,
            actor: None,
        },
        Action::Intent {
            command: IntentCommand::Create {
                title: "once".into(),
                description: None,
                tags: vec![],
                actors: vec![],
                graph_node: None,
            },
        },
    );
    let first = runtime
        .block_on(calve_ipc::request(&endpoint, request.clone()))
        .unwrap();
    let repeated = runtime
        .block_on(calve_ipc::request(&endpoint, request.clone()))
        .unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&repeated).unwrap()
    );
    assert!(
        matches!(first.outcome, Outcome::Ok { .. }),
        "{:?}",
        first.outcome
    );
    let mut reused = request;
    reused.action = Action::Intent {
        command: IntentCommand::Create {
            title: "changed".into(),
            description: None,
            tags: vec![],
            actors: vec![],
            graph_node: None,
        },
    };
    let rejected = runtime
        .block_on(calve_ipc::request(&endpoint, reused))
        .unwrap();
    match rejected.outcome {
        Outcome::Error { error } => assert_eq!(error.code, "REQUEST_ID_REUSED"),
        Outcome::Ok { .. } => panic!("reused request ID was accepted"),
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(project.join(".calve/writer.lock"))
        .unwrap_or_else(|_| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(project.join(".calve/writer.lock"))
                .unwrap()
        });
    lock.try_lock().unwrap();
    let blocked = cli(
        &data,
        &[
            "--direct",
            "--project",
            project.to_str().unwrap(),
            "intent",
            "create",
            "blocked",
        ],
    );
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("PROJECT_LOCKED"));
    drop(lock);
    let created = cli(
        &data,
        &[
            "--project",
            project.to_str().unwrap(),
            "--json",
            "intent",
            "create",
            "works",
        ],
    );
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let created = calve_testkit::json_data(&created.stdout);
    assert!(created["id"].is_string());
    let signal = Command::new("kill")
        .arg("-TERM")
        .arg(daemon.0.id().to_string())
        .status()
        .unwrap();
    assert!(signal.success());
    for _ in 0..150 {
        if daemon.0.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        daemon.0.try_wait().unwrap().is_some(),
        "daemon did not stop on SIGTERM"
    );
    assert!(
        !endpoint.exists(),
        "daemon left its endpoint after graceful shutdown"
    );
}

#[test]
fn daemon_rejects_public_socket_directory_without_changing_it() {
    let temp = tempfile::tempdir().unwrap();
    let public = temp.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_calved"))
        .arg("--endpoint")
        .arg(public.join("daemon.sock"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("directory must be private"));
    assert_eq!(
        std::fs::metadata(&public).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

/// `daemon stop` asks over the authenticated IPC (no signal, no kill(1)): the daemon acks with
/// its pid, finishes, and removes its socket.
#[test]
fn daemon_stop_uses_the_ipc_shutdown_frame() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let endpoint = data.join("calve/daemon.sock");
    let mut daemon = Daemon(
        Command::new(env!("CARGO_BIN_EXE_calved"))
            .isolated(&data, data.join("config"))
            .env_remove("XDG_RUNTIME_DIR")
            .arg("--endpoint")
            .arg(&endpoint)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..300 {
        if endpoint.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let stopped = cli(
        &data,
        &[
            "--endpoint",
            endpoint.to_str().unwrap(),
            "--json",
            "daemon",
            "stop",
        ],
    );
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let stopped = calve_testkit::json_data(&stopped.stdout);
    assert_eq!(stopped["running"], false);
    assert_eq!(stopped["stopped_pid"], daemon.0.id().to_string());
    let status = daemon.0.wait().unwrap();
    assert!(status.success(), "{status}");
    assert!(!endpoint.exists());
}

#[test]
fn the_daemon_starts_under_a_data_root_too_deep_for_a_socket() {
    let temp = tempfile::tempdir().unwrap();
    // `<data>/calve/daemon.sock` would exceed macOS's 104-byte sun_path (the release smoke test
    // on a macOS runner, whose temporary directory is long).
    let data = temp.path().join("d".repeat(110));
    let json = |args: &[&str]| {
        let out = cli(&data, &[&["--json"], args].concat());
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    json(&["daemon", "start"]);
    let status = json(&["daemon", "status"]);
    assert_eq!(status["data"]["running"], true, "{status}");
    json(&["daemon", "stop"]);
    assert!(!data.join("calve/daemon.sock").exists());
}

#[test]
fn daemon_start_is_the_first_command_on_a_fresh_machine() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    // No XDG_RUNTIME_DIR (macOS): the socket lives in the data root, which this creates.
    let start = cli(&data, &["--json", "daemon", "start"]);
    assert!(
        start.status.success(),
        "{}",
        String::from_utf8_lossy(&start.stderr)
    );
    let mode = std::fs::metadata(data.join("calve"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(cli(&data, &["daemon", "stop"]).status.success());
}

/// F-17: `daemon stop` returns only after the daemon process has exited, so a direct command run
/// right after it finds the Projects the daemon had open released. The pause holds the exiting
/// daemon after its socket is gone; before the fix the direct command then failed every time.
#[test]
fn a_direct_command_right_after_stop_finds_the_project_released() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("data");
    let project = temp.path().join("project");
    let p = project.to_str().unwrap();
    let ok = |out: std::process::Output| {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    ok(cli(&data, &["--json", "--direct", "init", p]));
    ok(Command::new(env!("CARGO_BIN_EXE_clv"))
        .isolated(&data, data.join("config"))
        .env_remove("XDG_RUNTIME_DIR")
        .env("CALVE_TEST_PAUSE", "daemon.exit=1500")
        .args(["--json", "daemon", "start"])
        .output()
        .unwrap());
    let _stop = Stop(&data);
    // Served by the daemon, which now holds the Project open.
    ok(cli(
        &data,
        &["--json", "--no-daemon-start", "--project", p, "status"],
    ));
    ok(cli(&data, &["--json", "daemon", "stop"]));
    ok(cli(
        &data,
        &[
            "--json",
            "--direct",
            "--project",
            p,
            "maintenance",
            "verify-store",
        ],
    ));
}

/// Stops the daemon of a data root when dropped, so a failed assertion leaves none running.
struct Stop<'a>(&'a Path);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = cli(self.0, &["daemon", "stop"]);
    }
}

/// The daemon keeps the working directory of the client that started it. A Project or file named
/// by a relative path still means the one relative to the invoking client (M7 D-13): before the
/// fix, `project authority-export . <file>` from Project B wrote Project A's authority into A, and
/// `project rename .` renamed A.
#[test]
fn relative_project_and_file_paths_keep_the_clients_meaning_through_the_daemon() {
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
    let run = |data: &Path, cwd: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_clv"))
            .isolated(data, data.join("config"))
            .env_remove("XDG_RUNTIME_DIR")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {stderr}");
        (
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            stderr,
        )
    };
    let via_daemon = |data: &Path, cwd: &Path, args: &[&str]| {
        let (value, stderr) = run(
            data,
            cwd,
            &[&["--json", "--verbose", "--no-daemon-start"], args].concat(),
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
    run(&data, &a, &["--json", "daemon", "start"]);
    let _stop = Stop(&data);

    via_daemon(
        &data,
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
    let mode = std::fs::metadata(b.join("out.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    via_daemon(&data, &b, &["project", "rename", ".", "renamed"]);
    let shown = via_daemon(&data, &b, &["project", "show", "."]);
    assert_eq!(shown["data"]["name"], "renamed", "{shown}");
    let a_shown = via_daemon(&data, &b, &["project", "show", a.to_str().unwrap()]);
    assert_eq!(a_shown["data"]["name"], "alpha", "{a_shown}");
    // F-04: a Workspace takes a registered Project by its path, the client's path.
    via_daemon(&data, &b, &["workspace", "create", "team"]);
    let team = via_daemon(&data, &b, &["workspace", "add-project", "team", "."]);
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
    run(&there, &elsewhere, &["--json", "daemon", "start"]);
    let _stop_there = Stop(&there);
    let imported = via_daemon(
        &there,
        &copy,
        &["project", "authority-import", ".", "bundle.json"],
    );
    assert_eq!(
        Path::new(imported["data"]["root"].as_str().unwrap()),
        std::fs::canonicalize(&copy).unwrap(),
        "{imported}"
    );
    via_daemon(&there, &copy, &["intent", "create", "after import"]);
}

/// D-14: only an endpoint where nothing listens means no daemon. Something answering with a
/// broken handshake is reported as an error by `status` and `stop`, never as "not running";
/// a stale socket with no listener is "not running".
#[test]
fn a_failed_handshake_is_not_read_as_no_daemon() {
    let temp = tempfile::tempdir().unwrap();
    let status = |data: &Path, endpoint: &Path, command: &str| {
        cli(
            data,
            &[
                "--endpoint",
                endpoint.to_str().unwrap(),
                "--json",
                "daemon",
                command,
            ],
        )
    };
    let socket_dir = |data: &Path| {
        let dir = data.join("calve");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir.join("daemon.sock")
    };

    // A listener that reads the hello frame and answers with an invalid (empty) frame.
    let data = temp.path().join("broken");
    let endpoint = socket_dir(&data);
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut len = [0u8; 4];
            if stream.read_exact(&mut len).is_ok() {
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                let _ = stream.read_exact(&mut body);
                let _ = stream.write_all(&[0, 0, 0, 0]);
            }
        }
    });
    for command in ["status", "stop"] {
        let out = status(&data, &endpoint, command);
        assert!(
            !out.status.success(),
            "{command} read a broken handshake as no daemon: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(out.stdout.is_empty(), "{command}");
    }

    // A stale socket: the file remains, nothing listens.
    let data = temp.path().join("stale");
    let endpoint = socket_dir(&data);
    drop(std::os::unix::net::UnixListener::bind(&endpoint).unwrap());
    assert!(endpoint.exists());
    for command in ["status", "stop"] {
        let out = status(&data, &endpoint, command);
        assert!(
            out.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            calve_testkit::json_data(&out.stdout)["running"],
            false,
            "{command}"
        );
    }
}
