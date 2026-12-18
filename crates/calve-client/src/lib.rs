//! One client for the Calve API with two backends: the local daemon over IPC, or the same
//! application use cases embedded in-process (PLAN §11.3). Callers never pick the backend.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use calve_api::{Action, DaemonCommand, Outcome, Request, RequestScope, Response};
use serde_json::{Value, json};

pub use calve_app::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Daemon,
    Embedded,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Always run in-process.
    pub direct: bool,
    /// Explicit daemon endpoint; when set, failing to reach it is an error.
    pub endpoint: Option<PathBuf>,
    /// Never start `calved` implicitly.
    pub no_daemon_start: bool,
}

pub struct Client {
    options: Options,
}

/// The daemon socket (§12.2): in the platform runtime directory when there is one
/// (`$XDG_RUNTIME_DIR/calve/<data root digest>/daemon.sock`, so each data root has its own
/// daemon), otherwise in the data directory. The pid file sits beside the socket.
/// When that path is too long for a socket (a deep data root), it is `daemon/daemon.sock` in the
/// owner-only per-user socket directory ([`calve_app::paths::socket_dir`]).
///
/// On Windows it is a named pipe per user and data root (§16.2): `\\.\pipe\calve-<digest>`.
#[cfg(not(windows))]
pub fn default_endpoint() -> Result<PathBuf> {
    let endpoint = calve_app::registry::runtime_dir()?.join("daemon.sock");
    // `sun_path` holds 104 bytes on macOS (108 on Linux), NUL included.
    if endpoint.as_os_str().len() < 104 {
        return Ok(endpoint);
    }
    // Its own subdirectory: the supervisor sweep removes stale `*.sock` files in socket_dir.
    Ok(calve_app::paths::socket_dir()?
        .join("daemon")
        .join("daemon.sock"))
}

#[cfg(windows)]
pub fn default_endpoint() -> Result<PathBuf> {
    let data = calve_app::registry::default_data_root()?;
    Ok(calve_win_sec::pipe_name(
        &data,
        calve_app::journal::sha256_hex,
    )?)
}

/// Whether a daemon endpoint may be there. A pipe is never probed with a metadata call (that
/// opens it and takes an instance); connecting reports `NotFound` instead.
fn endpoint_present(endpoint: &Path) -> bool {
    cfg!(windows) || endpoint.exists()
}

/// Nothing listens at the endpoint (no socket or pipe, or a stale socket). Only this means no
/// daemon; an authentication, handshake or protocol failure is reported, never read as absence.
fn nothing_listens(error: &calve_ipc::Error) -> bool {
    matches!(error, calve_ipc::Error::Io(e)
        if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused))
}

/// Whether process `pid` has not exited. A daemon's Projects keep their OpenAEVC runtime and
/// writer locks open until its process exits, after its endpoint is gone (F-17). A zombie has
/// exited and closed its files.
fn process_running(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        // `/proc/<pid>/stat`: the state follows the parenthesized command name.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let rest = &stat[stat.rfind(')')? + 1..];
                rest.trim_start().chars().next()
            })
            .is_some_and(|state| state != 'Z')
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .is_some_and(|state| !state.is_empty() && !state.starts_with('Z'))
    }
    #[cfg(windows)]
    {
        calve_win_sec::process_running(pid)
    }
}

/// The daemon log: `<data>/logs/daemon.log` (runtime directories are not for logs).
fn daemon_log() -> Result<PathBuf> {
    Ok(calve_app::registry::default_data_root()?.join("logs/daemon.log"))
}

fn ipc_error(error: calve_ipc::Error) -> Error {
    match error {
        calve_ipc::Error::Io(error) => Error::Message(format!(
            "DAEMON_UNAVAILABLE: the daemon could not be reached: {error}"
        )),
        calve_ipc::Error::Busy(message) => Error::Busy(message),
        other => Error::Message(other.to_string()),
    }
}

/// Lets concurrent in-process requests on this thread share one runtime per Project, as the
/// daemon does. Interactive embedded clients (the console) call this once.
pub fn share_embedded_projects() {
    calve_app::app::enable_project_cache();
}

/// Serves the API on `endpoint` with this build's application handler.
pub async fn serve(endpoint: &Path) -> Result<()> {
    // Requests run on this thread's local task set; share one runtime per Project here.
    calve_app::app::enable_project_cache();
    // Groups left by a daemon that died (macOS has no parent-death signal): reap them first.
    let _ = calve_app::supervise::reap();
    let serve = calve_ipc::serve(
        endpoint,
        calve_ipc::ServerInfo {
            product_version: env!("CARGO_PKG_VERSION").into(),
            openaevc_revision: calve_app::compatibility::OPENAEVC_REVISION.into(),
        },
        calve_app::app::execute,
    );
    let maintenance = async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            calve_app::app::tick_projects();
        }
    };
    let served = tokio::select! {
        served = serve => served.map_err(ipc_error),
        () = maintenance => Ok(()),
    };
    // Debug builds: holds the exiting daemon, its Projects still open, after its endpoint is gone.
    calve_app::journal::pause("daemon.exit");
    served
}

/// Returns the daemon's version report when a compatible daemon answers.
pub async fn daemon_alive(endpoint: &Path) -> Option<Value> {
    let probe = Request::local(
        RequestScope {
            project: None,
            workspace: None,
            config_file: None,
            actor: None,
        },
        Action::Version,
    );
    match calve_ipc::request(endpoint, probe).await.ok()?.outcome {
        Outcome::Ok { value } => Some(value),
        Outcome::Error { .. } => None,
    }
}

impl Client {
    pub fn new(options: Options) -> Self {
        Self { options }
    }

    pub fn options(&self) -> &Options {
        &self.options
    }

    pub fn endpoint(&self) -> Result<PathBuf> {
        match &self.options.endpoint {
            // A socket path is user state too (a Windows pipe name is not a path).
            // The runtime directory derives from the guarded data root, so a socket there is this
            // data root's own (it may lie in the host's /run/user).
            Some(endpoint)
                if cfg!(unix)
                    && !calve_app::registry::runtime_dir()
                        .is_ok_and(|r| endpoint.starts_with(r)) =>
            {
                Ok(calve_app::registry::guard_test_root(endpoint.clone())?)
            }
            Some(endpoint) => Ok(endpoint.clone()),
            None => default_endpoint(),
        }
    }

    /// Sends one request. Supervised work (executions) starts `calved` first so the worker
    /// outlives this process, unless the caller opted out (PLAN §11.4).
    pub async fn send(&self, request: Request) -> Result<(Response, Backend)> {
        let (mut response, backend) = self.send_raw(request).await?;
        // The presentation boundary of the CLI and the console: Windows verbatim paths stay
        // inside Calve, people see readable ones.
        if cfg!(windows) {
            match &mut response.outcome {
                Outcome::Ok { value } => calve_app::paths::present(value),
                Outcome::Error { error } => {
                    error.message = calve_app::paths::present_text(&error.message);
                    if let Some(detail) = &mut error.detail {
                        calve_app::paths::present(detail);
                    }
                }
            }
        }
        Ok((response, backend))
    }

    async fn send_raw(&self, request: Request) -> Result<(Response, Backend)> {
        if self.options.direct {
            return Ok((calve_app::app::execute(request).await, Backend::Embedded));
        }
        let endpoint = self.endpoint()?;
        let supervised = matches!(
            request.action,
            Action::Execution {
                command: calve_api::ExecutionCommand::Start { .. }
                    | calve_api::ExecutionCommand::Retry { .. }
            }
        );
        if supervised
            && !self.options.no_daemon_start
            && daemon_alive(&endpoint).await.is_none()
            && let Err(error) = self.daemon(DaemonCommand::Start).await
        {
            eprintln!("calve: could not start calved ({error}); running in this process");
        }
        if endpoint_present(&endpoint) || self.options.endpoint.is_some() {
            match calve_ipc::request(&endpoint, request.clone()).await {
                Ok(response) => return Ok((response, Backend::Daemon)),
                Err(calve_ipc::Error::Io(error))
                    if self.options.endpoint.is_none()
                        && matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                        ) => {}
                Err(error) => return Err(ipc_error(error)),
            }
        }
        Ok((calve_app::app::execute(request).await, Backend::Embedded))
    }

    /// Sends a request and unwraps the outcome into a value or a product error.
    pub async fn call(&self, scope: RequestScope, action: Action) -> Result<Value> {
        let (response, _) = self.send(Request::local(scope, action)).await?;
        match response.outcome {
            Outcome::Ok { value } => Ok(value),
            Outcome::Error { error } => {
                Err(Error::Message(format!("{}: {}", error.code, error.message)))
            }
        }
    }

    /// Daemon lifecycle; these never travel over the daemon API.
    pub async fn daemon(&self, command: DaemonCommand) -> Result<Value> {
        let endpoint = self.endpoint()?;
        match command {
            DaemonCommand::Serve => {
                serve(&endpoint).await?;
                Ok(json!({"stopped":true}))
            }
            DaemonCommand::Status => Ok(match daemon_alive(&endpoint).await {
                Some(version) => json!({"running":true,"endpoint":endpoint,"version":version}),
                // Another Calve version: running, but it serves no request from this client.
                None => match calve_ipc::daemon_version(&endpoint).await {
                    Ok((calve, revision)) => json!({"running":true,"endpoint":endpoint,
                        "version":{"calve":calve,"openaevc_revision":revision}}),
                    Err(error) if nothing_listens(&error) => {
                        json!({"running":false,"endpoint":endpoint})
                    }
                    Err(error) => return Err(ipc_error(error)),
                },
            }),
            DaemonCommand::Start => {
                if let Some(version) = daemon_alive(&endpoint).await {
                    return Ok(json!({"running":true,"already_running":true,"version":version}));
                }
                let log_path = daemon_log()?;
                // Owner-only first: calved refuses a socket in a data root others can enter.
                calve_app::journal::private_dir(&calve_app::registry::default_data_root()?)?;
                if let Some(parent) = log_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let log = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_path)?;
                let exe = std::env::current_exe()?.with_file_name(if cfg!(windows) {
                    "calved.exe"
                } else {
                    "calved"
                });
                let mut command = std::process::Command::new(exe);
                command
                    .arg("--endpoint")
                    .arg(&endpoint)
                    .stdin(std::process::Stdio::null())
                    .stdout(log.try_clone()?)
                    .stderr(log);
                // Windows: the daemon must not inherit our stdio (it would hold a caller's pipe
                // open for its whole life).
                #[cfg(windows)]
                let mut child = calve_win_sec::with_private_std_handles(|| command.spawn())?;
                #[cfg(not(windows))]
                let mut child = command.spawn()?;
                // A cold start on a slow disk can take seconds; a calved that exits is reported
                // at once, so the wait only bounds a live but silent daemon.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while std::time::Instant::now() < deadline {
                    if let Some(version) = daemon_alive(&endpoint).await {
                        return Ok(json!({"running":true,"pid":child.id(),"version":version}));
                    }
                    if let Some(status) = child.try_wait()? {
                        return Err(Error::Message(format!(
                            "DAEMON_UNAVAILABLE: calved exited with {status}; see {}",
                            log_path.display()
                        )));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(Error::Message(
                    "DAEMON_UNAVAILABLE: calved did not become ready within 30 s".into(),
                ))
            }
            DaemonCommand::Stop => {
                // Nothing to stop only when nothing listens (as `send` decides); a daemon of
                // another version is stopped too, never reported as stopped while it runs.
                let pid = match calve_ipc::shutdown(&endpoint).await {
                    Ok(pid) => pid,
                    Err(error) if nothing_listens(&error) => return Ok(json!({"running":false})),
                    Err(error) => return Err(ipc_error(error)),
                };
                for _ in 0..200 {
                    // Gone once nothing listens and its process has exited (which releases
                    // its Projects); other errors while it exits are waited out.
                    if calve_ipc::daemon_version(&endpoint)
                        .await
                        .is_err_and(|e| nothing_listens(&e))
                        && (cfg!(windows) || !endpoint.exists())
                        && !process_running(pid)
                    {
                        return Ok(json!({"running":false,"stopped_pid":pid.to_string()}));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(Error::Message("calved did not stop within 10 s".into()))
            }
            DaemonCommand::Restart => {
                Box::pin(self.daemon(DaemonCommand::Stop)).await?;
                Box::pin(self.daemon(DaemonCommand::Start)).await
            }
            DaemonCommand::Logs { lines } => {
                let text = match std::fs::read_to_string(daemon_log()?) {
                    Ok(text) => text,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(error) => return Err(error.into()),
                };
                let all: Vec<&str> = text.lines().collect();
                Ok(Value::String(
                    all[all.len().saturating_sub(lines)..].join("\n"),
                ))
            }
        }
    }
}
