//! `qualify-package`: native qualification of this host's release archive, beyond the clean
//! install of `verify-release --smoke`. It runs only archives listed in `SHA256SUMS` whose
//! digest matches, with fresh machine directories:
//!
//! - the bundled SQLite engine of both executables (SEC-13: the exact version string, no shared
//!   SQLite library, the SBOM's `libsqlite3-sys`/`rusqlite`/`openaevc` versions);
//! - version reporting (Calve version, OpenAEVC tag and revision);
//! - the upgrade from the previous release's archive for the same target, following the install
//!   guide: real state made by the old release with its daemon running, the binaries replaced,
//!   mixed versions refused without a change, the old daemon stopped, then every observation
//!   unchanged on the direct and daemon routes, the store verified and the working file intact;
//! - the published first-party extensions on this target: the native-acknowledgement gate,
//!   install of the native build for this exact architecture, discovery, invocation, results,
//!   a refused promotion propagating, and removal rules.
//!
//! On Windows a running executable cannot be replaced, so `calved` is replaced after the new
//! client has stopped the previous daemon; `clv` is replaced first on every OS.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::release;

type DynResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The SQLite release `libsqlite3-sys` 0.40.0 bundles (checked against the SBOM below, so a
/// dependency change makes this check fail until it is updated deliberately).
const SQLITE_VERSION: &str = "3.54.1";
/// `SQLITE_SOURCE_ID` of that amalgamation (`libsqlite3-sys` 0.40.0 `sqlite3/sqlite3.h`): it
/// names the exact source, wherever the linker puts the string.
const SQLITE_SOURCE_ID: &str =
    "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76";
const LIBSQLITE3_SYS: &str = "0.40.0";
const RUSQLITE: &str = "0.43.0";
const FIRST_PARTY: &str = "https://calvehq.github.io/calve-extensions/";

pub struct Inputs<'a> {
    pub dist: &'a Path,
    pub previous: &'a Path,
    pub catalog_root: &'a Path,
    pub catalog_root_digest: &'a str,
}

pub fn run(inputs: &Inputs, report: Option<&Path>) -> DynResult {
    let triple = crate::host_triple();
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let work = crate::tempfile_dir()?;
    let new = unpack_host(inputs.dist, &triple, &work.join("new"))?;
    let old = unpack_host(inputs.previous, &triple, &work.join("old"))?;
    let mut out = json!({ "target": triple });
    out["sqlite"] = sqlite(inputs.dist, &new, &triple, exe)?;
    let m = Machine::new(&work)?;
    out["upgrade"] = upgrade(&m, &old, &new, exe)?;
    out["first_party"] = first_party(&m, &m.bin.join(format!("clv{exe}")), inputs)?;
    let text = serde_json::to_string_pretty(&out)?;
    println!("{text}");
    if let Some(path) = report {
        fs::write(path, text + "\n")?;
    }
    println!("{triple}: package qualification passed");
    let _ = fs::remove_dir_all(&work);
    Ok(())
}

/// Unpacks this host's archive from `dir`, after checking it against `dir/SHA256SUMS`.
fn unpack_host(dir: &Path, triple: &str, into: &Path) -> DynResult<PathBuf> {
    let sums = release::parse_sums(&fs::read_to_string(dir.join("SHA256SUMS"))?)?;
    let suffix = format!("-{triple}.tar.gz");
    let (name, digest) = sums
        .iter()
        .find(|(f, _)| f.ends_with(&suffix))
        .ok_or_else(|| {
            format!(
                "{}: SHA256SUMS lists no archive for {triple}",
                dir.display()
            )
        })?;
    let got = release::sha256_hex(&fs::read(dir.join(name))?);
    if got != *digest {
        return Err(format!("{name}: sha256 {got} != {digest}").into());
    }
    fs::create_dir_all(into)?;
    release::unpack(&dir.join(name), into)?;
    Ok(fs::read_dir(into)?.next().ok_or("empty archive")??.path())
}

/// SEC-13 on the shipped executables.
fn sqlite(dist: &Path, unpacked: &Path, triple: &str, exe: &str) -> DynResult<Value> {
    // The C strings `sqlite3_version` (NUL-terminated; the byte before it depends on the
    // linker's layout, so it is not checked) and the amalgamation's source id.
    let version = format!("{SQLITE_VERSION}\0");
    let mut checked = vec![];
    for name in ["clv", "calved"] {
        let bytes = fs::read(unpacked.join(format!("{name}{exe}")))?;
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        if !has(version.as_bytes()) || !has(SQLITE_SOURCE_ID.as_bytes()) {
            return Err(
                format!("{name}{exe} lacks the SQLite {SQLITE_VERSION} version string").into(),
            );
        }
        // ELF and Mach-O keep their symbol tables; a PE executable has none to read.
        if !triple.contains("windows") && !has(b"sqlite3_libversion_number") {
            return Err(format!("{name}{exe} defines no sqlite3_libversion_number").into());
        }
        let lower = bytes.to_ascii_lowercase();
        for shared in [
            "libsqlite3.so",
            "libsqlite3.dylib",
            "libsqlite3.0.dylib",
            "sqlite3.dll",
        ] {
            if lower.windows(shared.len()).any(|w| w == shared.as_bytes()) {
                return Err(format!("{name}{exe} references the shared library {shared}").into());
            }
        }
        checked.push(format!("{name}{exe}"));
    }
    let sbom_name = fs::read_dir(dist)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.ends_with(&format!("-{triple}.cdx.json")))
        .ok_or("no SBOM for this target")?;
    let sbom: Value = serde_json::from_slice(&fs::read(dist.join(&sbom_name))?)?;
    let versions = |crate_name: &str| -> Vec<String> {
        sbom["components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["name"] == crate_name)
            .filter_map(|c| c["version"].as_str().map(str::to_owned))
            .collect()
    };
    for (name, want) in [
        ("libsqlite3-sys", LIBSQLITE3_SYS),
        ("rusqlite", RUSQLITE),
        ("openaevc", calve_app::compatibility::OPENAEVC_CRATE_VERSION),
    ] {
        if versions(name) != [want] {
            return Err(
                format!("{sbom_name}: {name} {:?}, expected {want}", versions(name)).into(),
            );
        }
    }
    Ok(json!({
        "version": SQLITE_VERSION,
        "source_id": SQLITE_SOURCE_ID,
        "executables": checked,
        "shared_library": false,
        "sbom": sbom_name,
    }))
}

/// Fresh machine directories, and the install directory the guide's upgrade replaces in.
struct Machine {
    work: PathBuf,
    bin: PathBuf,
}

impl Machine {
    fn new(work: &Path) -> DynResult<Self> {
        for d in ["home", "data", "config", "tmp", "bin", "projects"] {
            fs::create_dir_all(work.join(d))?;
        }
        Ok(Self {
            work: work.to_path_buf(),
            bin: work.join("bin"),
        })
    }

    fn command(&self, exe: &Path, args: &[&str]) -> std::io::Result<Output> {
        let w = &self.work;
        Command::new(exe)
            .env_clear()
            .env("HOME", w.join("home"))
            .env("USERPROFILE", w.join("home"))
            .env("XDG_DATA_HOME", w.join("data"))
            .env("XDG_CONFIG_HOME", w.join("config"))
            .env("APPDATA", w.join("config"))
            .env("LOCALAPPDATA", w.join("data"))
            .env("TMPDIR", w.join("tmp"))
            .env("TEMP", w.join("tmp"))
            .env("TMP", w.join("tmp"))
            .env(
                "SystemRoot",
                std::env::var_os("SystemRoot").unwrap_or_default(),
            )
            .env("PATH", "/usr/bin:/bin")
            .arg("--json")
            .args(args)
            .output()
    }

    /// Runs and requires success; the command's `data`.
    fn ok(&self, exe: &Path, args: &[&str]) -> DynResult<Value> {
        let out = self.command(exe, args)?;
        if !out.status.success() {
            return Err(format!(
                "{} {args:?}: {}",
                exe.display(),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let v: Value = serde_json::from_slice(&out.stdout)?;
        Ok(v["data"].clone())
    }

    /// Runs and requires a refusal with nothing on stdout; the JSON error.
    /// Runs a command that must be refused with error `code`, and returns the error.
    fn refused(&self, exe: &Path, args: &[&str], code: &str) -> DynResult<Value> {
        let out = self.command(exe, args)?;
        if out.status.success() || !out.stdout.is_empty() {
            return Err(format!(
                "{} {args:?} was not refused: {}",
                exe.display(),
                String::from_utf8_lossy(&out.stdout)
            )
            .into());
        }
        let text = String::from_utf8_lossy(&out.stderr);
        let start = text
            .find('{')
            .ok_or_else(|| format!("no JSON error: {text}"))?;
        let v: Value = serde_json::from_str(&text[start..])?;
        if v["error"]["code"] != code {
            return Err(format!("{args:?} was refused, but not with {code}: {text}").into());
        }
        Ok(v["error"].clone())
    }
}

/// Copies the named executables from `from` into `to` through a temporary name and a rename. A
/// Windows executable that is still running cannot be replaced: wait for its process to exit.
fn install(from: &Path, to: &Path, names: &[&str], exe: &str) -> DynResult {
    for name in names {
        let file = format!("{name}{exe}");
        let staged = to.join(format!(".{file}.new"));
        fs::copy(from.join(&file), &staged)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match fs::rename(&staged, to.join(&file)) {
                Ok(()) => break,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => return Err(format!("replace {file}: {e}").into()),
            }
        }
        if fs::read(from.join(&file))? != fs::read(to.join(&file))? {
            return Err(format!("{file} differs after the replacement").into());
        }
    }
    Ok(())
}

fn upgrade(m: &Machine, old: &Path, new: &Path, exe: &str) -> DynResult<Value> {
    let previous_version = m.ok(&old.join(format!("clv{exe}")), &["version"])?;
    install(old, &m.bin, &["clv", "calved"], exe)?;
    let clv = m.bin.join(format!("clv{exe}"));
    let old_clv = old.join(format!("clv{exe}"));
    let alpha = m.work.join("projects").join("alpha");
    let beta = m.work.join("projects").join("beta");
    let a = alpha.to_str().ok_or("path")?;

    // The previous release makes real state, then its daemon runs.
    let alpha_id = m.ok(&clv, &["init", a, "--name", "alpha"])?["project_id"].clone();
    let beta_id = m.ok(
        &clv,
        &["init", beta.to_str().ok_or("path")?, "--name", "beta"],
    )?["project_id"]
        .clone();
    m.ok(&clv, &["workspace", "create", "team"])?;
    for id in [&alpha_id, &beta_id] {
        m.ok(
            &clv,
            &["workspace", "add-project", "team", id.as_str().ok_or("id")?],
        )?;
    }
    let p = |args: &[&str]| -> Vec<String> {
        ["--project", a]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect()
    };
    let call = |exe: &Path, args: Vec<String>| -> DynResult<Value> {
        m.ok(exe, &args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let intent = call(&clv, p(&["intent", "create", "Upgrade Intent"]))?["id"]
        .as_str()
        .ok_or("intent id")?
        .to_owned();
    let task = call(&clv, p(&["task", "create", &intent, "Upgrade Task"]))?["id"]
        .as_str()
        .ok_or("task id")?
        .to_owned();
    call(&clv, p(&["task", "start", &task]))?;
    let working = alpha.join("local.txt");
    fs::write(&working, b"synthetic working file\n")?;
    let created = call(
        &clv,
        p(&[
            "pack",
            "create",
            "accepted",
            "--intent",
            &intent,
            "--require-review",
        ]),
    )?;
    let pack = created["id"].as_str().ok_or("pack id")?.to_owned();
    let generation = created["generation"].to_string();
    call(
        &clv,
        p(&["pack", "seal", &pack, "--generation", &generation]),
    )?;
    call(
        &clv,
        p(&[
            "pack",
            "approve",
            &pack,
            "--generation",
            &generation,
            "--reason",
            "Upgrade review",
        ]),
    )?;
    call(
        &clv,
        p(&["pack", "qualify", &pack, "--generation", &generation]),
    )?;
    let generation = call(&clv, p(&["pack", "show", &pack]))?["generation"].to_string();
    let digest = call(
        &clv,
        p(&["pack", "promote", &pack, "--generation", &generation]),
    )?["promoted_digest"]
        .as_str()
        .ok_or("promoted digest")?
        .to_owned();
    let b0 = call(&clv, p(&["baseline", "create", "B0", &digest]))?["id"]
        .as_str()
        .ok_or("baseline id")?
        .to_owned();
    call(&clv, p(&["pack", "create", "draft", "--intent", &intent]))?;
    m.ok(&clv, &["daemon", "start"])?;
    let status = m.ok(&clv, &["daemon", "status"])?;
    if status["running"] != true || status["version"]["calve"] != previous_version["calve"] {
        return Err(format!("previous daemon status: {status}").into());
    }
    let snapshot = |exe: &Path, route: &str| -> DynResult<Vec<(String, Value)>> {
        let mut v = vec![];
        let mut add = |name: &str, args: Vec<String>| -> DynResult {
            let mut full = vec![route.to_owned()];
            full.extend(args);
            v.push((name.to_owned(), call(exe, full)?));
            Ok(())
        };
        add(
            "workspace",
            vec!["workspace".into(), "show".into(), "team".into()],
        )?;
        add("intent", p(&["intent", "show", &intent]))?;
        add("task", p(&["task", "show", &task]))?;
        add("pack", p(&["pack", "show", &pack]))?;
        add("packs", p(&["pack", "list"]))?;
        add("baseline", p(&["baseline", "validate", &b0]))?;
        add("principals", p(&["authority", "principals"]))?;
        Ok(v)
    };
    let before = snapshot(&clv, "--no-daemon-start")?;
    let working_digest = release::sha256_hex(&fs::read(&working)?);

    // The new client beside the previous daemon, still running: refused on its version before
    // any change (the state comparisons below include the pack list). Unix replaces the daemon
    // executable while it runs, the guide's warning case; Windows cannot replace a running image,
    // so `calved` is replaced once the new client has stopped the previous daemon.
    install(new, &m.bin, &["clv"], exe)?;
    if !cfg!(windows) {
        install(new, &m.bin, &["calved"], exe)?;
    }
    let mixed_args: Vec<String> = ["--no-daemon-start".to_owned()]
        .into_iter()
        .chain(p(&["pack", "create", "mixed request"]))
        .collect();
    let mixed_args: Vec<&str> = mixed_args.iter().map(String::as_str).collect();
    let mixed = m.refused(&clv, &mixed_args, "DAEMON_INCOMPATIBLE")?;
    let want = format!(
        "the daemon is Calve {}",
        previous_version["calve"].as_str().unwrap_or("")
    );
    if !mixed["message"].as_str().is_some_and(|t| t.contains(&want)) {
        return Err(format!("mixed request: {mixed}").into());
    }
    m.ok(&clv, &["daemon", "stop"])?;
    if cfg!(windows) {
        install(new, &m.bin, &["calved"], exe)?;
    }
    if m.ok(&clv, &["daemon", "status"])?["running"] != false {
        return Err("the previous daemon still runs".into());
    }

    // The guide's checks after the replacement.
    let version = m.ok(&clv, &["version"])?;
    if version["calve"] != env!("CARGO_PKG_VERSION")
        || version["openaevc_tag"] != calve_app::compatibility::OPENAEVC_TAG
        || version["openaevc_revision"] != calve_app::compatibility::OPENAEVC_REVISION
    {
        return Err(format!("version: {version}").into());
    }
    call(&clv, {
        let mut v = vec!["--direct".to_owned()];
        v.extend(p(&["doctor"]));
        v
    })?;
    let compare = |after: &[(String, Value)], route: &str| -> DynResult<Vec<String>> {
        let mut same = vec![];
        for ((name, b), (_, a)) in before.iter().zip(after) {
            if a != b {
                return Err(
                    format!("{name} differs after the upgrade ({route}):\n{b}\n{a}").into(),
                );
            }
            same.push(name.clone());
        }
        Ok(same)
    };
    let direct = compare(&snapshot(&clv, "--direct")?, "direct")?;
    let verified = call(&clv, {
        let mut v = vec!["--direct".to_owned()];
        v.extend(p(&["maintenance", "verify-store"]));
        v
    })?;
    if verified["ok"] != true {
        return Err(format!("verify-store: {verified}").into());
    }
    call(&clv, {
        let mut v = vec!["--direct".to_owned()];
        v.extend(p(&["recover", "inspect"]));
        v
    })?;
    if release::sha256_hex(&fs::read(&working)?) != working_digest {
        return Err("the working file changed".into());
    }
    m.ok(&clv, &["daemon", "start"])?;
    let status = m.ok(&clv, &["daemon", "status"])?;
    if status["running"] != true || status["version"]["calve"] != env!("CARGO_PKG_VERSION") {
        return Err(format!("new daemon status: {status}").into());
    }
    let via_daemon = compare(&snapshot(&clv, "--no-daemon-start")?, "daemon")?;
    let nd = |args: &[&str]| -> Vec<String> {
        let mut v = vec!["--no-daemon-start".to_owned()];
        v.extend(p(args));
        v
    };
    call(&clv, nd(&["intent", "create", "After upgrade"]))?;
    let intents = call(&clv, nd(&["intent", "list"]))?;
    let old_args = nd(&["intent", "create", "old client"]);
    let old_client = m.refused(
        &old_clv,
        &old_args.iter().map(String::as_str).collect::<Vec<_>>(),
        "DAEMON_INCOMPATIBLE",
    )?;
    if call(&clv, nd(&["intent", "list"]))? != intents {
        return Err("the old client's refused request changed the Intents".into());
    }
    m.ok(&clv, &["daemon", "stop"])?;
    let verified = call(&clv, {
        let mut v = vec!["--direct".to_owned()];
        v.extend(p(&["maintenance", "verify-store"]));
        v
    })?;
    if verified["ok"] != true {
        return Err(format!("final verify-store: {verified}").into());
    }
    Ok(json!({
        "previous": previous_version,
        "current": version,
        "mixed_request_refused": mixed["code"],
        "mixed_request_message": mixed["message"],
        "unchanged_direct": direct,
        "unchanged_daemon": via_daemon,
        "old_client_refused": old_client["code"],
        "old_client_message": old_client["message"],
        "verify_store": verified,
    }))
}

/// The architecture an executable was built for, from its header.
fn architecture(bytes: &[u8]) -> Option<&'static str> {
    let u16le = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32le = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if bytes.starts_with(b"\x7fELF") {
        return match u16le(18)? {
            0x3e => Some("x86_64"),
            0xb7 => Some("aarch64"),
            _ => None,
        };
    }
    if bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
        return match u32le(4)? {
            0x0100_0007 => Some("x86_64"),
            0x0100_000c => Some("aarch64"),
            _ => None,
        };
    }
    if bytes.starts_with(b"MZ") {
        let pe = u32le(0x3c)? as usize;
        if bytes.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        return match u16le(pe + 4)? {
            0x8664 => Some("x86_64"),
            0xaa64 => Some("aarch64"),
            _ => None,
        };
    }
    None
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    for e in fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(found) = find(&p, name) {
                return Some(found);
            }
        } else if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
    }
    None
}

fn first_party(m: &Machine, clv: &Path, inputs: &Inputs) -> DynResult<Value> {
    let triple = crate::host_triple();
    let arch = triple.split('-').next().unwrap_or_default();
    let exe = if cfg!(windows) { ".exe" } else { "" };
    let root = inputs.catalog_root.to_str().ok_or("path")?;
    m.ok(
        clv,
        &[
            "extension",
            "catalog",
            "add",
            "first-party",
            FIRST_PARTY,
            "--root",
            root,
            "--root-digest",
            inputs.catalog_root_digest,
        ],
    )?;
    // Native code never runs without the acknowledgement.
    let gate = m.refused(
        clv,
        &[
            "extension",
            "install",
            "org.calve.general",
            "--catalog",
            "first-party",
        ],
        "T2_ACKNOWLEDGMENT_REQUIRED",
    )?;
    let none = m.ok(clv, &["extension", "list", "--installed"])?;
    if none.as_array().is_some_and(|a| !a.is_empty()) {
        return Err(format!("installed without the acknowledgement: {none}").into());
    }
    let mut natives = serde_json::Map::new();
    for (id, binary) in [
        ("org.calve.software", "calve_ext_software"),
        ("org.calve.general", "calve_ext_general"),
    ] {
        let installed = m.ok(
            clv,
            &[
                "extension",
                "install",
                id,
                "--catalog",
                "first-party",
                "--acknowledge-native",
            ],
        )?;
        let entry = installed["entrypoint"].as_str().ok_or("entrypoint")?;
        // Under the machine's data directory, wherever the OS puts it (XDG, Application
        // Support or LocalAppData); the unpacked Calve archives hold no extension binaries.
        let file = find(&m.work, &format!("{binary}{exe}"))
            .ok_or_else(|| format!("{id}: installed native executable not found ({entry})"))?;
        let bytes = fs::read(&file)?;
        let native = installed["digests"]["native"]
            .as_str()
            .ok_or("native digest")?;
        if release::sha256_hex(&bytes) != native {
            return Err(format!("{id}: installed executable differs from its digest").into());
        }
        match architecture(&bytes) {
            Some(a) if a == arch => {}
            other => return Err(format!("{id}: native build is {other:?}, host is {arch}").into()),
        }
        natives.insert(id.into(), json!({ "native": native, "architecture": arch }));
    }

    // Software: invocation through its native verifier, results and a refused promotion.
    let gamma = m.work.join("projects").join("gamma");
    let g = gamma.to_str().ok_or("path")?;
    m.ok(clv, &["init", g, "--name", "gamma"])?;
    let pg = |args: &[&str]| -> Vec<String> {
        ["--direct", "--project", g]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect()
    };
    let call = |args: Vec<String>| m.ok(clv, &args.iter().map(String::as_str).collect::<Vec<_>>());
    call(pg(&[
        "extension",
        "enable",
        "org.calve.software",
        "--acknowledge-native",
    ]))?;
    fs::create_dir_all(gamma.join("src"))?;
    fs::write(
        gamma.join("src").join("main.txt"),
        b"first-party qualification\n",
    )?;
    let pack = call(pg(&[
        "pack",
        "create",
        "software",
        "--require-snapshot-verification",
    ]))?["id"]
        .as_str()
        .ok_or("pack id")?
        .to_owned();
    call(pg(&[
        "pack",
        "capture-tree",
        &pack,
        ".",
        "--generation",
        "1",
    ]))?;
    let generation = call(pg(&["pack", "show", &pack]))?["generation"].to_string();
    call(pg(&["pack", "seal", &pack, "--generation", &generation]))?;
    let early = pg(&["pack", "promote", &pack, "--generation", &generation]);
    let early = m.refused(
        clv,
        &early.iter().map(String::as_str).collect::<Vec<_>>(),
        "OPENAEVC_OPERATION_REJECTED",
    )?;
    let verified = call(pg(&["pack", "verify", &pack, "--generation", &generation]))?;
    if verified["status"] != "PASS"
        || verified["verifier"] != "org.calve.software.snapshot.verify"
        || verified["extension"]["id"] != "org.calve.software"
    {
        return Err(format!("software verification: {verified}").into());
    }
    call(pg(&["pack", "qualify", &pack, "--generation", &generation]))?;
    let promoted = call(pg(&["pack", "promote", &pack, "--generation", &generation]))?;
    let baseline = call(pg(&[
        "baseline",
        "create",
        "B1",
        promoted["promoted_digest"].as_str().ok_or("digest")?,
    ]))?;
    call(pg(&[
        "baseline",
        "validate",
        baseline["id"].as_str().ok_or("id")?,
    ]))?;
    let health = call(pg(&["extension", "health"]))?;

    // General: resource effects through its extension.
    let delta = m.work.join("projects").join("delta");
    let d = delta.to_str().ok_or("path")?;
    m.ok(clv, &["init", d, "--name", "delta"])?;
    let pd = |args: &[&str]| -> Vec<String> {
        ["--direct", "--project", d]
            .iter()
            .chain(args)
            .map(|s| s.to_string())
            .collect()
    };
    call(pd(&[
        "extension",
        "enable",
        "org.calve.general",
        "--acknowledge-native",
    ]))?;
    let gp = call(pd(&["pack", "create", "general"]))?["id"]
        .as_str()
        .ok_or("pack id")?
        .to_owned();
    call(pd(&[
        "resource",
        "set",
        &gp,
        "--generation",
        "1",
        "--set",
        r#"note:launch/summary={"text":"Pilot first."}"#,
    ]))?;
    let gg = call(pd(&["pack", "show", &gp]))?["generation"].to_string();
    call(pd(&["pack", "seal", &gp, "--generation", &gg]))?;
    call(pd(&["pack", "qualify", &gp, "--generation", &gg]))?;
    call(pd(&["pack", "promote", &gp, "--generation", &gg]))?;
    let note = call(pd(&["resource", "show", "note:launch/summary"]))?;
    if note["value"]["text"] != "Pilot first." {
        return Err(format!("general note: {note}").into());
    }

    // Lifecycle: an enabled package stays; a disabled one is removed.
    let in_use = m.refused(
        clv,
        &["extension", "uninstall", "org.calve.software", "--yes"],
        "EXTENSION_IN_USE",
    )?;
    call(pd(&["extension", "disable", "org.calve.general"]))?;
    m.ok(
        clv,
        &["extension", "uninstall", "org.calve.general", "--yes"],
    )?;
    let left = m.ok(clv, &["extension", "list", "--installed"])?;
    let ids: Vec<&str> = left
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["id"].as_str())
        .collect();
    if ids != ["org.calve.software"] {
        return Err(format!("installed after removal: {left}").into());
    }
    Ok(json!({
        "acknowledgement_required": gate["code"],
        "native": natives,
        "promotion_before_verification": early["code"],
        "software_verification": verified["status"],
        "health": health,
        "general_note": note["value"],
        "uninstall_in_use": in_use["code"],
        "installed_after_removal": ids,
    }))
}

#[cfg(test)]
mod tests {
    use super::architecture;

    #[test]
    fn architectures_from_headers() {
        let mut elf = b"\x7fELF".to_vec();
        elf.resize(20, 0);
        elf[18] = 0xb7;
        assert_eq!(architecture(&elf), Some("aarch64"));
        elf[18] = 0x3e;
        assert_eq!(architecture(&elf), Some("x86_64"));
        let macho = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
        assert_eq!(architecture(&macho), Some("aarch64"));
        let mut pe = b"MZ".to_vec();
        pe.resize(0x40, 0);
        pe[0x3c] = 0x40;
        pe.extend_from_slice(b"PE\0\0");
        pe.extend_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(architecture(&pe), Some("x86_64"));
        assert_eq!(architecture(b"#!/bin/sh"), None);
    }
}
