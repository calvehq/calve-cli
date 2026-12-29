# Changelog

All notable changes to Calve are documented here.

## 0.1.1 (2026-12-29)

### Security

- Pin the OpenAEVC v0.1.2 runtime and SDK. Qualification and promotion enforce the runtime's fact ownership and size rules for stored and new results. The protocol, extension contract and data root schema retain their existing versions.
- Align the bundled SQLite and Ed25519 dependencies with the pinned runtime to address [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html) and [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html). Remove the RUSTSEC-2026-0459 exception from `deny.toml`.
- Move `serde_json` to 1.0.157, the runtime's minimum, which also addresses [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html).
- Move the extension sandbox's WebAssembly runtime `wasmi` from 2.0.0, which is yanked, to 2.0.3. [GHSA-qrr7-2g7f-r9rg](https://github.com/wasmi-labs/wasmi/security/advisories/GHSA-qrr7-2g7f-r9rg) affects only builds with `simd` and without `memory64`; Calve builds with `memory64` and without `simd`, so it was not affected.

### Fixed

- Check a staged product backup against the destination Project's identity and journal before replacing the live database.
- Resolve a relative Project path or file in `clv project` commands against the directory `clv` runs in, also when `calved` runs the command. Before, `calved` resolved it against the directory of the command that started it. `clv project authority-export . <file>` could then write another Project's authority into that Project's directory, and `rename`, `unregister` or `relocate` could change another registered Project.
- `clv project authority-import` checks the authority file before writing anything. Every key must be a valid key, the root key must be the Project creator's registered key, the runtime key must have signed the Project's receipts (when it has any), and each identity must hold its principal's registered key. Otherwise nothing is written, so the genuine file can be imported straight away. An invalid authority imported by Calve 0.1.0 is left in place and still fails closed; the relocation guide describes how to recover from it.
- `clv daemon stop` and `clv daemon restart` stop a daemon of another Calve version, as the `DAEMON_INCOMPATIBLE` message advises, and `clv daemon status` reports it as running. Before, `stop` reported `running: false` while that daemon kept running, and `restart` failed. Requests to such a daemon are still refused.
- `clv daemon stop` and `clv daemon restart` return only after the daemon process has exited. Before, `stop` could return while the exiting daemon still held a Project open, and a command run right after it failed with `STALE_VIEW` ("data root is in use by another runtime process").
- `clv workspace add-project` accepts the registered Project's path, as its other Project arguments do. Before, a path failed with `INTERNAL` ("FOREIGN KEY constraint failed").
- `clv recover inspect` reports continuity as not checked when this machine's Project authority cannot be read, and reports the rest, instead of failing. Opening a Project names the authority file it cannot read.
- Correct the `clv recover inspect --json` schema (`docs/reference/json/v1/recover.inspect.json`). It was inferred from healthy Projects and did not describe every response Calve 0.1.0 already emits: a new Project (`projection_lag: null`, a writer lock with no previous owner), an unreadable `project.toml` (`identity: null`), a missing or unreadable product database, a runtime store in use or unavailable, and non-`ok` continuity without `report`. The schema now requires each field in the states that carry it. The JSON API stays v1; consumers must handle these nullable and state-dependent fields. `json-schemas` enforces the `const`, `if`/`then`/`else` and `allOf` keywords this uses.
- Include the runtime's evidence refusal in failed promotion diagnostics. The console describes promotion preflight as recorded checks.

## 0.1.0 (2026-11-18)

### Added

- **CIC time budgets are separate.** Starting the sandbox and compiling the module have their own
  60 s budget (`CIC_STARTUP_DEADLINE`) and no longer lengthen the guest's first call; the guest keeps
  its 15 s hard deadline per message, and a session ends 600 s after spawn at the latest
  (`CIC_SESSION_DEADLINE`).
- **Tests cannot reach real user state.** Debug builds run under cargo refuse a Calve root outside
  `CALVE_TEST_GUARD` and the temporary directory, and never read the real credential store.
- **Windows installs wait up to 15 s for a file holder.** An access-denied, sharing or
  lock error on the final rename (as a Windows service inspecting the new files causes) is retried with backoff until a 15 s
  deadline, rechecking the staged digests, the destination and the install journal before each
  try; past it the install fails naming the holder and recovery removes the staging.
- **`daemon start` waits up to 30 s** for calved to become ready; a calved that exits is still
  reported at once.
- **The Windows daemon serves at most 64 connections**, like Unix; a connection that says no hello
  within 10 s is closed on both.

- **Runs overlap in a Project.** A run holds the writer lock only to admit itself and record its
  result; a durable claim keeps colliding work apart, and real collisions get `PROJECT_LOCKED`.
- **Live worker output.** `execution logs` returns output as it arrives, with `--after` to continue,
  and the output survives a dead daemon.
- **Worker confinement on Linux.** User and mount namespaces hide `.calve/`, Calve's private
  directories and the daemon socket. A worker that cannot be confined is refused unless its provider
  sets `confinement = "best-effort"`. Each run reports `containment`, and `doctor` measures it.
- **Project authority.** Keys and identities live in the machine data directory, bound to one root.
  A copy is read-only until `project adopt-copy`, and `project authority-export|authority-import`
  carry an identity to another machine. Existing Projects move their keys on first open.
- **`config approve`.** Providers, harnesses and check commands in a Project file count only once
  the host has approved those bytes.
- **Generic resources.** An extension with no integration metadata gets `resource set` from its
  signed manifest.
- Console routes for Intents, Resources, Authority, Providers and Settings.
- `calve.integration/1` reference.
- `recover apply --rebuild-product` for a lost product database with no backup.
- **Acceptance scenarios** A–P run as tests, and `xtask acceptance` reports them with an environment
  fingerprint, keeping deviations apart from passes.
- **`CAPABILITY_DENIED`**: a host call OpenAEVC denies now reports the extension, the capability and
  the grant command.
- Concept, architecture, guide, reference and security documentation.

### Changed

- **The command is `clv`.** The CLI executable is `clv` (`clv init`, `clv status`,
  `clv pack verify`, …); the daemon stays `calved`. Commands, flags, JSON output and exit codes
  are unchanged, and so are `.calve/`, the data and configuration directories, `CALVE_*`
  variables, extension IDs and release archive names (`calve-<version>-<target>`). No `calve`
  executable ships: no version was released under that name. In PowerShell, `clv` is a built-in
  alias for `Clear-Variable`: type `clv.exe` or remove the alias in your profile (install guide).
- **Regular CI runs only for pull requests and pushes to `master`**, no longer for every branch
  push or on a weekly schedule. Tag-triggered releases are unchanged.
- **`pack reopen` refuses a pack with effects** (`REOPEN_UNSAFE`), leaving it unchanged: OpenAEVC
  v0.1.0 could never promote it afterwards. `supersede start` now also works from SEALED and QUALIFIED.

### Fixed

- **The daemon starts under a deep data root.** A socket path is limited to 104 bytes on macOS
  (108 on Linux), so `calved` exited when `daemon.sock` in the data directory was longer (a home
  path over about 56 bytes on macOS). The socket then lives in the owner-only per-user directory
  `/tmp/calve-<uid>/<digest>/daemon/`, beside the supervisor sockets and hidden from confined
  workers like them.
- **`daemon start` works as the first command.** It created the data root with default
  permissions, and calved refused to serve from it where the socket lives there (macOS); it now
  creates it owner-only first.
- **Windows: the data root is owner-only even when something created it first.** A private
  directory that already existed kept the permissions it inherited, so when the logger created the
  data root (through `logs`), `workspace.sqlite3` and `logs\calve.jsonl` were readable by other
  users wherever the parent folder allowed it (the default `%LOCALAPPDATA%` does not). Existing
  directories now get the owner-only DACL too, propagated to what they hold, as `chmod 0700` does
  on Unix; a directory you cannot take ownership of is refused.
- A pack refresh no longer holds a transaction across awaits, which made concurrent writes fail.
- **`execution cancel` works on a running execution.** It needed the Project writer lock, which the
  run holds until it ends, so it always failed with `PROJECT_LOCKED`.
- The `execution start` and `execution wait` JSON schemas no longer require fields that a cancelled
  execution does not have. `execution cancel`, `task link-execution`, `extension catalog reset` and
  `extension switch-publisher` now support `--json`.
- A running execution is no longer disturbed by reads: `maintenance gc --dry-run` leaves its runtime
  open, `maintenance check` reports the store as `in_use`, and `inbox list`, `inbox show` and
  `--preflight` no longer need the writer lock.
- Listing captures and sagas no longer truncates a journal record being written.
- A supersede whose replay attempt dies after applying effects now compensates and keeps the
  original pack. It could finish Done on a replacement that could never be promoted.
- A cancelled worker's output is kept in `.calve/logs/`, and `execution start` reports the
  cancellation instead of failing.
- Relative paths reach a daemon as absolute paths: `doctor --bundle`, `project register`,
  `project relocate`, `project adopt-copy` and catalog `--root`.
- `pack check` scratch copies are private to the user.
- A daemon of another Calve version is refused with `DAEMON_INCOMPATIBLE`.
- A store held by another process reports the retryable `PROJECT_LOCKED`, not `STALE_VIEW`.
- Damaged catalog floors can no longer lower rollback protection silently.
- A secret escaped inside a stdio agent's JSON frame is redacted after decoding, and a check never
  inherits a variable a provider uses as a secret.
- Resource limits that cannot be applied refuse the worker instead of being dropped.
- The console and CLI neutralize more invisible and control characters in untrusted text, and the
  console explains a `PROJECT_LOCKED` refusal.
- On Windows, an install retries when another process briefly holds the new package open.
- Enabling an extension on a slow or busy host no longer fails with `PACKAGE_INVALID`: starting the
  sandbox and compiling a module are not charged to the guest's deadline.
- `activity --pack` no longer scans the event index. Views after an unrelated change no longer list
  receipts.
- `execution start` refuses any pack with effects. An execution would start a new generation and
  make those effects unpromotable.

### Changed

- **Bundled extensions removed.** Calve ships only `calve` and `calved`. Extensions come from signed
  catalogs (`calve extension catalog add …`, `calve extension install …`); the first-party ones live
  in calve-extensions.
- **Catalogs are TUF repositories.** `extension catalog-trust`/`catalog-untrust`/`catalogs` are
  replaced by `extension catalog add|list|refresh|reset|remove`; the root is pinned by SHA-256 and
  verified with delegations, rollback and freeze protection (sigstore-tuf behind Calve's
  `TrustClient`). `extension enable` takes an extension id (no local artifact paths).
- **Native extensions need an explicit acknowledgment.** `--acknowledge-native` on install and per
  Project on enable/update records that the extension runs with the user's permissions and is not
  confined.
- **The Calve Integration Contract (CIC) is introduced.** Ignore decisions, capture decisions,
  diffs, language detection and check plans come from the enabled packages' CIC modules, run in a
  supervised wasm sandbox (`calve __cic-sandbox`). A rename is captured as a delete plus an add with
  a derived relation recorded as an observation (no rename effects are emitted; recorded ones are
  still read).
- **Capture refuses over-limit files** with `FILE_TOO_LARGE` (inline content limit 1 MiB until
  chunked content).
- `ignore list` shows Calve's hard rule and the lines of the package's ignore file; the package's
  built-in defaults are reported by `ignore check`.
- The built-in capture harness is listed as `capture`.
- **Native builds are selected by exact target triple and digest.** A catalog's `package.json`
  lists each native build under its Rust target triple with its sha256, stored at
  `<id>/<version>/<triple>/<file>`; Calve installs only its own triple and requires the catalog,
  index and handshake digests to agree. After registration, the manifest OpenAEVC recorded must
  equal the installed one (`EXTENSION_IDENTITY_MISMATCH` otherwise).
- **Stable error codes and exit statuses** (ADR 0020): every error has a code from a fixed
  table that sets the exit status (2 usage, 3 conflict, 4 not found, 5 permission or confirmation,
  6 incompatible, 7 recovery, 8 unavailable, 9 rejected, 130 cancelled); OpenAEVC errors map onto
  Calve codes and stay available in `detail.openaevc`. `PROJECT_BUSY` is now `PROJECT_LOCKED`.
- **`--json` is a versioned envelope, only for commands that declare it**:
  `{"api_version":"1","command","data"}` on stdout, errors as an envelope on stderr; per-command
  schemas in `docs/reference/json/v1/`. Human output is tables and aligned records.
- **Destructive commands need `--yes`** (asked interactively on a terminal); `workspace delete`
  of a Workspace that still lists Projects also needs `--force`.
- **Worker secrets are redacted** from every output, log, error and bundle (raw and encoded
  forms, per stream); the worker context is recorded in OpenAEVC (names only), and OpenAEVC
  idempotency keys derive from the Calve request id.
- **Check-plan approvals cover the executable.** The approval digest now also covers the package
  and the executable `PATH` resolves the program to (path and sha256), checked again before each
  run; replacing the executable or changing `PATH` asks for approval again (`CHECK_PLAN_CHANGED`
  if it changes mid-run).

- **`capture-tree` asks before recording deletions** of accepted files: `--accept-deletions`
  (`CONFIRMATION_REQUIRED` otherwise), `--preview` shows the plan. One batch holds up to 10 000
  files and 512 MiB (`LIMIT_EXCEEDED`); files over the inline 1 MiB are chunked up to 256 MiB
  when the file domain declares it (`FILE_TOO_LARGE` above).
- **Materialization is journaled** (`calve materialize list|resume|resolve|rollback`): a
  concurrent change stops it as a conflict with both versions kept, never reversed
  automatically. On filesystems without atomic exchange/no-replace (macOS and Windows until M5)
  replacing or deleting files is refused unless `--allow-unsafe-fs`. Discarded local edits are
  kept as the step's verified backup instead of `.calve/cache/discarded/`.
- **`status` is a typed read model**: pack counts by state with their items, the active Baseline
  as `{id, aliases}`, task totals and attention, verification and review blockers, recovery
  items, extension and provider problems.
- **`maintenance gc` reports a plan** per class (owner, count, estimated bytes, reason) and also
  collects Calve's own expired state; conflict artifacts only with `--conflicts`.
- **Seal and promote preflight** (`--preflight`), expected candidate (`--candidate`) and an
  idempotent promotion result with its record and receipt; capture sessions and the supersede
  saga resume after a crash (`calve capture`, `calve supersede`).
- **Baselines are OpenAEVC objects** with labels in their metadata: `baseline create --edge`,
  `baseline derive`, and `compare` with revisions and resource differences.
- **Pack commands at a moved generation fail with `STALE_VIEW`** (they were `PRODUCT_ERROR`).

### Security

- **Known issue: RUSTSEC-2026-0459.** The bundled SQLite (through OpenAEVC v0.1.0's
  `rusqlite 0.37`) can disclose uninitialized memory when opening a crafted database or WAL file.
  Calve reaches it only through files someone else wrote: `project adopt-copy` of a copied
  Project and restoring a backup. Adopt or restore only copies you trust. Calve v0.2.0 is planned
  to fix it ([OpenAEVC compatibility](docs/compatibility/openaevc.md)).
- **Check plans need approval.** A checks package's own plan (from its CIC module) runs with your
  permissions, so `pack check` refuses with `CHECK_PLAN_UNAPPROVED` and prints each plan with its
  digest until you approve it with `--approve-plan <digest>`; the approval covers that exact plan
  of that extension artifact. Configured `[integrations."<id>".checks]` commands need none. A plan
  may only name a program on an absolute `PATH` entry, and candidate files are copied for checks
  without following symlinks.
- **Product database backups carry a SHA-256** checked before any restore; Calve's transient
  entries in the tree (`.calve-init-*`, `.calve-mat-*`, `.calve-trash-*`, `.calve-tmp-*`,
  `.calve-adopt-source-*`) are never scanned or captured.
- **One locator validator.** The contract crate now owns the ADR 0014 locator rules
  (`calve_integration_contract::locator::validate`), shared by the host and extensions.
