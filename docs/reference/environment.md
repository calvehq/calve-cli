# Environment variables

## For users

| Variable | Effect |
|---|---|
| `XDG_CONFIG_HOME` | Linux: base of the config directory (`$HOME/.config` if unset); must be absolute |
| `XDG_DATA_HOME` | Linux: base of the data directory (`$HOME/.local/share` if unset); must be absolute |
| `APPDATA`, `LOCALAPPDATA` | Windows: config and data directories |
| `NO_COLOR` | Turns colour off |
| `LC_ALL`, `LC_CTYPE`, `LANG` | Decide whether the console uses Unicode |
| `XDG_RUNTIME_DIR` | Runtime base used for private files |
| `CALVE_DISCOVERY_CEILING` | Directories where Project discovery stops (absolute paths, `PATH`-style) |
| `CALVE_CORRELATION_ID` | Correlation id for the request, to tie related requests together |
| `CALVE_EXECUTION_LEASE_MS` | Execution lease, 5 s to 1 h; default two minutes |
| `CALVE_KEYRING_COMMAND` | Program run as `<command> <name>` to resolve `keyring:` secrets |
| `CALVE_WORKER_CONFINEMENT` | `required` or `best-effort`: default for workers on this host |
| `SOURCE_DATE_EPOCH` | Timestamp used by `xtask dist` |

## Set by Calve for workers

`CALVE_PROJECT_ROOT`, `CALVE_PACK`, `CALVE_GENERATION`, `CALVE_EXECUTION`, `CALVE_HARNESS`, `CALVE_TASK`. A worker's environment is otherwise empty except for the provider's allowlist and resolved secrets.

## Internal

These exist for the build and tests. They are not a supported interface. `CALVE_HOST_TARGET` is set at build time. `CALVE_JSON_RECORD` records JSON output for schema checks. `CALVE_SANDBOX_PROGRAM` is used by internal process launch.

Test hooks act only in debug builds, and release builds ignore them: `CALVE_FAULT`, `CALVE_FS_PRIMITIVES`, `CALVE_REPLAY_WINDOW_MS`, `CALVE_JOB_PARENT`, `CALVE_KEEP_SPAWN_RECORDS`, `CALVE_HELPER_DELAY_MS`, `CALVE_SUPERVISE_NO_ACK`, `CALVE_TEST_*`, and the runtime protocol override `CALVE_TEST_RUNTIME_PROTOCOL`.
