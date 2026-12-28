# JSON API v1

`--json` is accepted only by commands that declare it, i.e. the commands with a schema in [`json/v1/`](json/v1/) (`calve_api::json::COMMANDS`); any other command refuses it with exit 2. Human output is the default.

- Success, on stdout: `{"api_version":"1","command":"<command>","data":<value>}`. `data` validates against `json/v1/<command with dots>.json`.
- Error, on stderr: `{"api_version":"1","command":"<command>","error":{"code","message","retryable","detail","exit_code"}}`; the exit status is `exit_code` ([exit codes](exit-codes.md)).

Within v1 only additive optional fields appear. `cargo run -p xtask -- json-schemas` runs the CLI end-to-end suites with `CALVE_JSON_RECORD` set, validates every recorded output against the committed schemas and fails on a non-additive change (a removed required field or a changed type) or on a command without a schema; `--write` adds schemas for new commands and new optional fields. A breaking change ships v2 schemas and `--json-api 1|2`, with the default on the oldest supported version until a documented deprecation.

Inter-process wire types (daemon IPC, unchanged): `Response{api_version: 1, request_id, correlation_id?, outcome}` with `outcome` = `{"status":"ok","value":…}` or `{"status":"error","error":{…}}`. `CALVE_CORRELATION_ID` sets the request's correlation id; a confirmed resend of a destructive command is correlated with the first request.

Commands without a JSON mode: `console`, `daemon serve`, `daemon restart`, `daemon logs` (interactive, lifecycle or plain-text output).

**Typed contracts.** For `status`, `capture list`, `supersede list`, `materialize list|resume|resolve|rollback`, `inbox summary` and `maintenance gc`, the response type in `calve_api::responses` is the contract: Calve builds the output through it, the schema is generated from it with schemars (optional fields, nullability and every enum variant come from the type), and `json-schemas` fails when a committed schema differs from its type or a recorded output does not deserialize into it with no unknown field.

The other schemas are inferred from the recorded outputs, so they are as precise as the tests: a field that every recorded output carried is `required`, and a value never observed as `null` is not nullable. Schemas may also use `const`, `if`/`then`/`else` and `allOf`, which `json-schemas` enforces, to make a field required only in the states that always carry it.

**`recover inspect` (corrected in Calve 0.1.1).** Its schema was inferred from healthy Projects only, so it did not describe every response Calve 0.1.0 already emits; it now does, and the API version stays v1. Consumers must handle, by state:

| Field | States and fields |
|---|---|
| `identity` | object, or `null` when `.calve/project.toml` cannot be read |
| `projection_lag` | always present; `null` before the first projection checkpoint (for example a new Project) or without a product database |
| `writer_lock` | `absent` (no lock file yet); `free` with `last_owner`; `held` with `owner`. An owner record that cannot be read is `null` |
| `product_db` | `missing`; `unreadable` with `error`; `ok` or `corrupt` with `schema`, `supported_schema`, `pending_migration`, `newer_than_supported`, `integrity` and `binding` (`binding` may be `null`) |
| `openaevc` | `in_use` with `note`; `unavailable` with `error`; `ok` or `corrupt` with `integrity_problems`, `events`, `objects`, `journal_head` and `continuity` |
| `openaevc.continuity` | `ok` with `report`; `recovery_required` with `message` and `detail`; `error` with `error` (from 0.1.1 also when this machine's authority cannot be read, where 0.1.0 failed the whole command); `not_checked` |

Only `continuity.state == "ok"` means continuity was verified.
