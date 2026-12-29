# IPC

The CLI and console talk to `calved` over a local, private channel. Nothing listens on a network.

| Platform | Transport | Access control |
|---|---|---|
| Unix | Socket `daemon.sock` under `$XDG_RUNTIME_DIR/calve/<digest>/`, or in the data directory, or under `/tmp/calve-<uid>/<digest>/daemon/` when that path is too long for a socket | Directory `0700`, socket `0600`, peer UID checked |
| Windows | Named pipe `\\.\pipe\calve-<hash>` | Explicit user-only DACL, first-instance flag, remote clients rejected, impersonation SID check, client checks of the server's SID and image path |

**Version.** The handshake carries `api_version`, currently **1**. A client refuses a daemon with a different API or product version (`DAEMON_INCOMPATIBLE`) and sends it no request. Since Calve 0.1.1, `clv daemon status` reports such a daemon as running with its version, and `clv daemon stop` and `clv daemon restart` stop it with the shutdown frame and replace it. Calve 0.1.0 clients cannot stop a daemon of another version; stop a newer daemon with its own `clv` before going back to 0.1.0.

**Frames.** Length-prefixed JSON, at most 8 MiB. Payloads are the `Request` and `Response` types in `calve-api`, with `payload_version` 1.

**Idempotence.** Each request has a UUID. The daemon remembers the last 1,024 responses. A replayed id with the same body returns the original response, and one still in progress returns a retryable error.

**Shutdown** is a frame, not a signal, and it passes the same peer checks as a request.

Same-user processes are trusted on this channel, as with ssh-agent. See the [threat model](../security/threat-model.md).

The wire is an internal interface between matching binaries. For scripting, use the [JSON API](json-api.md).
