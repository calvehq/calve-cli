# OpenAEVC compatibility

Calve 0.1.1 builds against the **OpenAEVC `v0.1.2` release**. ADR 0003 describes the existing source-pin policy.

| | |
|---|---|
| Source | `https://github.com/calvehq/openaevc.git` (public HTTPS; no SSH key needed) |
| Tag | `v0.1.2` (tag object `68dfa8ac095c5c5dccb4df9646223911cc521c7f`) |
| Commit | `a71d35d3ae39786ae99f57d7c51fcb0fade27acc` |
| Packages | `openaevc` (feature-gated modules) and `openaevc-sdk` (git-only, `publish = false`), both from the same tag |
| Protocol, extension contract and conformance suite | `0.1.0` |
| OpenAEVC data root schema | `1` |

Both packages are declared with `default-features = false`. Only `calve-app` enables `openaevc/runtime` (the SDK adds `transport`); every other crate compiles the protocol, crypto, core and extension-contract modules only. Mixing a crates.io `openaevc` with the git SDK would produce two incompatible packages and is rejected by `xtask check-architecture`, which also asserts that `Cargo.lock` resolves both packages to exactly the tag and commit above and that this matches the compiled-in `OPENAEVC_TAG`/`OPENAEVC_REVISION`.

`clv version` shows the build pin (`openaevc_tag`, `openaevc_revision`, `openaevc_crate_version`, protocol). `clv doctor` shows the pin and the protocol and extension-contract versions negotiated with the running OpenAEVC runtime; Calve stops before Project mutations if either range has no overlap. Calve uses the SDK's signed request envelopes and the runtime admission path and never reads or writes OpenAEVC tables.

Qualification and promotion check the ownership and size of current extension facts, including historical results for the sealed candidate. A stored qualification is a record of the earlier decision. Promotion preflight (`pack promote --preflight`) shows recorded checks and does not run a fresh qualification, so it can report `ready: true` for a pack whose stored results OpenAEVC now refuses; promotion itself then refuses with `EVIDENCE_INVALID`. When OpenAEVC refuses a historical result with `EVIDENCE_INVALID`, recovery depends on the policy that needs it:

| Case | Recovery |
|---|---|
| The pack's own policy can be met by a new result | Run `clv pack verify` or `clv pack evaluate` again with an extension version that produces admissible facts, then `clv pack qualify` the sealed generation before promoting. The refused result stays in history. |
| The pack's own policy can no longer be met, for example because its verifier never produces an admissible result | Create a new pack with `clv pack create` and the requirements you now need, then capture and seal the change again. `clv supersede` keeps the original pack's policies, so it does not help here. |
| A mandatory Namespace policy, registered directly through OpenAEVC rather than by Calve, requires an inadmissible fact | Qualification in that Namespace stays blocked. OpenAEVC v0.1.2 has no supported way to remove or replace a mandatory Namespace policy, and every new pack in the Namespace is bound by it, so a new pack does not help. Calve registers only per-pack policies and never creates this state. |

Calve 0.1.0 used OpenAEVC v0.1.0 and bundled SQLite older than 3.54. Check [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html) before opening databases from a less trusted source. The Calve 0.1.1 locked graph uses `rusqlite 0.43.0` with bundled SQLite 3.54.1.

## Known limits

| Limit | Effect in Calve |
|---|---|
| A pack's effects survive a reopen, and only effects of the current generation can be promoted | A reopened pack with effects cannot be promoted; `supersede start` continues the work in a new pack (Scenario C). |
| Any execution advances the pack's generation | Calve refuses to start an execution on a pack with effects. Run harnesses in a separate pack, or use `pack check` on the sealed candidate. |
| No query from a request id to its receipt | The receipt projection lists receipt digests when a receipt is missing. It costs seconds on the first build at 10,000 packs. |
| No plan or dry run for `collect_garbage` | `maintenance gc --dry-run` runs the real collector on a disposable view of the store. While the store is in use it reports no count. |
| `network.connect` is not a supported host capability | Extensions cannot be granted network access through the host. |
| Objects imported by adopt-copy are inert history | They verify, and appear in no Baseline list. |
| Writes to one Project are serialized | A concurrent writer gets the retryable `PROJECT_LOCKED`. |
