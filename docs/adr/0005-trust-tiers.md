# ADR 0005: Trust tiers T1/T2/T3

Status: Accepted; T2 limitation user-approved (2026-10-13); M2 implemented.

## Context
Three kinds of extension code run on a user's machine: CIC wasm (planning), native OpenAEVC-contract binaries spawned by the frozen OpenAEVC runtime (F4: it spawns `rec.program` directly, clears env except PATH, re-hashes the artifact per spawn), and workers/checks.

## Decision
- **T1** `cic.wasm` in the supervised sandbox: isolation by construction (no imports) plus memory, fuel and hard wall-clock limits.
- **T2** native OpenAEVC binaries: **elevated trust, not OS-confined.** Enforced only: TUF-verified package, per-spawn re-hash, cleared env, capability ceilings and grants for host-mediated calls. Installing or enabling T2 requires an explicit, recorded acknowledgment ("runs as native code with your user permissions").
- **T3** workers/checks: runner limits and process containment (ADR 0017); Linux additionally self-applies Landlock through `clv __exec-confined`.
- Logical purity, observed determinism and enforced isolation are reported separately (docs, `clv extension show`, console).

## Consequences
- A versioned launcher-hook proposal (`docs/proposals/openaevc-spawn-policy.md`) is kept for a future OpenAEVC release; Calve does not patch OpenAEVC.

## Tests / evidence
Residual tests: `fixture_t2_escape` writes outside its directory and the write **succeeds** (asserted residual); a T1 module with an import is rejected (FG4); T3 Linux write outside scratch → EACCES (FG12 Landlock); macOS/Windows T3 writes succeed (PENDING native).

## Residuals
**User-approved limitation:** T2 native extensions are not OS-confined. Self-applied Landlock in first-party T2 binaries is author self-restriction, not host enforcement.

## M2 production implementation (2026-10-15)
- T2 acknowledgment: `extension install|enable|update --acknowledge-native`, recorded per Project as the grant marker `calve:t2-acknowledged` on that artifact digest.
- T3 check plans produced by a T1 module run with the user's permissions, so they need a recorded per-artifact approval of the exact plan digest (`pack check --approve-plan <digest>`), may name only a bare program resolved on absolute PATH entries, and run on a candidate copy made without following symlinks (security-review fixes 66c3d8b, abaeae0 and the digest-bound approval).

## M2 closeout (2026-10-15): what a check-plan approval covers
The approval digest covers the whole plan (every field), the package that produced it (id, version, target, every file digest) and the executable the program resolves to on this machine (canonical path and sha256). Replacing the executable, or a `PATH` change that resolves the name elsewhere, needs a new approval; the identity is re-resolved and re-hashed immediately before each spawn (`CHECK_PLAN_CHANGED` otherwise). Residual: a replacement between that hash and the exec is not detected (no exec-by-handle); approved plans still run with the user's permissions, unconfined, until M5 (T3 confinement). Test: `domains::check_plan_approval_is_bound_to_the_resolved_executable`.

## Correction (0.1.1 documentation review)
There is no `clv extension show`, and Calve does not report logical purity, observed determinism and enforced isolation as separate properties. Enabling an extension reports its tier (`trust_tier`, for example `T2 native (not confined)`), and [trust tiers](../security/trust-tiers.md) explains what each tier confines; `clv extension info` shows the enabled extension and its manifest.
