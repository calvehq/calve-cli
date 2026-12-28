# Recovery

Start here when a command says recovery is needed, or after a crash or disk-full error. `recover inspect` changes nothing, so it is always safe to run.

## 1. Look

```sh
clv recover inspect
```

This reads the Project without a runtime or migration. It reports the product database and store status, identity and continuity, backups, unfinished operations and leftovers. It works even when the Project will not open.

`clv doctor` gives the wider view, and `clv doctor --bundle <dir> --yes` writes a redacted diagnostics bundle into a directory (without `--yes` it lists the files it would write).

## 2. See the plan

```sh
clv recover plan
```

This lists the exact actions. Recovery acts only on state that is provably disposable or restorable, and it never edits OpenAEVC data.

## 3. Apply it

```sh
clv recover apply --yes
```

## Unfinished operations

| Operation | Commands |
|---|---|
| Materialization | `materialize list`, `materialize resume <op>`, `materialize resolve <op> --keep ours\|theirs`, `materialize rollback <op> --yes` |
| Capture | `capture list`, `capture resume <session>`, `capture rollback <session> --yes` |
| Supersede | `supersede list`, `supersede resume <saga>` |
| Extension install | `recover apply`, which finishes or removes it |
| Adopt-copy | `recover apply`, which finishes or restores it |

A conflicted materialization keeps both versions under `.calve/conflicts/<op>/`, and those are never removed automatically.

## Lost product database

```sh
clv recover apply --restore-backup <file> --yes
```

The backup is verified by SHA-256 and an integrity check and checked against this Project's identity and OpenAEVC history, so a damaged backup or one from another Project is refused before the live database is replaced. The current database is kept as `pre-restore`. Calve then reconciles against OpenAEVC, which is still the authority. Product state written after the backup was taken, such as Tasks, is lost. Accepted history is not, because it lives in OpenAEVC.

If no backup exists, `clv recover apply --rebuild-product --yes` creates an empty database and rebuilds what derives from OpenAEVC. Accepted history survives; product records do not.

## Check the store

```sh
clv maintenance check
clv maintenance verify-store
```

These need exclusive access, so the daemon releases its runtime for them.

## Catalog trust

`RecoveryRequired(trust_state)` means Calve no longer trusts the local catalog state. A successful `extension catalog refresh` clears it. If that is not possible, reset it with a root you trust. See [catalog operations](catalog-operations.md).

Reference: [maintenance and recovery](../reference/maintenance-and-recovery.md).
