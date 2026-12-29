# Relocation and copies

## Moved a Project

Move the directory, then tell Calve. The old path must no longer exist.

```sh
mv ~/work/hello ~/projects/hello
clv project relocate <project-id> ~/projects/hello
```

Identity is unchanged, and so is all history.

## Copied a Project

A copy has the same identity as the original, and the identity's authority stays bound to the original directory. The copy can be read, and every write is refused until you make it a Project of its own. This holds whether or not either one is registered:

```sh
clv project adopt-copy /path/to/copy --name "Hello copy"
```

The copy gets a new ProjectId and Namespace. Accepted objects are transferred through OpenAEVC's object exchange and verified. They are inert history: they verify, and they appear in no Baseline list of the new Project.

An execution that was active in the copied state is not continued in the new Project. If the process is interrupted, `clv recover apply --yes` finishes or restores it.

## Another machine

Keys never travel with the directory. A copy on another machine holds no authority there, so nothing writes to it. To carry a Project's identity across, export its authority and import it. Anyone holding that file can act as the Project.

```sh
clv project authority-export <project> authority.json --yes      # on this machine
clv project authority-import /path/to/copy authority.json        # on the other
```

The import checks the whole file against the Project's store before it writes anything. The keys must be the Project's own, and each identity's key must be the one its principal was registered with. A file that is damaged, belongs to another Project or does not match is refused with the reason and `nothing was imported`. Nothing is written, so you can import the genuine file straight away. The import never replaces an authority this machine already holds. It answers `ALREADY_EXISTS` and leaves that authority unchanged.

**An authority imported by Calve 0.1.0 can be invalid.** That version accepted an empty or unreadable key text. If it did, the Project refuses to open with `INVALID_CONFIGURATION`, and a new import answers `ALREADY_EXISTS`. Calve does not repair or remove it. Do the following only on a machine that got the authority through `authority-import`. If the Project was created on this machine, its authority directory may hold the only copy of its keys. Restore that from a backup instead.

1. Stop the daemon with `clv daemon stop`.
2. Move `<data dir>/calve/authority/<project-id>/` out of the data directory. Keep it until the Project opens again.
3. Import the genuine file with `clv project authority-import`.

**What this does not do:** nothing coordinates between machines. If you import an authority and keep using the original, there are two writers with one identity, and Calve on each machine cannot know about the other.

## Something looks wrong

```sh
clv project health <project-id-or-path>
```

The result is one of `healthy`, `missing_path`, `relocation_needed`, `duplicate_copy`, `identity_conflict`, `name_out_of_sync`, `unregistered` or `invalid_project`, with an explanation of the condition.

Pass the path you are looking at, so Calve can tell it apart from the registered path. An unregistered Project is fixed with `clv project register <path>`.
