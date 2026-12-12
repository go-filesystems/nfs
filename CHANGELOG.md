# Changelog

## Unreleased

- Record budget (go-filesystems/nfs#73): a record of up to 8 KiB is not
  charged to `MaxRecordBytes`; once it outgrows that, the whole record (those
  8 KiB included) is charged, one whole fragment at a time, before its buffer
  is made. A record that already holds a part takes the room there is, ahead
  of waiters, and is dropped at once when there is none, so records holding
  parts no longer wait for one another.
- `RecordTimeout` also cuts a slow reply WRITE: a client has that long for
  each 64 KiB of a reply (the whole reply has the idle timeout at the most);
  a negative value disables it.
- Dependency: `github.com/go-filesystems/inflight` v0.7.0 to v0.8.0.
- A panic recovered from a driver's error (in the status mapping and the
  same-filesystem check) is now logged to the error log with its value and
  stack, at most once per second per site (the ones between are counted and
  reported with the next line), through a process-wide logger: the one given
  to the last `Server.SetErrorLog` of the process, or the `log` package's
  standard logger (go-filesystems/nfs#72).
- Duplicate request cache (go-filesystems/nfs#56): a retransmitted SETATTR,
  WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME or LINK is
  answered the first answer and does not run again, also over a new
  connection and while the first copy still runs. Bounded in entries, bytes
  and entries per client address. New API: `rpc.Program.Cached`,
  `rpc.Server.ReplyCache`, `rpc.ReplyCache`, `rpc.NewReplyCache`,
  `rpc.ReplyCacheLimits`, `rpc.ReplyCacheStats`, `xdr.Decoder.Rest`.
- The write verifier changes after a failed WriteAt, Sync, Close, volume Sync
  or COMMIT (go-filesystems/nfs#57), so a client resends UNSTABLE data the
  server may have lost.
- The chaos harness has no known failure left; its strict lane is required.

## v0.19.0

- Added `HandleState`, `NewHandleState` and `Server.SetHandleState`: successive
  Servers of a process share the key, the salt, the sequence counter and the
  per-path generations of every export, so a handle below an export root
  survives the replacement of a Server, with the history of every change the
  old one made. An export id published over a different filesystem value than
  the state last saw for it answers STALE below its root.
- The state is safe across a RENAME on any driver: a renamed object keeps its
  handle on the Server that renamed it and answers STALE (never another
  object) on the next one; the state also carries the filesystem lock, so two
  Servers never interleave a filesystem operation and its table update.
  Each export binding carries a token. A Server whose binding is no longer
  current, because another Server published the export id over a different
  filesystem value (even one that never serves) or because `HandleState.Prune`
  dropped the export, answers `STALE` to every handle it decodes, the export
  root included, and records nothing: its clients look everything up again
  (and fail until it is replaced). It never falls back to a fixed generation.
  `HandleState.Prune` releases the entries of exports the given Server does
  not publish; a live Server of another export set is then STALE too.
- A RENAME on a driver whose `Identifier` answers `ErrUnsupported` now keeps
  the moved object's handle valid on the Server that renamed it.
- Documentation: the `SetHandleKey` comment and the package documentation
  agreed neither with each other nor with the code; they now say that the key
  alone keeps the export roots and the handles of `Identifier` drivers.

### Known regression, v0.17.0 to v0.18.2

Since v0.17.0 (nfs#59, which gave each Server a random generation salt), a
Server given the same key with `SetHandleKey` honours only the handles of the
export roots and of drivers implementing `Identifier`; every other handle
answers `NFS3ERR_STALE` on the next Server, although the documentation promised
more. It fails closed (STALE, the client looks the name up again): a cost in
availability, not in confidentiality or integrity, and no advisory is
warranted. Programs that replace their Server in one process (go-fileshare on
an administration change) fix it with `SetHandleState`; a process restart still
keeps only the roots and the `Identifier` drivers.
