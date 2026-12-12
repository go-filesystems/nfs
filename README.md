<p align="center"><img src="https://raw.githubusercontent.com/go-filesystems/brand/main/social/go-filesystems.png" alt="go-filesystems/nfs" width="720"></p>

# nfs

[![Go Reference](https://pkg.go.dev/badge/github.com/go-filesystems/nfs.svg)](https://pkg.go.dev/github.com/go-filesystems/nfs)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
[![CI](https://github.com/go-filesystems/nfs/actions/workflows/ci.yml/badge.svg)](https://github.com/go-filesystems/nfs/actions/workflows/ci.yml)

Pure-Go (CGO=0) **NFSv3 server** that exports any
[`go-filesystems/interface`](https://github.com/go-filesystems/interface)
`Filesystem` — so every driver in the family becomes something you can
`mount` and browse with ordinary tools, on **macOS, Linux and Windows**, from
one portable binary.

No kernel extension. No FSKit entitlement. No cgo. No root on the server side.

## Why NFS and not FUSE or FSKit

This is the whole design decision, so it is worth stating plainly.

Mounting an arbitrary filesystem *natively* on macOS means **FSKit**: an app
extension carrying the `com.apple.developer.fskit.fsmodule` entitlement, which
requires a provisioning profile issued by Apple. That is a distribution wall,
not a programming problem — no amount of correct code gets past it, and the
result would only ever mount on macOS anyway. **FUSE** means a kernel
extension (or macFUSE's system extension), which is a second wall plus a
per-OS C ABI.

NFS is already in every one of those kernels **as a client**. macOS mounts it,
Linux mounts it, Windows mounts it. So the mountable surface is a network
protocol, the server is ordinary portable Go, and there is no kext, no
entitlement, no cgo and no OS-specific code anywhere in this module — which
preserves exactly the property `go-filesystems` exists for: independence from
the host operating system.

The cost is honest and worth naming: a loopback TCP round trip per operation
instead of a syscall, and NFSv3's stateless model (no open file descriptors,
no byte-range locks, no change notifications).

## Install

```sh
go get github.com/go-filesystems/nfs
```

## Usage

```go
fsys, err := fat32.Open("disk.img", -1)
if err != nil {
    log.Fatal(err)
}
defer fsys.Close()

srv, err := nfs.New()
if err != nil {
    log.Fatal(err)
}
if err := srv.Export("/", fsys); err != nil {   // read-only by default
    log.Fatal(err)
}
log.Fatal(srv.ListenAndServe("127.0.0.1:12049"))
```

Both the **MOUNT** and **NFS** programs are served on that single port, so no
`rpcbind` — and therefore no privileged port 111, and therefore no root on the
server side — is involved. Clients are pointed at it directly:

```sh
# macOS
sudo mount -t nfs -o vers=3,tcp,port=12049,mountport=12049,noresvport \
    127.0.0.1:/ /Volumes/img

# Linux
sudo mount -t nfs -o vers=3,tcp,port=12049,mountport=12049,nolock \
    127.0.0.1:/ /mnt/img

# Windows (Client for NFS)
mount -o anon,mtype=hard 127.0.0.1:/ X:
```

Mounting still needs root on the **client** side. That is the OS's rule about
who may alter the namespace, and nothing here can or should change it.

### Try it on a real image

`fat32demo` is a nested module that wires a real FAT32 image to the server:

```sh
cd fat32demo && go run . -image disk.img -addr 127.0.0.1:12049
```

It prints the exact `mount` line for your platform.

## What is implemented

| | |
|---|---|
| **RPC / XDR** | ONC RPC v2 over TCP with record marking (RFC 5531), XDR (RFC 4506), AUTH_NULL and AUTH_UNIX — all written here, zero dependencies outside the standard library |
| **MOUNT v3** | NULL, MNT, DUMP, UMNT, UMNTALL, EXPORT |
| **NFS v3 read** | NULL, GETATTR, LOOKUP, ACCESS, READLINK, READ, READDIR, READDIRPLUS, FSSTAT, FSINFO, PATHCONF |
| **NFS v3 write** | SETATTR, WRITE, CREATE, MKDIR, SYMLINK, REMOVE, RMDIR, RENAME, LINK, COMMIT |
| **Refused, truthfully** | MKNOD (`NFS3ERR_NOTSUPP`) — device, socket and FIFO nodes have no representation in the `Filesystem` contract, and a silent regular file would be worse than an error |

Write support is gated per export: exports are **read-only by default**, since
most of what this is pointed at is a forensic or build artefact and an
accidental write to one is unrecoverable. Opt in with `nfs.ReadWrite()`.

Not implemented, deliberately: UDP transport (every current client negotiates
TCP for v3), rpcbind registration (it needs privileged port 111 — the one
thing this module exists to avoid), NLM byte-range locking (mount with
`nolock`), and RPCSEC_GSS.

### Retransmissions and the write verifier

A client that hears nothing sends a call again with the same xid, often over a
new connection. SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR,
RENAME and LINK must not run twice for one call (a REMOVE run again answers
`NFS3ERR_NOENT`; a WRITE run again can put back bytes a later WRITE replaced),
so the server keeps a **duplicate request cache** (RFC 1813 §4.5), keyed like
the Linux server's: client address (not the port), xid, procedure, credential,
and the length and a SHA-256 of the first 4 KiB of the arguments. A
retransmission is answered the first answer, byte for byte, and one that
arrives while the first copy still runs waits for it. The cache is bounded in
entries (4096), bytes (4 MiB) and entries per client address (1024), never
evicts a call in progress, and runs a call it has no room for uncached
(`rpc.Server.ReplyCache`, `rpc.NewReplyCache`, `rpc.ReplyCacheLimits`; a
negative `Entries` disables it). Like every server's, it lives in memory: a
restart forgets it.

The WRITE/COMMIT verifier changes on every restart and **after every write
that may have lost data**: a failed WriteAt, Sync, Close, volume Sync or
COMMIT. A client holding UNSTABLE data then sees a new verifier at its next
COMMIT and sends that data again (RFC 1813 §3.3.7, §3.3.21).

## File handles

64 opaque bytes is the hardest design question in an NFS server, so the choice
is documented rather than merely implemented. A handle is 60 bytes:

```
[0:4)   magic + version   rejects a handle from another layout
[4:12)  export id         which export this handle belongs to
[12:28) path id           keyed hash of (export id, path)
[28:44) object id         the object itself: inode and generation
[44:60) HMAC-SHA256       over bytes [0:44), truncated to 128 bits
```

- **It names an object.** The path id finds where the object is expected to
  be; the object id is compared with whatever is there in every procedure, and
  a handle whose object is gone — removed, replaced by a rename, recreated
  under the same name, or on another filesystem — is answered
  `NFS3ERR_STALE` (RFC 1813 §2.5, §2.6). An object that is only renamed keeps
  its handle.
- **It discloses nothing it should not.** No path — paths do not fit in 64
  bytes and would leak the tree's shape to anyone watching the wire. The
  object id is what every NFS server puts in a handle (an inode and a
  generation), under a MAC.
- **It cannot be forged.** A handle the server did not mint fails in constant
  time (`hmac.Equal`) and is answered `NFS3ERR_BADHANDLE`. A handle of the
  previous 60-byte layout, which carried no object id, is answered
  `NFS3ERR_STALE` so that the client looks the name up again.
- **Where the object id comes from.** A driver that implements
  `nfs.Identifier` (`Identity(path) (ino, gen uint64, err error)`) supplies it,
  as given. Its error tells two things apart: `errors.ErrUnsupported` means the
  driver never gives one for this object, and the fallback below is used, the
  same way every time; any other error is a failure of the moment, answered
  `NFS3ERR_JUKEBOX` (never `NFS3ERR_STALE`, and never an id made up for the
  occasion). The retry is bounded: an object that keeps failing for longer than
  30 seconds (`transientWindow`) is answered `NFS3ERR_IO` instead, so a hard
  mount does not wait for ever on one bad object; a successful read starts the
  window anew, and so does a gap of more than the window with no failure seen.
  At most 1024 objects are tracked at once; past that, a new failing object
  is answered `NFS3ERR_IO` at once. A `Stat` error that does not say the object
  is absent follows the same rule (`NFS3ERR_JUKEBOX`, then `NFS3ERR_IO`); only
  "does not exist" is `NFS3ERR_NOENT`. A RENAME of an object whose identity
  cannot be read is answered the same way, before the driver renames anything.
  The same holds after a restart: a handle the server must find by
  walking the export is answered `NFS3ERR_JUKEBOX` (not `NFS3ERR_STALE`) while
  an entry cannot be read inside its window, and the walk is repeated at the
  next call; a walk that read every entry and found nothing answers
  `NFS3ERR_STALE`. Only `NFS3ERR_OK` and `NFS3ERR_NOENT` count as an entry
  read: a walk that found nothing but met anything else (an entry or a
  directory listing answering I/O, `NFS3ERR_ACCES`, or an unknown error)
  answers `NFS3ERR_IO`, never `NFS3ERR_STALE` (the object may be that entry,
  and STALE makes the client drop a live handle); either way the next walk
  waits for the rate-limit interval, and a call inside it gets the same
  answer. Descriptor exhaustion (`EMFILE`, `ENFILE`) is `NFS3ERR_JUKEBOX`,
  not a link count. Residual limitation: an entry or directory that stays
  unreadable for ever means a handle whose object is gone never reaches
  `NFS3ERR_STALE` and keeps answering `NFS3ERR_IO`. Another limitation: a backing
  filesystem on the network that relays `EPERM` or `EINVAL` for a failure of
  the moment is read as "this object has no identity" and its objects take the
  fallback id below, so an object could change id when the failure clears. A
  CREATE, MKDIR or SYMLINK whose new object cannot be identified at that moment
  answers OK with no handle and no attributes, so the client does a LOOKUP.
  Otherwise the object id is a generation the server keeps itself
  per path, per export (a base value derived from the path, replaced by a
  fresh, never reused value on every CREATE, MKDIR, SYMLINK, LINK, REMOVE,
  RMDIR and RENAME-over the server performs; a RENAME moves it with the object,
  at a cost bounded by the renamed subtree), with the birth time of
  `filesystem.TimesReader` mixed in when the driver reports one. The inode is
  part of the id only when the driver declares it stable by implementing
  `nfs.InodeStability`: a FAT32 or exFAT inode is the first cluster, which
  changes when an empty file gets its first data, so those drivers are treated
  as unstable. Only mutations store anything: reading never inserts. The table
  is bounded per export (2¹⁸ entries); at the bound that export's generation
  epoch advances, so every handle of that export goes stale (fails closed) and
  no other export is touched. A `Times` failure (retried once) is answered
  `NFS3ERR_JUKEBOX`, never with an id computed without the birth time.
- **What the server cannot see.** Without an `Identifier`, a change made
  behind the server's back, through another protocol or on the host, is seen
  only through the birth time, when the driver has one. A driver that can
  implement `Identifier` should. Only drivers that implement `Identifier` keep
  their handles across a server restart (the local-directory driver osfs does,
  from the release that adds it). Every other driver fails closed: its handles
  go stale (the new `Server` has another generation), except the export root,
  whose identity is fixed.
- **Hard links.** Each name of a hard-linked file has its own handle. Removing
  one name makes that name's handle stale; the other names keep theirs.
- **Concurrency.** RENAME runs exclusively and every other procedure shares a
  lock with it, so a WRITE queued behind a RENAME of its own object is resolved
  after the rename and is not answered stale.
- **Recreating a share.** `nfs.ExportIdentity(id)` mixes an identity of the
  share into the export id. A program that deletes a share and creates another
  under the same name gives each its own identity, and the first one's handles
  are refused. It is required when the same image is cloned and exported under
  one name by two servers, for nothing else tells the two apart.
- **"Surviving the server" means being detectably stale.** One minted under
  another key is `NFS3ERR_BADHANDLE`; with a shared key
  (`Server.SetHandleKey`) and a driver that reports identity, handles keep
  working across a restart.
- **Replacing a Server in one process.** `SetHandleKey` alone keeps only the
  export roots and the `Identifier` drivers (v0.17.0 to v0.18.2 documented
  more, and every other handle went `STALE`: availability only, it fails
  closed). From v0.19.0, give the successive Servers one `nfs.NewHandleState(key)`
  through `Server.SetHandleState`: it carries the generation table (salt,
  counter, per-path generations) over, so a handle below the root survives and
  a path removed then created again still answers `STALE`. An export id
  published over another filesystem value answers `STALE` below its root: each
  export binding carries a token, and a Server whose binding is no longer
  current (replaced by another filesystem value, even by a Server that never
  serves, or pruned) answers `STALE` to every handle, the root included, until
  it is stopped; stop it before the next one is built. A RENAME
  never lets a handle name another object: it keeps working on the Server that
  renamed and answers `STALE` on the next one. The state also owns the
  filesystem lock, shared by every Server using it, so a filesystem operation
  and its table update are one step. `HandleState.Prune(s)` releases the
  entries of exports the Server no longer serves. It lives in the process: a
  restart keeps only roots and `Identifier` drivers.
- **The handle table is bounded, with LRU eviction.** It holds at most 2²⁰
  paths; past that the least recently used entry is dropped, so a client
  walking a huge tree cannot make the server refuse every new path for ever.
  A path id is a keyed hash of the path, never a counter, so an evicted handle
  can never resolve to a different file: it is only unknown, and the next call
  that presents it triggers a rediscovery walk of the export (at most one per
  export per 10 s) that finds it again if the path still exists. Until then a
  client holding it may see `NFS3ERR_STALE`.

## Performance, and the two gaps in the contract

Both are properties of
[`interface`](https://github.com/go-filesystems/interface), not of this
server, and both are measured rather than assumed:

**Reads.** A driver implementing the optional `Opener` capability
(`OpenFile(path) (File, error)` returning an `io.ReaderAt`) is read at the
offset the client asked for. A driver *without* it is read through `ReadFile`,
which materialises the **entire file** for every READ — so streaming a 4 GiB
image in 1 MiB reads costs 4096 full-file reads. Correct, but only usable
for small files, so **since v0.10.0 it is bounded**: a file larger than 64 MiB
(`WithMaxFallbackRead(n)` changes it, a negative `n` lifts it) is not loaded to
answer a READ of a few bytes; the READ answers `NFS3ERR_IO`. The remedy is for
the driver to implement `OpenFile`.

**Concurrent calls.** Since v0.11.0 a connection answers up to 32 calls at once
(`ConnLimits.MaxInFlight`, -1 restores the one-at-a-time server), with a
server-wide ceiling of 128 (`MaxInFlightTotal`) that a call takes before its
record is read and returns when its reply is written, so an idle connection
holds nothing and a client that never reads its replies keeps its calls
counted only until it is closed: each 64 KiB of a reply must be taken within
`RecordTimeout`, the whole reply within `IdleTimeout`. That ceiling counts calls; the bytes their
records hold have a budget of their own, `MaxRecordBytes` (160 MiB: 128 WRITEs
of 1 MiB and a quarter to spare), charged fragment by fragment once the record
has filled the 8 KiB its connection keeps (a size announced and not sent holds
nothing) and credited when its call has run, or its connection ended. A
record that holds nothing yet and finds no room waits unread, and is dropped
at `RecordTimeout`; one that already holds a part takes the room there is,
and is dropped at once when there is none rather
than wait for records that wait for it: 128 clients that each stall a 2 MiB record hold
160 MiB, not 256 MiB and the garbage of growing them. (Under a `ulimit -v`, a
cgo build also needs `MALLOC_ARENA_MAX` set: glibc reserves 64 MiB of address
space per thread, which no budget of ours counts.) Replies leave as they are ready and are
matched by xid (RFC 5531), which is how the Linux client keeps its slot table
busy. READ calls are answered beside each other; with `WithConcurrentReads()`
on the export the driver's `ReadAt` of each also runs under a shared filesystem
lock (off by default: measured on a host directory, where `ReadAt` is one
pread, the three lock transitions cost 25% over 4 and 8 connections; it pays
for a driver whose `ReadAt` is expensive). The exclusive lock around a READ's
`Stat`, open and close is the driver contract, not a cache of the server:
`interface` documents only `ReadAt` as safe beside other calls. A driver whose
read-only path calls are safe beside each other (a host directory) says so with
`WithConcurrentPathOps()`, and a READ of that export then takes the lock once,
shared, around the attributes, the open, the `ReadAt`, the close and the
post-op attributes; any call that changes something still takes it exclusively.
`BenchmarkRead` (`BENCH_MODE=default|reads|pathops`) measures all three with a
driver whose `ReadAt` costs 0, 100 µs or 1 ms; `tools/benchrun` (its own module,
outside the coverage gate) alternates test binaries round by round and refuses to
time anything above a 1-minute load of 8. Every other procedure is a barrier
that waits for the calls before it and runs alone. WRITE is one of them on purpose: it opens its
own `File` for each call, and `interface` documents concurrent `WriteAt` only
on one `File`. The rest of a record has `RecordTimeout` (30 s) to arrive once
its first byte has, since the call holds its share of the budget meanwhile.
The mechanism is [go-filesystems/inflight](https://github.com/go-filesystems/inflight),
shared with the SFTP and SMB servers.

**Ownership.** `SETATTR` of the uid alone or the gid alone (a field not sent is
not changed, RFC 1813 3.3.2) needs the other one: a driver implementing
`OwnerReader` (`Owner(path) (uid, gid, err)`) lets the server keep it; without
it the change answers `NFS3ERR_NOTSUPP` rather than setting the other to 0
(before v0.10.0 it did, silently).

**Transfer size.** FSINFO offers 1 MiB for `rtmax`/`wtmax` (since v0.8.0;
128 KiB before), which is the Linux client's default `rsize`/`wsize`: one
client read is one round trip, not eight. The RPC layer accepts a record of
up to 2 MiB, so a WRITE just over `wtmax` still decodes and is answered
`NFS3ERR_INVAL`. A READ reads the file straight into its reply and the reply
goes out behind its record mark without being copied again. Measured with
go-fileshare/fileshare's `TestThroughputAgainstTheHost`, before and after
interleaved: about ×2.6 with one client and ×3.3 with four.

**Writes.** A driver whose `OpenFile` returns a
[`filesystem.WritableFile`](https://pkg.go.dev/github.com/go-filesystems/interface#WritableFile)
— `io.WriterAt` + `Truncate` + `Sync` — is written **at the offset the client
sent**, and the request costs the bytes it carries.

A driver *without* one is written the only way `Filesystem` allows: `WriteFile`
replaces a whole file, so a WRITE at a non-zero offset reads the file, splices,
and writes it back, at **O(filesize) per request**. A client streaming a file
in `wtpref`-sized blocks pays that per block, so the transfer is quadratic.

The numbers below are taken by the `live-write-bench` CI job, whose arms run
**in the same job on the same runner** against the same image, differing in one
flag (`fat32demo -no-positional`, which hides the driver's capability). A real
Linux kernel NFS client writes with `wsize=65536` and `oflag=direct`, so each
64 KiB block is one WRITE RPC:

| write path | 2 MiB | 8 MiB |
|---|---|---|
| whole-file (`ReadFile` + splice + `WriteFile`) | 1.60 s (1.3 MB/s) | **69.20 s (121 kB/s)** |
| positional (`filesystem.WritableFile`) | 0.24 s (8.7 MB/s) | **0.98 s (8.6 MB/s)** |

Two sizes, because the claim is a **shape**, not a number. Quadruple the data
and the whole-file path costs **43× more** while the positional path costs
**4.1×**: quadratic against linear, which is the cost model, visible. The
positional path holds ~8.6 MB/s at both sizes; the whole-file path falls from
1.3 MB/s to 121 kB/s and keeps falling. The job fails if the 8 MiB ratio drops
below 5×.

A caveat worth stating: the whole-file arm is **very sensitive to the runner**.
Across runs of this same job its 8 MiB time ranged from 31 s to 69 s
(269 kB/s down to 121 kB/s), while the positional arm stayed between 0.98 s and
1.51 s. Consecutive runs on the same runner class do agree closely — 68.89 s
and 69.20 s, against 0.99 s and 0.98 s — so the spread is between machines, not
noise within one. That range brackets the **90 kB/s** this section used to
quote from a measurement taken elsewhere at a size nobody recorded, so the old
figure is consistent with what is measured here; it is the *shape*, not any
single number, that should be trusted.

Pinning the driver back to `fat32` v0.1.0 — the version named in this module's
`go.mod` when that figure was taken — is a third arm of the job, and it lands
within noise of the second (69.20 s against 68.33 s at 8 MiB; 1.59 s against
1.66 s at 2 MiB, where the job still runs all three). That says the gain is the
positional write and **not** the quadratic-allocator fix that shipped alongside
it in `fat32` v0.3.0.

The original defect was not only slowness: a `soft,timeo=50` mount reported
`EIO` partway through, because a single WRITE round-trip exceeded the client's
timeout. That mount is now part of the same job, and must complete.

**FSSTAT.** There is no statfs in the contract, so an export with no
[`WithCapacity`](https://pkg.go.dev/github.com/go-filesystems/nfs#WithCapacity)
reports zeros rather than inventing a plausible number that would make `df`
confidently wrong. An export whose size or free space changes while it is
served -- a host directory, a resized quota -- passes
[`WithCapacityFunc`](https://pkg.go.dev/github.com/go-filesystems/nfs#WithCapacityFunc)
instead, which FSSTAT asks at every call.

**Timestamps.** A driver with `filesystem.TimesReader` (interface v0.6.0)
supplies atime, mtime and ctime, sent as nfstime3 with nanoseconds (RFC 1813
§2.5.2); a time before 1970 is clamped to 0. fattr3 cannot say "absent" and
has no birth time, so a time the format does not keep is the nearest honest
bound: a missing atime or ctime is the mtime (FAT has no ctime), a missing
mtime is the server's start time. A driver without the capability still
carries the server's start time for every file, visible in `ls -l`.

**Error taxonomy.** `interface` defines no sentinel errors, so drivers report
"not found" however they like (`iso9660` has typed sentinels that do not wrap
`fs.ErrNotExist`; `fat32` uses bare `fmt.Errorf`). Every procedure that can
afford to establishes existence and type with an explicit `Stat`; a small
substring table is the documented last resort. The real fix belongs upstream.

## Security posture

AUTH_UNIX credentials are **claims, not proofs**: a client says "uid 501" and
the wire cannot disagree. This server therefore does not use them for access
decisions at all. Access is controlled by two things you choose: **which
address the listener is bound to** (bind to loopback unless you mean
otherwise), and **whether an export is read-only**. Do not put this on a
public interface expecting the uid fields to protect anything.

Everything that arrives from the network is treated as hostile input: the XDR
decoder never allocates on a length it has not first checked (a 4 GiB length
prefix on a 40-byte message costs one comparison), RFC 4506's zero-padding
requirement is enforced rather than ignored, and the only untrusted name that
enters the path space — the single component in a `diropargs3` — is validated
in one place, with `..` clamped at the export root so no sequence of lookups
can name anything above it.

With `sec=krb5`, the server holds at most `rpcgss.Server.MaxContexts` security
contexts (zero: `DefaultMaxContexts`, 4096). Before this cap a client with one
valid ticket could INIT in a loop and abandon every context, and the server
kept them all: a context left only on DESTROY or when its expired handle was
next used. At the cap, expired contexts are swept, and a new INIT that still
finds no room is answered `GSS_S_FAILURE` in its results (RFC 2203 §5.2.3),
which a client reads as "try again", not as a bad credential.

Memory held by record buffers is bounded, and that bound is configurable. Record
framing is read before any authentication, so any peer that can reach the port
can ask the server to buffer. The record buffers of all connections together
hold at most `MaxRecordBytes` (`ConnLimits.MaxRecordBytes`, which sets
`rpc.Server.MaxRecordBytes`; zero means `DefaultMaxRecordBytes`, 160 MiB). A
record of up to 8 KiB (the buffer each connection keeps for itself) is not
counted; once a record outgrows it, the whole record is charged, those first
8 KiB included, one whole fragment at a time. The replies (a READ holds up to
1 MiB) are not in the budget. A
record that holds nothing yet and finds no room waits unread, and its connection
is dropped if none is freed within `RecordTimeout`
(`ConnLimits.RecordTimeout`, default 30 s); a record that already holds a part
and finds no room for its next fragment is dropped at once; a record larger than
the whole budget is refused. Raise it together with `MaxInFlightTotal`. Before
v0.19.3 the buffers were not counted, and 128 calls of 2 MiB held 589 MiB at the
peak, measured on linux/arm64 with Go 1.27.4.

The duplicate request cache (see above) has a bound of its own, separate from
the record budget: `ReplyCacheLimits.Bytes` defaults to
`DefaultReplyCacheBytes` (4 MiB) of kept answers, beside its limits on entries
(4096), age (120 s) and entries per client address.

### Security advisories

Fixed in the versions below; upgrade to v0.19.3 or later.

| Advisory | Severity | Affected | Fixed |
|---|---|---|---|
| [GHSA-x7r7-xfm5-hhgr](https://github.com/go-filesystems/nfs/security/advisories/GHSA-x7r7-xfm5-hhgr): RPC record buffers not bounded in bytes (CWE-770) | Medium | < 0.19.3 | v0.19.3 |
| [GHSA-pg28-mjwc-p666](https://github.com/go-filesystems/nfs/security/advisories/GHSA-pg28-mjwc-p666): a client can end another's JUKEBOX run (CWE-863) | Low | 0.17.0 to 0.19.0 | v0.19.1 |
| [GHSA-v2wh-5qvc-g7xf](https://github.com/go-filesystems/nfs/security/advisories/GHSA-v2wh-5qvc-g7xf): JUKEBOX bound defeated by table eviction (CWE-400, CWE-770) | Low | 0.17.0 to 0.18.0 | v0.18.1 |
| [GHSA-rrww-jg3c-wrr2](https://github.com/go-filesystems/nfs/security/advisories/GHSA-rrww-jg3c-wrr2): stale file handles resolve to another object (CWE-672, CWE-706) | High | < 0.17.0 | v0.17.0 |

## Verification

`go test` drives the server **through the wire**, not through its Go API: an
in-process call cannot catch a wrong XDR alignment, a missing discriminant, or
a reply whose fields are in the wrong order, and those are exactly the defects
that make a real mount fail.

Beyond that, the server has been mounted by a **real Linux kernel NFS client**
against a FAT32 image created and populated by **macOS's own tools**
(`hdiutil` + `newfs_msdos`), with `ls`, `cat`, `find` and `sha256sum` over the
mount matching the source bytes exactly — see the pull request that introduced
this module for the transcript.

Coverage is **100 % of statements**, error branches included, gated in CI, on
amd64, arm64, riscv64, loong64, ppc64le and s390x (big-endian — NFS is a
big-endian protocol, so this is not a formality).

## License

BSD-3-Clause — see [LICENSE](LICENSE).
