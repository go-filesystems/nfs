# chaos: data-integrity and chaos harness

A separate module (`github.com/go-filesystems/nfs/chaos`) so the core module's
100% coverage gate and its dependency set stay untouched. It is test code: it
starts the real server over a host directory (`osfs`), drives it with a small
NFSv3 client written for the purpose, and judges the result with oracles that
do not trust the server.

It is run against the CURRENT server first. Nothing in it optimises anything.
Every later performance change (the fileshare NFS programme, P1 onwards) must
keep this suite green, and a known failure below is a defect to fix, not a
fact to live with.

```
cd chaos
go test -race -timeout 15m ./...                 # CI size (the suite takes minutes under -race;
                                                 # always pass an explicit -timeout, the default 10m
                                                 # is exceeded by -count=20)
CHAOS_LONG=1 go test -race -timeout 30m ./...    # nightly size
CHAOS_STRICT=1 CHAOS_REPORT=baseline.tsv go test ./...   # known failures FAIL; verdict table written
go test -run=NONE -fuzz=FuzzProxySequence -fuzztime=2m .
```

## Invariants

| ID | Statement | Judge |
|----|-----------|-------|
| I1 | An acknowledged stable write (FILE_SYNC, or UNSTABLE followed by a COMMIT with an unchanged verifier) survives a server restart and a SIGKILL of the server process | self-describing blocks (`blockoracle`) |
| I2 | The write verifier changes when the server restarts, and when a write, sync or close failed after unstable data was acknowledged | verifier comparison |
| I3 | No torn block: a block is wholly one writer's, or the whole of an earlier one's | CRC32C inside every block |
| I4 | No corruption or misplacement: a block read back is the one written for that offset and file | header (file id, offset, length) |
| I5 | A retransmitted non-idempotent request (SETATTR, WRITE, CREATE, MKDIR, SYMLINK, MKNOD, REMOVE, RMDIR, RENAME, LINK) gets the original reply and is not executed twice, within the duplicate request cache's bounds | byte comparison of replies; state comparison |
| I6 | No stale read: a read that starts after a write was acknowledged sees that write or a later one | tracker with start/ack times |
| M1 | A random sequence of namespace and data operations agrees with an in-memory model | model |
| R1 | Hostile framing (claimed 2 GiB records, never-ending fragment chains) is refused and bounded in heap | heap measurement under a Go memory limit |

Overlapping writers are a legal source of either writer's block, never of a mix.

### The I2 nuance

RFC 1813 section 3.3.7 lets a client treat UNSTABLE data as lost when the
verifier changes. A server that fails to write data it already acknowledged as
unstable has to change the verifier, or the client will never resend it. The
harness injects the failure under the server (`faultfs`) and reads the verifier
from the next COMMIT.

## Oracles and tools (all under `internal/`)

* `blockoracle`: 4 KiB blocks that describe themselves (magic, file id, offset,
  generation, writer, length, CRC32C). Decoding classifies a block as OK, torn,
  zero or garbage, and a tracker turns the sequence of started/acknowledged
  writes and reads into verdicts.
* `faultfs`: wraps the server's filesystem and injects ENOSPC, EIO, short
  writes, failing Sync and Close, and slow Sync, per operation, by count or by
  period.
* `faultproxy`: a TCP proxy that understands ONC RPC record marking and per
  record can delay, drop, reorder, duplicate, re-frame as many small fragments
  (boundaries anywhere, including inside the 4-byte mark) or RST the
  connection, from a seeded generator (failures print the seed).
* `nfsclient`: a minimal NFSv3 client with retransmission, the raw framing
  helpers the protocol tests need, and parsers that report a short reply as an
  error instead of crashing.

Every package under `internal/` is swept with `mutsweep` (0 survivors, 0 hangs,
no PANIC-only catches): the oracles are tested to detect what they claim to.

## Fault matrix

| Fault | Where | Covered by |
|-------|-------|------------|
| delay, fragment, drop, reorder, reset | proxy, both directions, one proxy stream per worker | `TestIntegrityProxy` (asserts each fault fired), `FuzzProxySequence` (drop, reorder; no duplicate, see #56) |
| duplicate (also of a fragmented record) | proxy | `TestIntegrityProxyDuplicates` (I1, I3, I4 strict; I6 stale blocks recorded as `OBSERVED go-filesystems/nfs#56`, not asserted); by hand: the I5 tests in `protocol_test.go` |
| fragmented records, layouts and one byte at a time | direct and proxy | `TestFragmentedRecords` |
| never-ending / oversized record | direct | `TestFragmentedRecords`, `TestFramingBombIsBounded`, `FuzzRawRecords` |
| oversized record under `ulimit -v` | server process, RLIMIT_AS 2 GiB | `TestFramingBombUnderAddressSpaceLimit` (linux, without `-race`; own CI step, `CHAOS_REQUIRE_LIMIT=1` makes a skip a failure; the server runs with `MALLOC_ARENA_MAX=1`, see below) |
| full-size records stalled a byte from their end, more than the server takes calls | direct, and the server process under RLIMIT_AS | `TestFramingBombIsBounded` (live heap read while they are held: between 96 and 192 MiB for a 160 MiB record budget), `TestFramingBombUnderAddressSpaceLimit` |
| ENOSPC, EIO, short write, sync fail, close fail | faultfs | `fault_test.go`, `TestIntegritySyncedCommitSyncFailures` |
| slow sync | faultfs | `fault_test.go` |
| restart with the same key | env | I2, I1 |
| SIGKILL of the server process, mid-flight and idle | real process | `TestSigkillWhileWritesAreInFlight` (unix) |
| power cut between UNSTABLE WRITE and COMMIT | real process, volume mode | `TestPowerCutLosesUncommittedBatchesAndTheClientResends`, `TestIntegritySyncedUnstableCommit` |
| model vs server, one and several connections, UNSTABLE+COMMIT, files over 4 KiB | direct | `TestModelBased`, `TestModelBasedAcrossConnections`, `TestConcurrentOverlappingWritesAreLinearizablePerBlock` |

Determinism: the proxy numbers its connections per stream (`Proxy.AddrFor`), so
with one stream per worker the same seed replays the same faults whatever order
the connections arrive in. `faultfs` numbers operations per (operation, path)
since the last `Set`, so `Nth` and `EveryNth` do not depend on which file the
server touches first. `Close` on the proxy joins every goroutine it started.

## Baseline on the current server

Measured with `-race`, 2026-12-02, on `origin/main` v0.16.0-3.

| Invariant | Result |
|-----------|--------|
| I1, I3, I4, I6 direct and through the proxy | pass |
| I1 after SIGKILL | pass |
| overlapping writers | pass |
| fragmentation (6 layouts, 12k one-byte fragments, never-ending record refused) | pass |
| I2 after restart | pass |
| I2 after an I/O error | **FAIL** until the write verifier changed after a lost write (go-filesystems/nfs#57); pass since |
| I5 sequential duplicate | **FAIL** until the duplicate request cache (go-filesystems/nfs#56); pass since |
| I5 duplicate while the original runs | **FAIL** until the duplicate request cache (go-filesystems/nfs#56); pass since |
| medium faults (ENOSPC, EIO, short write, sync fail, close fail never acknowledged; integrity under faults) | pass |
| M1, R1 | pass |

Details of the I5 failures before the cache: CREATE, MKDIR, SYMLINK and LINK
repeated with EXIST; REMOVE, RMDIR and RENAME repeated with NOENT; SETATTR
(size) and WRITE replies were not byte-identical; with the original still
running, RENAME, an extending WRITE and SETATTR size executed twice. MKNOD
answers NOTSUPP and is not judged.

On darwin, `TestSigkillWhileWritesAreInFlight`,
`TestPowerCutLosesUncommittedBatchesAndTheClientResends` and
`TestI2VerifierAfterRestart` fail with NFS3ERR_STALE after a restart: the
handles of the file system under test do not survive a restart there (osfs
`Identity` is Linux-only). CI runs on Linux.

## Known failures

`knownIssues` in `harness_test.go` maps an invariant id to its tracker issue.
A listed invariant that fails is SKIPPED with the issue named (so CI is green
and the failure is visible in the log); one that is not listed fails; one that
is listed and passes fails with "remove it from knownIssues", so the list
cannot rot. `CHAOS_STRICT=1` turns the skips into failures. Known entries are
per sub-case (for example one I5 operation), so a fix removes exactly its own
entry; compare failure labels, not counts. The list is empty since
go-filesystems/nfs#56 and #57 were fixed. CI runs the strict form in a
required job (`chaos-strict`) and keeps its verdict table as an artifact.

## Sizes and bounds

CI sizes are small (seconds). `CHAOS_LONG=1` selects the nightly sizes. The
bomb test sets a Go memory limit; CI also sets `GOMEMLIMIT`. Fuzz corpora are
committed under `testdata/fuzz/`.

The address-space test limits the SERVER process to 2 GiB and starts it with
`MALLOC_ARENA_MAX=1`. With cgo, glibc reserves a 64 MiB malloc arena per thread
that calls into it, on top of what the Go runtime reserves: an idle server
measured 1.31 GiB of address space with one arena and 1.64 to 2.0 GiB without,
depending on scheduling alone, which made the limit a test of luck. Under 200
stalled 2 MiB records the server measured 1.61 GiB (linux/arm64, Go 1.27.4).

See `NIGHTLY.md` for the external suites that run outside CI.
