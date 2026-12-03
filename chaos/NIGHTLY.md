# Nightly and pre-release checks

These need a mounted NFS export, a kernel client or long runs, so they do not
run in CI. Each is run against a server serving a scratch directory, from a
Linux kernel client (`mount -t nfs -o vers=3,tcp,...`), before a performance
change is released, and its result is attached to the pull request.

| Suite | What it adds over the in-tree harness | How |
|-------|----------------------------------------|-----|
| fsx (xfstests `ltp/fsx`) | random reads, writes, truncates and mmap against a shadow file, kernel-client caching included | `fsx -N 1000000 -S <seed> <file>`, with and without `-W -R` |
| fsstress (xfstests/LTP) | concurrent namespace stress, many processes | `fsstress -d <dir> -p 8 -n 100000` |
| pjdfstest | POSIX conformance of namespace and attribute calls | `prove -r /path/to/pjdfstest/tests` on the mount |
| fio, `verify=crc32c` | large, multi-job, mixed block sizes with an end-to-end checksum | `fio --verify=crc32c --verify_fatal=1 --ioengine=libaio --direct=1 ...` |
| cthon04 (the phdeniel mirror) | the Connectathon basic, general, special and lock tests, the classic NFS client regression set | build the mirror, run `runtests -a -t <dir>` against the mount |
| knfsd diff | reply-by-reply comparison with the Linux kernel server on the same request trace (what a different server answers for the same CALL) | replay a captured trace through `nfsclient` against both servers and diff decoded replies |

Rules for all of them:

* Seed and command line are recorded; a failure is reproduced from the seed
  before it is reported.
* A failure that is also a violation of I1 to I6 gets an in-tree regression
  test in `chaos/` (a deterministic case, not a fuzz seed) before it is fixed.
* A failure that could let a remote peer alter or read data it should not is
  reported privately, not filed in the public tracker.
* `CHAOS_LONG=1 CHAOS_STRICT=1 go test -race -timeout 30m ./...` runs first;
  these suites are not a substitute for it.
