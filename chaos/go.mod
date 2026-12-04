module github.com/go-filesystems/nfs/chaos

// A module of its own, for the reason fat32demo is one: the core module
// depends on go-filesystems/interface and the standard library ONLY, and
// carries a 100% coverage gate. This harness needs a real host-directory
// driver (osfs) and is test code by nature, so it lives beside the server
// rather than inside its dependency graph.
go 1.27.4

replace github.com/go-filesystems/nfs => ../

require (
	github.com/go-filesystems/interface v0.6.0
	github.com/go-filesystems/nfs v0.0.0-00010101000000-000000000000
	github.com/go-filesystems/osfs v0.4.1-0.20261204054244-4fcff57c9a3d
)

require (
	github.com/go-filesystems/inflight v0.7.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
