// Package nfs implements a read/write NFS version 3 server (RFC 1813) that
// exports any [github.com/go-filesystems/interface.Filesystem].
//
// It turns every go-filesystems driver — ext4, xfs, btrfs, zfs, ntfs, fat32,
// exfat, hfsplus, apfs, iso9660, squashfs, ufs, ffs, uefi, oci — into
// something you can `mount` and browse with ordinary tools, on macOS, Linux
// and Windows, from one pure-Go binary.
//
// # Why NFS and not FUSE or FSKit
//
// This is the whole design decision, so it is worth stating plainly.
//
// Mounting an arbitrary filesystem natively on macOS means FSKit: an app
// extension carrying the com.apple.developer.fskit.fsmodule entitlement,
// which requires a provisioning profile issued by Apple. That is a
// distribution wall, not a programming problem — no amount of correct code
// gets past it, and the result would only ever mount on macOS anyway. FUSE
// means a kernel extension (or macFUSE's system extension), which is a second
// wall plus a per-OS C ABI.
//
// NFS is already in every one of those kernels as a *client*. macOS mounts
// it, Linux mounts it, Windows mounts it. So the mountable surface is a
// network protocol, the server is ordinary portable Go, and there is no
// kext, no entitlement, no cgo and no OS-specific code anywhere in this
// module. That preserves exactly the property go-filesystems exists for:
// independence from the host operating system.
//
// The cost is honest and worth naming: a loopback TCP round trip per
// operation instead of a syscall, and NFSv3's stateless model (no open file
// descriptors, no byte-range locks, no notifications).
//
// # Serving one
//
//	fs, err := fat32.Open("disk.img", -1)
//	if err != nil {
//		return err
//	}
//	defer fs.Close()
//
//	srv := nfs.New()
//	if err := srv.Export("/", fs); err != nil {
//		return err
//	}
//	ln, err := net.Listen("tcp", "127.0.0.1:12049")
//	if err != nil {
//		return err
//	}
//	defer srv.Close()
//	go srv.Serve(ln)
//
// Both the MOUNT and NFS programs are served on that single port, so no
// rpcbind (and therefore no privileged port 111, and therefore no root on the
// server side) is involved. Clients are pointed at it directly:
//
//	# macOS
//	sudo mount -t nfs -o vers=3,tcp,port=12049,mountport=12049,noresvport \
//	    127.0.0.1:/ /Volumes/img
//
//	# Linux
//	sudo mount -t nfs -o vers=3,tcp,port=12049,mountport=12049,nolock \
//	    127.0.0.1:/ /mnt/img
//
// Mounting still needs root on the *client* side; that is the OS's rule about
// who may alter the namespace, and nothing here can or should change it.
//
// # Security posture
//
// AUTH_UNIX credentials are claims, not proofs: a client says "uid 501" and
// the wire cannot disagree. This server therefore does not use them for
// access decisions at all. Access is controlled by two things you choose:
// which address the listener is bound to (bind to loopback unless you mean
// otherwise), and whether an export is read-only. Do not put this on a
// public interface expecting the uid fields to protect anything.
//
// Two things do prove who is calling: RPCSEC_GSS (sec=krb5, krb5i, krb5p; see
// [Server.SetAuthenticator]) and, over RPC-with-TLS, a client certificate
// that names a user (see below). Either one fills
// [github.com/go-filesystems/nfs/rpc.Call.Principal], which [AllowPrincipal]
// and [AllowCall] judge on every operation.
//
// Every connection is bounded before it proves anything: a record buffer
// grows with the bytes that arrive, not with what a fragment header claims;
// an idle connection, a half-sent record and a stalled TLS handshake are
// closed; and the number of connections is capped. See [ConnLimits] for the
// defaults and [Server.SetConnLimits] to change them. A panic in a procedure
// is answered SYSTEM_ERR and logged ([Server.SetErrorLog]) rather than
// taking the process down.
//
// ⛔ MOUNT's EXPORT procedure (what `showmount -e` calls) lists every export
// path, in the clear, to anyone who can reach the port — [RequireTLS]
// included, because the Linux MOUNT client never speaks TLS (see procMnt).
// An export path is therefore not a secret; do not put one in it.
//
// # File handles across Servers
//
// A file handle is authenticated with a key. By default every [Server] draws
// its own, so a handle is valid only on the Server that minted it. A program
// that replaces its Server — on a configuration change or across a restart —
// keeps its clients' handles working by giving each Server the same key with
// [Server.SetHandleKey] ([NewHandleKey] draws one) and the same export paths.
// That keeps the handles of the export roots and of drivers that implement
// [Identifier]; for every other file see [HandleState] below.
//
// A handle also carries the identity of the object it names, and a handle whose
// object is gone is answered NFS3ERR_STALE (RFC 1813 §2.5), whatever now sits at
// the same path. A driver supplies the identity by implementing [Identifier].
// Otherwise the Server mixes in a generation of its own per path and export,
// replaced by a fresh one on every CREATE, REMOVE and RENAME-over it performs
// (reads store nothing; the table is bounded per export, and at the bound that
// export's handles all go stale, never another export's), together with the
// birth time when the driver reports one (a Times failure is answered
// NFS3ERR_JUKEBOX); the
// inode counts only if the driver implements [InodeStability] and says it is
// stable, which FAT32 and exFAT inodes (a first cluster) are not. A new Server
// does not share the generation unless it is given the same [HandleState]
// ([NewHandleState], [Server.SetHandleState]): with it, a handle below the
// export root survives the replacement of a Server in the same process, with
// the history of every change the old one made; without it, only drivers
// implementing [Identifier] keep their handles across a rebuild, and the
// others' clients look their files up again (STALE). The export root has a
// fixed identity and survives either way. No state outlives the process: a
// restart keeps only the handles of [Identifier] drivers and of export roots.
// Published over a different filesystem value, an export id of a shared state
// answers STALE below its root: each binding of an export carries a token, and
// a Server whose binding is no longer current (replaced by another filesystem
// value, even by a Server that never serves, or pruned) answers STALE to every
// handle it decodes, the root included, and records nothing.
// A RENAME never lets a handle name another object (the renaming Server keeps
// it, the next Server answers STALE). The state owns the filesystem lock all
// its Servers share, so a filesystem operation and its table update are one
// step, and [HandleState.Prune] releases the entries of exports no Server
// serves. v0.17.0 to v0.18.2 kept only roots and [Identifier] drivers across a
// Server swap although this text promised more (STALE, fail closed).
// A change made behind the Server's back, through another protocol or the host,
// is seen only through the birth time or an [Identifier].
//
// Each name of a hard-linked file has its own handle: removing one name makes
// that name's handle stale. [ExportIdentity] tells two exports of the same name
// apart, and is required for cloned images exported under one name.
//
// # RPC-with-TLS and who the caller is
//
// [Server.SetTLS] answers the AUTH_TLS probe of RFC 9289 and upgrades the
// connection; [RequireTLS] makes an export refuse every NFS procedure that did
// not arrive that way.
//
// RFC 9289 itself says a server "cannot utilize the remote TLS peer identity
// to authenticate RPC users": a certificate names a peer, and the server
// cannot know whether that peer is one person or a machine shared by many.
// draft-cel-nfsv4-rpc-tls-othername-04 (an individual draft, September 2026)
// lifts that for certificates that SAY they name a user: an identity otherName
// in the SubjectAltName makes the server execute every AUTH_NONE and AUTH_SYS
// call on that TLS session as that identity, RPCSEC_GSS calls being
// unaffected, and a certificate with more than one such otherName MUST be
// rejected. Its OIDs are still unassigned at IANA ([OIDNFSv4Principal]).
// FreeBSD shipped the idea first under a private OID: rpc.tlsservd(8) -u
// (--certuser) maps the otherName 1.3.6.1.4.1.2238.1.1.1, a UTF8String
// "user@domain", to a user, and exports(5) -tlscertuser makes an export
// require one. [OtherNamePrincipal] reads that encoding
// ([OIDFreeBSDCertUser]) and [Server.SetCertificatePrincipal] applies it.
//
// ⛔ What that identity is worth depends on the CLIENT. On Linux the client
// certificate belongs to a MOUNT, not to a user: the kernel hands the
// handshake to tlshd with the certificate and key named on the mount line
// (keyring serials) or in tlshd.conf, and every user of that machine who
// touches the mount acts as the certificate's identity. That is sound on a
// single-user machine. On a shared one it is not, and the answer there is
// still Kerberos, which authenticates each user separately.
package nfs
