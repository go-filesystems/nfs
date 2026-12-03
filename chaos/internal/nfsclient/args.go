package nfsclient

import "github.com/go-filesystems/nfs/xdr"

// SymlinkArgs encodes SYMLINK (dir, name, sattr3, target).
func SymlinkArgs(dir FH, name, target string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	putSattr(e, Sattr{})
	e.String(target)
	return e.Bytes()
}

// LinkArgs encodes LINK (file, dir, name).
func LinkArgs(file, dir FH, name string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, file)
	putFH(e, dir)
	e.String(name)
	return e.Bytes()
}

// MknodFifoArgs encodes MKNOD of a FIFO (ftype3 NF3FIFO = 7).
func MknodFifoArgs(dir FH, name string) []byte {
	e := xdr.NewEncoder(nil)
	putFH(e, dir)
	e.String(name)
	e.Uint32(7)
	putSattr(e, Sattr{})
	return e.Bytes()
}

// StatusOf returns the leading nfsstat3 of a reply.
func StatusOf(res []byte) uint32 {
	st, _ := xdr.NewDecoder(res).Uint32()
	return st
}
