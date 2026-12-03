package chaos

import (
	"bytes"
	"testing"
	"time"

	"github.com/go-filesystems/nfs/chaos/internal/faultproxy"
	"github.com/go-filesystems/nfs/chaos/internal/nfsclient"
)

// FuzzProxySequence drives idempotent operations (WRITE, SETATTR size, READ)
// through the fault proxy. The first 4 bytes choose the fault mix and the seed;
// every 3 bytes after that are one operation. Whatever the proxy does to the
// bytes on the wire, the file the server holds at the end must equal the model:
// a retransmitted WRITE or SETATTR of the same bytes may not change the result.
// Drop (the client retransmits the same xid) and reorder are on. Duplicates
// (Dup) are NOT: a copy of an older WRITE arriving after a newer one is the
// missing duplicate request cache, go-filesystems/nfs#56; TestIntegrityProxyDuplicates
// puts them on the wire and reports what they do.
func FuzzProxySequence(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 1, 0, 40, 1, 3, 90, 2, 0, 5})
	f.Add([]byte{200, 80, 0, 7, 1, 2, 100, 0, 1, 7, 1, 9, 30})
	f.Add([]byte{255, 255, 10, 1, 1, 15, 199, 1, 0, 1, 2, 4, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 4 || len(data) > 4+3*24 {
			t.Skip()
		}
		frag := float64(data[0]) / 255 * 0.8
		delay := float64(data[1]) / 255 * 0.5
		reset := float64(data[2]%16) / 255 // at most ~6%
		drop := float64(data[2]>>4) / 15 * 0.06
		reorder := float64(data[3]>>4) / 15 * 0.4
		seed := int64(data[3])
		ops := data[4:]

		e := newEnv(t)
		direct, root := e.client(e.addr)
		if _, err := direct.Create(root, "f", true); err != nil {
			t.Fatal(err)
		}
		px, err := faultproxy.Start(e.addr, faultproxy.Config{
			Seed:     seed,
			ToServer: faultproxy.Faults{Fragment: frag, Delay: delay, Reset: reset, Drop: drop, Reorder: reorder, MaxDelay: 2 * time.Millisecond},
			ToClient: faultproxy.Faults{Fragment: frag, Delay: delay, Reset: reset, Drop: drop, Reorder: reorder, MaxDelay: 2 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer px.Close()
		cl := nfsclient.New(px.Addr())
		cl.Timeout = 200 * time.Millisecond // a dropped record costs one timeout
		defer cl.Close()
		pfh, err := cl.Mount("/")
		if err != nil {
			t.Skip("mount lost to an injected reset")
		}
		if pfh, err = cl.Lookup(pfh, "f"); err != nil {
			t.Skip("lookup lost to an injected reset")
		}
		m := &fileModel{files: map[string][]byte{"f": {}}}
		for i := 0; i+3 <= len(ops); i += 3 {
			kind, a, b := ops[i]%3, int(ops[i+1]), int(ops[i+2])
			switch kind {
			case 0:
				off, ln := (a%16)*200, 1+b%250
				d := opData(i, ln)
				if _, err := cl.Write(pfh, uint64(off), 2, d); err != nil {
					t.Skipf("write lost to the proxy: %v", err)
				}
				m.write("f", off, d)
			case 1:
				sz := uint64(a%16) * 200
				if err := cl.Setattr(pfh, nfsclient.Sattr{Size: &sz}); err != nil {
					t.Skipf("setattr lost to the proxy: %v", err)
				}
				m.truncate("f", int(sz))
			default:
				if _, _, err := cl.Read(pfh, uint64(a*10), uint32(1+b)); err != nil {
					t.Skipf("read lost to the proxy: %v", err)
				}
			}
		}
		px.Quiesce()
		if err := sameAsModel(direct, root, m, "f"); err != nil {
			t.Fatalf("%v; %s", err, px.Describe())
		}
	})
}

// FuzzRawRecords sends arbitrary bytes as a connection's whole input. The server
// may answer or close, but must neither crash nor stop serving other clients.
func FuzzRawRecords(f *testing.F) {
	f.Add([]byte{0x80, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 4, 1, 2, 3, 4, 0x80, 0, 0, 1, 9})
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff, 1, 2, 3})
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(nfsclient.Frame(nfsclient.BuildCall(77, nfsclient.ProgNFS, 3, nfsclient.ProcGetattr, []byte{0, 0, 0, 3, 1, 2, 3, 0})))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			t.Skip()
		}
		e := newEnv(t)
		cl, root := e.client(e.addr)
		c, err := nfsclient.Dial(e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SendRaw(data)
		for i := 0; i < 4; i++ {
			_ = c.Raw().SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			if _, err := c.ReadRecord(); err != nil {
				break
			}
		}
		if _, err := cl.Getattr(root); err != nil {
			t.Fatalf("server stopped serving after %d hostile bytes: %v", len(data), err)
		}
	})
}
