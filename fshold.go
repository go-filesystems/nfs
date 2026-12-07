package nfs

import "github.com/go-filesystems/nfs/rpc"

// What a call holds of [Server.fsmu], recorded in [rpc.Call.Held].
const (
	heldFS   uint32 = 1 << iota // Lock: exclusive
	heldFSIO                    // LockIO: shared
)

// lockFS takes fsmu exclusively for the call and records the hold, so that
// [Server.releasing] can let go of it if the procedure unwinds by panic.
//
// ⛔ A procedure takes the lock through lockFS/lockFSIO, never through
// s.fsmu.Lock(): a bare Lock has no record, and a panic while it is held (a
// driver's typed-nil error met by errors.Is, say) would leave the lock held
// for every later call and hang [Server.Close]. TestFsmuIsTakenThroughTheCall
// refuses a bare Lock.
func (s *Server) lockFS(c *rpc.Call) {
	s.fsmu.Lock()
	c.Held |= heldFS
}

// unlockFS is the release that matches lockFS. The record is cleared first: a
// second Unlock would be a fatal error, not a panic.
func (s *Server) unlockFS(c *rpc.Call) {
	c.Held &^= heldFS
	s.fsmu.Unlock()
}

// lockFSIO is lockFS for the shared side.
func (s *Server) lockFSIO(c *rpc.Call) {
	s.fsmu.LockIO()
	c.Held |= heldFSIO
}

// unlockFSIO is the release that matches lockFSIO.
func (s *Server) unlockFSIO(c *rpc.Call) {
	c.Held &^= heldFSIO
	s.fsmu.UnlockIO()
}

// releasing wraps a procedure so that a panic out of it releases the locks the
// call still holds. It does not recover: the panic goes on to the rpc layer,
// which answers SYSTEM_ERR with the original stack, and only the lock is put
// back on the way. The normal path is untouched; a procedure that returns
// releases its own locks.
func (s *Server) releasing(p rpc.Proc) rpc.Proc {
	return func(c *rpc.Call) rpc.Status {
		returned := false
		defer func() {
			if returned {
				return
			}
			if c.Held&heldFS != 0 {
				s.unlockFS(c)
			}
			if c.Held&heldFSIO != 0 {
				s.unlockFSIO(c)
			}
		}()
		st := p(c)
		returned = true
		return st
	}
}
