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
// back on the way. A procedure that returns has released its own locks, so
// the record is empty and nothing is done.
//
// A record that disagrees with the real lock cannot be turned into a logged
// error, and the unlock below stays as it is: [inflight.FSLock] wraps a
// sync.RWMutex, whose Unlock of an unlocked mutex is a runtime fatal error
// (a throw, not a panic: no recover reaches it), and it offers no way to ask
// whether it is held. A guarded Unlock is therefore not possible, and the
// disagreement is closed at its source instead: the record is set only after
// the lock is taken and cleared before it is released, and the one window that
// leaves the lock (readAt's ReadAt swap) runs no driver code between its
// transitions and restores itself by defer, so no panic can land between a
// record and its lock.
func (s *Server) releasing(p rpc.Proc) rpc.Proc {
	return func(c *rpc.Call) rpc.Status {
		defer func() {
			if c.Held&heldFS != 0 {
				s.unlockFS(c)
			}
			if c.Held&heldFSIO != 0 {
				s.unlockFSIO(c)
			}
		}()
		return p(c)
	}
}
