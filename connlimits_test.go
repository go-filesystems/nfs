package nfs

import "testing"

// The limits an operator sets reach the RPC server, each in its own field: a
// record budget that silently stayed at its default would be a bound the
// operator believes in and does not have.
func TestSetConnLimitsReachesTheRPCServer(t *testing.T) {
	s, _ := New()
	err := s.SetConnLimits(ConnLimits{MaxConns: 3, MaxInFlight: 5, MaxInFlightTotal: 7, MaxRecordBytes: 11 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.rpcsrv.MaxConns; got != 3 {
		t.Errorf("MaxConns = %d, want 3", got)
	}
	if got := s.rpcsrv.MaxInFlight; got != 5 {
		t.Errorf("MaxInFlight = %d, want 5", got)
	}
	if got := s.rpcsrv.MaxInFlightTotal; got != 7 {
		t.Errorf("MaxInFlightTotal = %d, want 7", got)
	}
	if got := s.rpcsrv.MaxRecordBytes; got != 11<<20 {
		t.Errorf("MaxRecordBytes = %d, want %d", got, 11<<20)
	}
}
