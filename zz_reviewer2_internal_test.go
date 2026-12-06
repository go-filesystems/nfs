package nfs

import "testing"

// A read-only caller holding an authentic handle whose object has since been
// replaced (here: minted for /g with an identity that is not what sits there)
// passes it as LINK's link directory. attrOfC(src) has set Reached; the
// link-dir attrOf answers STALE before mayWrite; who for LINK is the 12 bytes
// after the src handle = length + magic + export-id prefix, the same for every
// directory of the export.
func TestReviewer2LinkStaleLinkDirEndsVictimRun(t *testing.T) {
	fail := true
	s, root, f := rvServer(t, &fail)
	e := s.byPath["/a"]
	var bogus objID
	bogus[0] = 0x5a
	stale := s.handles.Handle(e.id, "/g", bogus)
	rvNow = clockAt(t, 19_400_000)
	rvRun(t, func() Status { return rvLink(t, s, f, root, "n") },
		func() Status { return rvLink(t, s, f, stale, "x") }, StatusStale)
}

// Same, the attacker's link dir being a regular file it may read: ROFS, a
// caller refusal, must leave the run alone (control for the test above).
func TestReviewer2LinkFileAsDirReadOnlyControl(t *testing.T) {
	fail := true
	s, root, f := rvServer(t, &fail)
	rvNow = clockAt(t, 19_500_000)
	rvRun(t, func() Status { return rvLink(t, s, f, root, "n") },
		func() Status { return rvLink(t, s, f, f, "x") }, StatusROFS)
}
