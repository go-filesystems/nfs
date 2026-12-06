package nfs

import (
	"math/rand/v2"
	"testing"
	"time"
)

// N1: an attacker whose name fails first, is answered, and fails again at once
// must not keep a victim retried every 5 s in JUKEBOX: the answer to one child
// never ends a run another child has failed in.
func TestAnsweredFirstFailerCannotKeepAVictimInJukebox(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 13_000_000)
	dir := []byte("a-dir")
	var got Status
	for i := 0; i < 80; i++ { // 400 s
		replyProc(s, procLookup, dir, "evil", StatusJukebox) // the row follows evil
		got = replyProc(s, procLookup, dir, "victim", StatusJukebox)
		replyProc(s, procLookup, dir, "evil", StatusOK) // and its answer deletes it
		if i >= 7 && got != StatusIO {                  // 35 s in
			t.Fatalf("step %d (%d s): %v, want IO", i, 5*i, got)
		}
		*now = now.Add(5 * time.Second)
	}
}

// N2: a child that failed long ago does not hand its age to a newcomer by a
// takeover: the run is the directory's, continues while it failed less than
// transientForget ago, and is a fresh window after that.
func TestRunAgeIsTheRowsOwn(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 13_100_000)
	dir := []byte("a-dir")
	replyProc(s, procLookup, dir, "old", StatusJukebox)
	*now = now.Add(100 * time.Second)
	if got := replyProc(s, procLookup, dir, "new", StatusJukebox); got != StatusIO {
		t.Errorf("a failure 100 s into a run of the directory: %v, want IO (the run goes on)", got)
	}
	*now = now.Add(transientForget + time.Second)
	if got := replyProc(s, procLookup, dir, "new", StatusJukebox); got != StatusJukebox {
		t.Errorf("a failure after transientForget of silence: %v, want a fresh JUKEBOX", got)
	}
}

// N3: a name that fails every 20 s pins the row, and that is not a hang: every
// caller is answered IO within the window, and the pin ends transientForget
// after the last failure.
func TestAlwaysFailingNameDoesNotHangOthers(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 13_200_000)
	dir := []byte("a-dir")
	var got Status
	for i := 0; i < 30; i++ { // 600 s
		replyProc(s, procLookup, dir, "pin", StatusJukebox)
		got = replyProc(s, procLookup, dir, "victim", StatusJukebox)
		if i >= 2 && got != StatusIO {
			t.Fatalf("step %d: %v, want IO", i, got)
		}
		*now = now.Add(20 * time.Second)
	}
	*now = now.Add(transientForget)
	if got = replyProc(s, procLookup, dir, "victim", StatusJukebox); got != StatusJukebox {
		t.Errorf("after the pin stopped for transientForget: %v, want JUKEBOX", got)
	}
}

// Opus: a child retried every 40 s beside a sibling that fails and is answered
// once per cycle gets IO at its second failure.
func TestSlowRetryBesideAFlappingSiblingGetsIO(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	now := clockAt(t, 13_300_000)
	dir := []byte("a-dir")
	for i := 0; i < 20; i++ {
		replyProc(s, procLookup, dir, "flap", StatusJukebox)
		*now = now.Add(10 * time.Second)
		got := replyProc(s, procLookup, dir, "slow", StatusJukebox)
		if i >= 1 && got != StatusIO {
			t.Fatalf("retry %d: %v, want IO", i, got)
		}
		*now = now.Add(10 * time.Second)
		replyProc(s, procLookup, dir, "flap", StatusOK)
		*now = now.Add(20 * time.Second)
	}
}

// A run that two children have failed in is ended by silence alone, whoever is
// answered; one that a single child failed in is ended by that child's answer.
func TestMultiRunEndsBySilenceOnly(t *testing.T) {
	var tr transients
	now := clockAt(t, 13_400_000)
	k := "dir"
	tr.failingBy(1, k, whoOf("a"))
	tr.recoveredBy(1, k, whoOf("a"))
	if !tr.idle() {
		t.Fatal("a single child's answer left its run")
	}
	tr.failingBy(1, k, whoOf("a"))
	tr.failingBy(1, k, whoOf("b"))
	tr.recoveredBy(1, k, whoOf("a"))
	tr.recoveredBy(1, k, 0)
	tr.recoveredBy(1, k, whoOf("c")) // never failed in this run
	if tr.idle() {
		t.Fatal("an answer ended a run another child is still failing in")
	}
	*now = now.Add(transientForget + time.Second)
	if tr.failingBy(1, k, whoOf("a")) {
		t.Fatal("a failure after transientForget did not start a fresh run")
	}
}

// Property: whatever the other children do (fail, get answered, stay silent,
// nameless or named), a victim retried every p seconds (1..60) gets JUKEBOX for
// no longer than transientWindow after its own first failure. Seeded, so a
// failure replays.
func TestPropertyVictimIsBoundedWhateverOthersDo(t *testing.T) {
	const schedules = 10000
	const horizon = 400 // seconds
	names := []string{"a0", "a1", "a2", "a3", ""}
	now := clockAt(t, 14_000_000)
	base := *now
	for seed := uint64(0); seed < schedules; seed++ {
		r := rand.New(rand.NewPCG(seed, 12))
		var tr transients
		*now = base
		p := 1 + r.IntN(60)
		start := r.IntN(30)
		victim := whoOf("victim")
		attackers := 1 + r.IntN(len(names))
		pFail := 0.1 + 0.9*r.Float64()
		pAnswer := r.Float64()
		pEvent := 0.05 + 0.95*r.Float64()
		var first time.Time
		seen := false
		for sec := 0; sec < horizon; sec++ {
			*now = base.Add(time.Duration(sec) * time.Second)
			victimFirst := r.IntN(2) == 0
			due := sec >= start && (sec-start)%p == 0
			victimStep := func() {
				if !due {
					return
				}
				if !seen {
					seen, first = true, *now
				}
				st := tr.boundBy(1, "dir", victim, StatusJukebox)
				if st == StatusJukebox && now.Sub(first) > transientWindow {
					t.Fatalf("seed %d: victim (every %d s) still JUKEBOX %v after its first failure", seed, p, now.Sub(first))
				}
			}
			if victimFirst {
				victimStep()
			}
			if r.Float64() < pEvent {
				who := whoOf(names[r.IntN(attackers)])
				if r.Float64() < pFail {
					tr.boundBy(1, "dir", who, StatusJukebox)
				}
				if r.Float64() < pAnswer {
					tr.recoveredBy(1, "dir", who)
				}
			}
			if !victimFirst {
				victimStep()
			}
		}
	}
}
