package nfs

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// E1: an attacker that fills the table (evicting the victim's row) and then gets
// ONE of its own rows answered leaves the table not full when the victim
// retries. The victim must not be handed a fresh window by that: the watermark
// of the eviction applies full table or not.
func TestEvictThenUnfillDoesNotRestartTheVictim(t *testing.T) {
	var tr transients
	now := clockAt(t, 15_000_000)
	base := *now
	victim, evil := whoOf("victim"), whoOf("evil")
	var got Status
	for i := 0; i < 80; i++ { // 400 s, a retry every 5 s
		*now = base.Add(time.Duration(5*i) * time.Second)
		for k := 0; k < transientMax; k++ { // the last one misses a full table
			tr.boundBy(1, fmt.Sprintf("evil%d", k), evil, StatusJukebox)
		}
		tr.recoveredBy(1, "evil0", evil) // one answer: the table is no longer full
		got = tr.boundBy(1, "victim-dir", victim, StatusJukebox)
		if i >= 7 && got != StatusIO { // 35 s in
			t.Fatalf("step %d (%d s): %v, want IO", i, 5*i, got)
		}
	}
}

// The forget branch of failingBy starts a fresh run: the first child and the
// multi flag are the new caller's, so its own answer ends the run.
func TestForgottenRunStartsAsASingleChildRun(t *testing.T) {
	var tr transients
	now := clockAt(t, 15_100_000)
	tr.failingBy(1, "dir", whoOf("a"))
	tr.failingBy(1, "dir", whoOf("b")) // multi
	*now = now.Add(transientForget + time.Second)
	tr.failingBy(1, "dir", whoOf("c")) // a fresh run of c alone
	tr.recoveredBy(1, "dir", whoOf("c"))
	if !tr.idle() {
		t.Fatal("the answer to the only child of a fresh run left the run")
	}
}

// Property under eviction: a small table, many keys, two procedures, silences
// beyond transientForget, and the victim answered at times. Whatever the
// attackers do, a victim retried at least every 290 s gets JUKEBOX for no longer
// than transientWindow after the first failure of its current run (a run ends
// when its row is removed by an answer).
func TestPropertyVictimIsBoundedUnderEviction(t *testing.T) {
	const schedules = 10000
	const horizon = 900 // seconds
	now := clockAt(t, 16_000_000)
	base := *now
	procs := []string{"lookup", "create"}
	evicting := 0 // schedules in which the small table really overflowed
	defer func() {
		if evicting < schedules/4 {
			t.Errorf("only %d of %d schedules evicted a row: the generator does not exercise eviction", evicting, schedules)
		}
	}()
	for seed := uint64(0); seed < schedules; seed++ {
		r := rand.New(rand.NewPCG(seed, 13))
		tr := transients{max: 2 + r.IntN(6)}
		*now = base
		nKeys := 1 + r.IntN(3*tr.max)
		pe := 0.02 + 0.98*r.Float64()
		pFail := r.Float64()
		pAnswer := r.Float64()
		pVictimAnswer := 0.2 * r.Float64()
		period := [2]int{1 + r.IntN(290), 1 + r.IntN(60)}
		var first, last [2]time.Time
		var seen [2]bool
		silentUntil, silentFrom := -1, -1
		if r.IntN(2) == 0 { // attackers go quiet for more than transientForget
			silentFrom = r.IntN(300)
			silentUntil = silentFrom + int(transientForget/time.Second) + 1 + r.IntN(100)
		}
		for sec := 0; sec < horizon; sec++ {
			*now = base.Add(time.Duration(sec) * time.Second)
			quiet := sec >= silentFrom && sec < silentUntil
			for ev := r.IntN(4); ev > 0 && !quiet && r.Float64() < pe; ev-- {
				who := whoOf(fmt.Sprintf("a%d", r.IntN(3)))
				key := fmt.Sprintf("%s%d", procs[r.IntN(2)], r.IntN(nKeys))
				if r.Float64() < pFail {
					tr.boundBy(1, key, who, StatusJukebox)
				}
				if r.Float64() < pAnswer {
					tr.recoveredBy(1, key, who)
				}
			}
			for v := range procs {
				if sec%period[v] != 0 {
					continue
				}
				key := "victim-" + procs[v]
				who := whoOf("victim")
				if r.Float64() < pVictimAnswer {
					tr.recoveredBy(1, key, who)
					if _, ok := tr.since[keyOf(1, key)]; !ok {
						seen[v] = false // its run ended
					}
					continue
				}
				if seen[v] && now.Sub(last[v]) > transientForget {
					seen[v] = false // silent for long: a fresh run by design
				}
				if !seen[v] {
					seen[v], first[v] = true, *now
				}
				last[v] = *now
				st := tr.boundBy(1, key, who, StatusJukebox)
				if st == StatusJukebox && now.Sub(first[v]) > transientWindow {
					t.Fatalf("seed %d: victim %s (every %d s) still JUKEBOX %v after its first failure",
						seed, procs[v], period[v], now.Sub(first[v]))
				}
			}
			if len(tr.since) > tr.max {
				t.Fatalf("seed %d: %d rows in a table of %d", seed, len(tr.since), tr.max)
			}
		}
		if !tr.overflowAt.IsZero() {
			evicting++
		}
	}
}
