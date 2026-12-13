package veilgate

import (
	"fmt"
	"testing"
	"time"
)

func newLimitedStore(o MemoryStoreOptions) (*MemoryStore, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	o.Now = clock.now
	return NewMemoryStoreWithOptions(o), clock
}

func mustCreate(t *testing.T, s *MemoryStore, sid string, ttl time.Duration) {
	t.Helper()
	if err := s.Create(bg, sid, Session{Suite: SuiteHybrid768, C2S: []byte{1}}, ttl); err != nil {
		t.Fatal(err)
	}
}

func isLive(s *MemoryStore, sid string) bool {
	got, _ := s.Find(bg, sid)
	return got != nil
}

func TestStoreSessionEndsAtMaxLifetime(t *testing.T) {
	s, clock := newLimitedStore(MemoryStoreOptions{MaxLifetime: 3 * time.Hour})
	mustCreate(t, s, "a", time.Minute)
	for i := uint64(1); i <= 5; i++ { // one record every 30 minutes keeps it from going idle
		mustAccept(t, s, "a", i, 1024, true)
		clock.advance(30 * time.Minute)
	}
	if !isLive(s, "a") {
		t.Fatal("session ended before its maximum lifetime")
	}
	mustAccept(t, s, "a", 6, 1024, true)
	clock.advance(30 * time.Minute) // 3 h old: gone although a record arrived 30 minutes ago
	if isLive(s, "a") {
		t.Fatal("session outlived its maximum lifetime")
	}
	mustAccept(t, s, "a", 7, 1024, false)
	if n, _ := s.NextOutCounter(bg, "a"); n != 0 {
		t.Fatalf("NextOutCounter on an ended session = %d", n)
	}
}

func TestStoreNegativeMaxLifetimeMeansNoLimit(t *testing.T) {
	s, clock := newLimitedStore(MemoryStoreOptions{MaxLifetime: -1})
	mustCreate(t, s, "a", time.Minute)
	for i := uint64(1); i <= 60; i++ {
		mustAccept(t, s, "a", i, 1024, true)
		clock.advance(30 * time.Minute)
	}
	if !isLive(s, "a") {
		t.Fatal("session ended although no maximum lifetime is set")
	}
}

func TestStoreHandshakeFloodEvictsOldestPending(t *testing.T) {
	s, _ := newLimitedStore(MemoryStoreOptions{MaxPending: 3})
	mustCreate(t, s, "live", time.Minute)
	mustAccept(t, s, "live", 1, 1024, true)
	for _, sid := range []string{"p1", "p2", "p3", "p4", "p5"} {
		mustCreate(t, s, sid, time.Minute)
	}
	if n := s.Len(); n != 4 { // "live" and the three newest pending
		t.Fatalf("Len = %d, want 4", n)
	}
	for sid, want := range map[string]bool{"live": true, "p1": false, "p2": false, "p3": true, "p4": true, "p5": true} {
		if isLive(s, sid) != want {
			t.Fatalf("%s live = %v, want %v", sid, !want, want)
		}
	}
	// A session that authenticates leaves the waiting list and is no longer a candidate.
	mustAccept(t, s, "p3", 1, 1024, true)
	for _, sid := range []string{"p6", "p7", "p8"} {
		mustCreate(t, s, sid, time.Minute)
	}
	if !isLive(s, "p3") || isLive(s, "p4") || isLive(s, "p5") {
		t.Fatal("eviction did not follow handshake order among waiting sessions")
	}
}

func TestStoreSweepsOnAnInterval(t *testing.T) {
	s, clock := newLimitedStore(MemoryStoreOptions{MaxPending: -1})
	for i := 0; i < 100; i++ {
		mustCreate(t, s, fmt.Sprintf("s%d", i), time.Second)
	}
	clock.advance(2 * time.Second) // all expired, last sweep 2 s ago
	mustCreate(t, s, "x", time.Second)
	if isLive(s, "s0") {
		t.Fatal("an expired session was served")
	}
	clock.advance(5 * time.Second)
	mustCreate(t, s, "y", time.Second)
	if n := s.Len(); n != 1 {
		t.Fatalf("Len = %d, want 1", n)
	}
}
