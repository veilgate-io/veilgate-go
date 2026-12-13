package veilgate

import (
	"context"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestStore() (*MemoryStore, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	return NewMemoryStoreWithClock(clock.now), clock
}

var bg = context.Background()

func mustAccept(t *testing.T, s *MemoryStore, sid string, counter uint64, seenMax int, want bool) {
	t.Helper()
	got, err := s.AcceptCounter(bg, sid, counter, seenMax, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("AcceptCounter(%d) = %v, want %v", counter, got, want)
	}
}

func TestStorePendingSessionExpires(t *testing.T) {
	s, clock := newTestStore()
	if err := s.Create(bg, "a", Session{Suite: SuiteHybrid768, C2S: []byte{1}}, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Find(bg, "a")
	if got == nil || got.Authenticated || got.Suite != SuiteHybrid768 {
		t.Fatalf("unexpected session %+v", got)
	}
	clock.advance(59 * time.Second)
	if got, _ := s.Find(bg, "a"); got == nil {
		t.Fatal("expired too early")
	}
	clock.advance(time.Second) // exactly at the deadline: gone
	if got, _ := s.Find(bg, "a"); got != nil {
		t.Fatal("pending session outlived its TTL")
	}
	if ok, _ := s.AcceptCounter(bg, "a", 1, 1024, time.Hour); ok {
		t.Fatal("accepted a counter for an expired session")
	}
	if n, _ := s.NextOutCounter(bg, "a"); n != 0 {
		t.Fatal("out counter for an expired session")
	}
	if s.Len() != 0 {
		t.Fatal("expired session still counted")
	}
}

func TestStoreAcceptAuthenticatesAndExtendsIdleTTL(t *testing.T) {
	s, clock := newTestStore()
	_ = s.Create(bg, "a", Session{}, time.Minute)
	mustAccept(t, s, "a", 1, 1024, true)
	if got, _ := s.Find(bg, "a"); got == nil || !got.Authenticated {
		t.Fatal("session not marked authenticated")
	}
	clock.advance(30 * time.Minute) // far past the pending TTL, inside the idle TTL
	if got, _ := s.Find(bg, "a"); got == nil {
		t.Fatal("authenticated session expired with the pending TTL")
	}
	mustAccept(t, s, "a", 2, 1024, true) // use renews the idle TTL
	clock.advance(59 * time.Minute)
	if got, _ := s.Find(bg, "a"); got == nil {
		t.Fatal("idle TTL was not renewed by use")
	}
	clock.advance(time.Minute)
	if got, _ := s.Find(bg, "a"); got != nil {
		t.Fatal("idle session did not expire")
	}
}

func TestStoreReplayWindow(t *testing.T) {
	s, _ := newTestStore()
	_ = s.Create(bg, "a", Session{}, time.Minute)
	mustAccept(t, s, "a", 0, 8, false) // counters start at 1; 0 is at the floor
	mustAccept(t, s, "a", 5, 8, true)
	mustAccept(t, s, "a", 5, 8, false) // replay
	mustAccept(t, s, "a", 3, 8, true)  // out of order is fine
	mustAccept(t, s, "a", 3, 8, false)
	mustAccept(t, s, "a", 1, 8, true)
	mustAccept(t, s, "a", 2, 8, true)
	mustAccept(t, s, "a", 4, 8, true)
	mustAccept(t, s, "a", 6, 8, true)
	mustAccept(t, s, "a", 7, 8, true)
	mustAccept(t, s, "a", 8, 8, true) // 8 remembered: the window is full, nothing dropped yet
	mustAccept(t, s, "a", 1, 8, false)
	// The 9th counter overflows the window: the lower half (1..4) is dropped, floor becomes 4.
	mustAccept(t, s, "a", 9, 8, true)
	for c := uint64(1); c <= 4; c++ {
		mustAccept(t, s, "a", c, 8, false) // at or below the floor
	}
	for c := uint64(5); c <= 9; c++ {
		mustAccept(t, s, "a", c, 8, false) // still remembered
	}
	mustAccept(t, s, "a", 10, 8, true)
	mustAccept(t, s, "a", ^uint64(0), 8, true) // the largest counter is a counter like any other
	mustAccept(t, s, "a", ^uint64(0), 8, false)
}

func TestStoreOutCountersNeverRepeat(t *testing.T) {
	s, _ := newTestStore()
	_ = s.Create(bg, "a", Session{}, time.Minute)
	_ = s.Create(bg, "b", Session{}, time.Minute)
	const workers, each = 16, 200
	seen := make(chan uint64, workers*each)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				n, _ := s.NextOutCounter(bg, "a")
				seen <- n
			}
		}()
	}
	wg.Wait()
	close(seen)
	got := map[uint64]bool{}
	for n := range seen {
		if n == 0 || n > workers*each || got[n] {
			t.Fatalf("counter %d repeated or out of range", n)
		}
		got[n] = true
	}
	if n, _ := s.NextOutCounter(bg, "b"); n != 1 {
		t.Fatalf("sessions share a counter: got %d", n)
	}
	if n, _ := s.NextOutCounter(bg, "missing"); n != 0 {
		t.Fatal("counter for a missing session")
	}
}

func TestStoreDelete(t *testing.T) {
	s, _ := newTestStore()
	_ = s.Create(bg, "a", Session{}, time.Minute)
	_ = s.Delete(bg, "a")
	if got, _ := s.Find(bg, "a"); got != nil {
		t.Fatal("deleted session found")
	}
	if err := s.Delete(bg, "a"); err != nil {
		t.Fatal(err)
	}
}

func TestStoreFindReturnsACopy(t *testing.T) {
	s, _ := newTestStore()
	_ = s.Create(bg, "a", Session{}, time.Minute)
	got, _ := s.Find(bg, "a")
	got.Authenticated = true
	if again, _ := s.Find(bg, "a"); again.Authenticated {
		t.Fatal("Find exposes the stored session")
	}
}

func TestStoreFailureWindow(t *testing.T) {
	s, clock := newTestStore()
	if n, _ := s.Failures(bg, "ip"); n != 0 {
		t.Fatal("failures before any")
	}
	for want := 1; want <= 3; want++ {
		if n, _ := s.RecordFailure(bg, "ip", 10*time.Minute); n != want {
			t.Fatalf("failure %d counted as %d", want, n)
		}
		clock.advance(time.Minute)
	}
	if n, _ := s.Failures(bg, "other"); n != 0 {
		t.Fatal("failures leak between clients")
	}
	// The window starts with the first failure and is not extended by later ones.
	clock.advance(6 * time.Minute)
	if n, _ := s.Failures(bg, "ip"); n != 3 {
		t.Fatalf("got %d failures inside the window", n)
	}
	clock.advance(time.Minute)
	if n, _ := s.Failures(bg, "ip"); n != 0 {
		t.Fatalf("got %d failures after the window", n)
	}
	if n, _ := s.RecordFailure(bg, "ip", 10*time.Minute); n != 1 {
		t.Fatalf("a new window starts at 1, got %d", n)
	}
}

func TestStoreSweepsOnCreate(t *testing.T) {
	s, clock := newTestStore()
	_ = s.Create(bg, "old", Session{}, time.Minute)
	_, _ = s.RecordFailure(bg, "ip", time.Minute)
	clock.advance(2 * time.Minute)
	_ = s.Create(bg, "new", Session{}, time.Minute)
	s.mu.Lock()
	sessions, failures := len(s.sessions), len(s.failures)
	s.mu.Unlock()
	if sessions != 1 || failures != 0 {
		t.Fatalf("after sweep: %d sessions, %d failure entries", sessions, failures)
	}
}
