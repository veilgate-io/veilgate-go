package veilgate

import (
	"container/list"
	"context"
	"slices"
	"sync"
	"time"
)

// Session is what the store keeps for one tunnel session.
type Session struct {
	Suite         string
	C2S           []byte
	S2C           []byte
	Chan          []byte
	Authenticated bool // true once one record opened: the client proved it knows the token
}

// SessionStore is where tunnel sessions live. MemoryStore serves one process; to share sessions
// between instances implement this interface on a shared store. Every method must be safe for
// concurrent use, and AcceptCounter / NextOutCounter must be atomic.
type SessionStore interface {
	// Create stores a new, not yet authenticated session that expires after pendingTTL.
	Create(ctx context.Context, sid string, s Session, pendingTTL time.Duration) error
	// Find returns the live session, or nil when it does not exist or has expired.
	Find(ctx context.Context, sid string) (*Session, error)
	// AcceptCounter records a request counter. It returns false for a replay (counter at or below
	// the floor, or already seen) and for an unknown session. On success the session becomes
	// authenticated and its lifetime is extended to idleTTL from now. When more than seenMax
	// counters are remembered, the lower half is dropped and the floor is raised.
	AcceptCounter(ctx context.Context, sid string, counter uint64, seenMax int, idleTTL time.Duration) (bool, error)
	// NextOutCounter returns 1, 2, 3 ... for the session, never repeating; 0 when it is gone.
	NextOutCounter(ctx context.Context, sid string) (uint64, error)
	// Delete removes the session.
	Delete(ctx context.Context, sid string) error
	// RecordFailure counts one failed record for the client key and returns the number of
	// failures inside the current window. The window starts with the first failure.
	RecordFailure(ctx context.Context, key string, window time.Duration) (int, error)
	// Failures returns the failures counted inside the current window.
	Failures(ctx context.Context, key string) (int, error)
}

type memEntry struct {
	data      Session
	expiresAt time.Time
	deadline  time.Time // zero: no maximum lifetime
	floor     uint64
	out       uint64
	seen      map[uint64]struct{}
	waiting   *list.Element // position in MemoryStore.pending while not authenticated
}

type memFailure struct {
	count     int
	expiresAt time.Time
}

// Defaults of MemoryStore.
const (
	DefaultMaxLifetime   = 24 * time.Hour
	DefaultMaxPending    = 10000
	memoryStoreSweepStep = 5 * time.Second
)

// MemoryStoreOptions tunes a MemoryStore. The zero value means the defaults.
type MemoryStoreOptions struct {
	// Now replaces the clock, for tests.
	Now func() time.Time
	// MaxLifetime drops a session this long after its handshake, however busy it is; the client
	// then handshakes again. Default 24 hours; negative means no limit.
	MaxLifetime time.Duration
	// MaxPending is how many sessions may wait for their first record at once. A handshake beyond
	// that evicts the oldest waiting one, so a flood of handshakes cannot grow the store.
	// Default 10000; negative means no limit.
	MaxPending int
}

// MemoryStore is the in-process SessionStore.
type MemoryStore struct {
	mu          sync.Mutex
	sessions    map[string]*memEntry
	pending     *list.List // sids that have not authenticated yet, oldest first
	failures    map[string]memFailure
	now         func() time.Time
	maxLifetime time.Duration
	maxPending  int
	sweptAt     time.Time
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore { return NewMemoryStoreWithOptions(MemoryStoreOptions{}) }

// NewMemoryStoreWithClock is NewMemoryStore with a replaceable clock, for tests.
func NewMemoryStoreWithClock(now func() time.Time) *MemoryStore {
	return NewMemoryStoreWithOptions(MemoryStoreOptions{Now: now})
}

// NewMemoryStoreWithOptions returns an empty in-memory store with the given limits.
func NewMemoryStoreWithOptions(o MemoryStoreOptions) *MemoryStore {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxLifetime == 0 {
		o.MaxLifetime = DefaultMaxLifetime
	}
	if o.MaxPending == 0 {
		o.MaxPending = DefaultMaxPending
	}
	return &MemoryStore{
		sessions: map[string]*memEntry{}, pending: list.New(), failures: map[string]memFailure{},
		now: o.Now, maxLifetime: o.MaxLifetime, maxPending: o.MaxPending,
	}
}

func (m *MemoryStore) remove(sid string) {
	if e := m.sessions[sid]; e != nil {
		if e.waiting != nil {
			m.pending.Remove(e.waiting)
		}
		delete(m.sessions, sid)
	}
}

func (m *MemoryStore) live(sid string) *memEntry {
	e := m.sessions[sid]
	if e == nil {
		return nil
	}
	if !e.expiresAt.After(m.now()) {
		m.remove(sid)
		return nil
	}
	return e
}

func (m *MemoryStore) sweep() {
	now := m.now()
	m.sweptAt = now
	for sid, e := range m.sessions {
		if !e.expiresAt.After(now) {
			m.remove(sid)
		}
	}
	for key, f := range m.failures {
		if !f.expiresAt.After(now) {
			delete(m.failures, key)
		}
	}
}

// Create implements SessionStore.
func (m *MemoryStore) Create(_ context.Context, sid string, s Session, pendingTTL time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.sweptAt.IsZero() || now.Sub(m.sweptAt) >= memoryStoreSweepStep {
		m.sweep()
	}
	m.remove(sid)
	e := &memEntry{data: s, expiresAt: now.Add(pendingTTL), seen: map[uint64]struct{}{}}
	if m.maxLifetime > 0 {
		e.deadline = now.Add(m.maxLifetime)
	}
	m.sessions[sid] = e
	if !s.Authenticated {
		e.waiting = m.pending.PushBack(sid)
		if m.maxPending > 0 && m.pending.Len() > m.maxPending {
			m.remove(m.pending.Front().Value.(string))
		}
	}
	return nil
}

// Find implements SessionStore.
func (m *MemoryStore) Find(_ context.Context, sid string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.live(sid)
	if e == nil {
		return nil, nil
	}
	s := e.data
	return &s, nil
}

// AcceptCounter implements SessionStore.
func (m *MemoryStore) AcceptCounter(_ context.Context, sid string, counter uint64, seenMax int, idleTTL time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.live(sid)
	if e == nil || counter <= e.floor {
		return false, nil
	}
	if _, dup := e.seen[counter]; dup {
		return false, nil
	}
	e.seen[counter] = struct{}{}
	if len(e.seen) > seenMax {
		all := make([]uint64, 0, len(e.seen))
		for c := range e.seen {
			all = append(all, c)
		}
		slices.Sort(all)
		drop := all[:seenMax/2]
		for _, c := range drop {
			delete(e.seen, c)
		}
		if len(drop) > 0 {
			e.floor = drop[len(drop)-1]
		}
	}
	e.data.Authenticated = true
	if e.waiting != nil {
		m.pending.Remove(e.waiting)
		e.waiting = nil
	}
	e.expiresAt = m.now().Add(idleTTL)
	if !e.deadline.IsZero() && e.expiresAt.After(e.deadline) {
		e.expiresAt = e.deadline
	}
	return true, nil
}

// NextOutCounter implements SessionStore.
func (m *MemoryStore) NextOutCounter(_ context.Context, sid string) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.live(sid)
	if e == nil {
		return 0, nil
	}
	e.out++
	return e.out, nil
}

// Delete implements SessionStore.
func (m *MemoryStore) Delete(_ context.Context, sid string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remove(sid)
	return nil
}

// RecordFailure implements SessionStore.
func (m *MemoryStore) RecordFailure(_ context.Context, key string, window time.Duration) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	f, ok := m.failures[key]
	if !ok || !f.expiresAt.After(now) {
		f = memFailure{count: 1, expiresAt: now.Add(window)}
	} else {
		f.count++
	}
	m.failures[key] = f
	return f.count, nil
}

// Failures implements SessionStore.
func (m *MemoryStore) Failures(_ context.Context, key string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.failures[key]
	if !ok || !f.expiresAt.After(m.now()) {
		return 0, nil
	}
	return f.count, nil
}

// Len returns the number of live sessions.
func (m *MemoryStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	return len(m.sessions)
}
