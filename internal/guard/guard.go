// Package guard turns repeated 4xx/5xx responses into temporary IP bans.
package guard

import (
	"net/netip"
	"sync"
	"time"
)

// Tracker counts failures per IP inside a sliding window.
type Tracker struct {
	Window time.Duration
	Hits   int
	TTL    time.Duration

	mu     sync.Mutex
	events map[string][]time.Time
	banned map[string]time.Time
	now    func() time.Time
}

// New creates a tracker. Hits <= 0 disables banning.
func New(window time.Duration, hits int, ttl time.Duration) *Tracker {
	if window <= 0 {
		window = time.Minute
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	return &Tracker{
		Window: window, Hits: hits, TTL: ttl,
		events: make(map[string][]time.Time),
		banned: make(map[string]time.Time),
		now:    time.Now,
	}
}

// Observe records a response. It returns true when the IP should be banned,
// along with the ban TTL.
func (t *Tracker) Observe(ip netip.Addr, status int) (bool, time.Duration) {
	if !ip.IsValid() || status < 400 || t.Hits <= 0 {
		return false, 0
	}
	key := ip.String()
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()

	if until, ok := t.banned[key]; ok {
		if now.Before(until) {
			return false, 0
		}
		delete(t.banned, key)
	}
	cutoff := now.Add(-t.Window)
	events := t.events[key]
	kept := events[:0]
	for _, at := range events {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	kept = append(kept, now)
	t.events[key] = kept
	if len(kept) >= t.Hits {
		t.events[key] = nil
		t.banned[key] = now.Add(t.TTL)
		return true, t.TTL
	}
	return false, 0
}

// Banned reports whether ip is currently banned by this tracker.
func (t *Tracker) Banned(ip netip.Addr) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	until, ok := t.banned[ip.String()]
	return ok && t.now().Before(until)
}
