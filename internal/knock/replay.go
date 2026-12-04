package knock

import (
	"encoding/hex"
	"sync"
	"time"
)

// ReplayCache remembers (client, nonce) pairs for a time window.
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ttl  time.Duration
	now  func() time.Time
}

// NewReplayCache creates a cache that keeps entries for ttl.
func NewReplayCache(ttl time.Duration) *ReplayCache {
	return &ReplayCache{seen: make(map[string]time.Time), ttl: ttl, now: time.Now}
}

// CheckAndAdd returns false if the nonce was already seen within ttl.
func (c *ReplayCache) CheckAndAdd(clientID string, nonce [16]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, t := range c.seen {
		if now.Sub(t) > c.ttl {
			delete(c.seen, k)
		}
	}
	key := clientID + ":" + hex.EncodeToString(nonce[:])
	if _, ok := c.seen[key]; ok {
		return false
	}
	c.seen[key] = now
	return true
}

// Len returns the current number of remembered nonces (for tests).
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
