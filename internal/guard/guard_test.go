package guard

import (
	"net/netip"
	"testing"
	"time"
)

func TestThresholdAndCooldown(t *testing.T) {
	tr := New(time.Minute, 3, 5*time.Minute)
	ip := netip.MustParseAddr("10.0.0.5")
	now := time.Unix(1000, 0)
	tr.now = func() time.Time { return now }

	if ban, _ := tr.Observe(ip, 200); ban {
		t.Fatal("2xx must not count")
	}
	for i := 0; i < 2; i++ {
		if ban, _ := tr.Observe(ip, 404); ban {
			t.Fatal("early ban")
		}
	}
	ban, ttl := tr.Observe(ip, 403)
	if !ban || ttl != 5*time.Minute {
		t.Fatalf("ban=%v ttl=%v", ban, ttl)
	}
	if !tr.Banned(ip) {
		t.Fatal("not marked banned")
	}
	if ban, _ := tr.Observe(ip, 500); ban {
		t.Fatal("re-ban during cooldown")
	}
	now = now.Add(6 * time.Minute)
	if tr.Banned(ip) {
		t.Fatal("ban did not expire")
	}
}

func TestWindowExpiry(t *testing.T) {
	tr := New(10*time.Second, 2, time.Minute)
	ip := netip.MustParseAddr("10.0.0.6")
	now := time.Unix(1000, 0)
	tr.now = func() time.Time { return now }
	tr.Observe(ip, 404)
	now = now.Add(11 * time.Second)
	if ban, _ := tr.Observe(ip, 404); ban {
		t.Fatal("old event should have expired")
	}
	if ban, _ := tr.Observe(ip, 404); !ban {
		t.Fatal("threshold not reached")
	}
}
