package knock

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func testKey(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

func testClient(profile string, key []byte) Client {
	return Client{
		ID:           "ops",
		Key:          base64.StdEncoding.EncodeToString(key),
		Profile:      profile,
		AllowActions: []string{"ssh"},
	}
}

func TestPacketRoundTripProfiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile Profile
		cfg     string
	}{
		{"standard", ProfileStandard, "standard"},
		{"sm", ProfileSM, "sm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := testKey(7)
			client := testClient(tc.cfg, key)
			lookup := func(id string) (Client, bool) {
				if id == client.ID {
					return client, true
				}
				return Client{}, false
			}
			now := time.Unix(1700000000, 0)
			packet := Packet{Profile: tc.profile, ClientID: client.ID, Timestamp: now, Action: "ssh", Note: "hello"}
			raw, err := Encode(packet, key)
			if err != nil {
				t.Fatal(err)
			}
			got, gotClient, err := Decode(raw, lookup)
			if err != nil {
				t.Fatal(err)
			}
			if got.Action != "ssh" || got.Note != "hello" || got.ClientID != client.ID {
				t.Fatalf("decoded %+v", got)
			}
			if gotClient.ID != client.ID {
				t.Fatalf("client %+v", gotClient)
			}
			if !got.Timestamp.Equal(now) {
				t.Fatalf("timestamp %v", got.Timestamp)
			}
		})
	}
}

func TestPacketTamperAndReplay(t *testing.T) {
	key := testKey(9)
	client := testClient("standard", key)
	lookup := func(id string) (Client, bool) { return client, id == client.ID }
	raw, err := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh"}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	if _, _, err := Decode(raw, lookup); err == nil {
		t.Fatal("tampered packet accepted")
	}

	raw, _ = Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh"}, key)
	cache := NewReplayCache(time.Minute)
	got, _, err := Decode(raw, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if !cache.CheckAndAdd(got.ClientID, got.Nonce) {
		t.Fatal("first nonce rejected")
	}
	if cache.CheckAndAdd(got.ClientID, got.Nonce) {
		t.Fatal("replay accepted")
	}
}

func TestProcessor(t *testing.T) {
	key := testKey(3)
	client := testClient("standard", key)
	var allowed []netip.Addr
	fw := firewallFunc(func(ip netip.Addr, ports []int, ttl time.Duration) error {
		allowed = append(allowed, ip)
		return nil
	})
	var ran bool
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{
			"ssh": {TTL: 600, OpenPorts: []int{22}, Script: "/bin/true"},
		},
		FW:     fw,
		Replay: NewReplayCache(time.Minute),
		Now:    func() time.Time { return time.Unix(1700000000, 0) },
		Window: time.Minute,
		Run: func(context.Context, string, []string) error {
			ran = true
			return nil
		},
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	res, err := p.Handle(raw, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatal(err)
	}
	if !ran || len(allowed) != 1 || res.TTL != 10*time.Minute {
		t.Fatalf("result=%+v ran=%v allowed=%v", res, ran, allowed)
	}
	if _, err := p.Handle(raw, netip.MustParseAddr("10.0.0.5")); err == nil {
		t.Fatal("replay accepted")
	}
}

func TestProcessorRejects(t *testing.T) {
	key := testKey(4)
	client := testClient("standard", key)
	client.AllowCIDRs = []string{"10.0.0.0/8"}
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{"ssh": {TTL: 60, OpenPorts: []int{22}}},
		Replay:  NewReplayCache(time.Minute),
		Now:     func() time.Time { return time.Unix(1700000000, 0) },
		Window:  time.Minute,
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, netip.MustParseAddr("192.168.1.1")); err == nil {
		t.Fatal("cidr rejection failed")
	}

	// Expired packet.
	old, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1600000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(old, netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("timestamp rejection failed")
	}

	// Unknown action.
	bad, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "rm"}, key)
	if _, err := p.Handle(bad, netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("unknown action accepted")
	}
}

type firewallFunc func(netip.Addr, []int, time.Duration) error

func (f firewallFunc) Allow(ip netip.Addr, ports []int, ttl time.Duration) error {
	return f(ip, ports, ttl)
}

func TestScriptFailure(t *testing.T) {
	key := testKey(5)
	client := testClient("standard", key)
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{"ssh": {TTL: 60, OpenPorts: []int{22}, Script: "/bin/false"}},
		Now:     func() time.Time { return time.Unix(1700000000, 0) },
		Run:     func(context.Context, string, []string) error { return errors.New("boom") },
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("script failure accepted")
	}
}
