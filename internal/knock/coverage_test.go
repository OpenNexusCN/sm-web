package knock

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEncodeValidation(t *testing.T) {
	key := testKey(1)
	cases := []struct {
		name string
		p    Packet
		key  []byte
	}{
		{"short key", Packet{Profile: ProfileStandard, ClientID: "x", Action: "ssh"}, key[:16]},
		{"no client", Packet{Profile: ProfileStandard, Action: "ssh"}, key},
		{"no action", Packet{Profile: ProfileStandard, ClientID: "x"}, key},
		{"bad profile", Packet{Profile: 9, ClientID: "x", Action: "ssh"}, key},
		{"long note", Packet{Profile: ProfileStandard, ClientID: "x", Action: "ssh", Note: strings.Repeat("a", maxNote+1)}, key},
	}
	for _, tc := range cases {
		if _, err := Encode(tc.p, tc.key); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	key := testKey(2)
	client := testClient("standard", key)
	lookup := func(id string) (Client, bool) { return client, id == client.ID }
	raw, err := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh", Timestamp: time.Now()}, key)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, data []byte) {
		t.Helper()
		if _, _, err := Decode(data, lookup); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
	check("short", raw[:10])
	bad := append([]byte(nil), raw...)
	bad[0] = 'X'
	check("magic", bad)
	bad = append([]byte(nil), raw...)
	bad[4] = 9
	check("version", bad)
	bad = append([]byte(nil), raw...)
	bad[5] = 9
	check("profile", bad)
	bad = append([]byte(nil), raw...)
	bad[6] = 0
	check("client len", bad)
	bad = append([]byte(nil), raw...)
	bad[32], bad[33] = 0, 0
	check("cipher len", bad)
	bad = append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0xff
	check("mac", bad)
	if _, _, err := Decode(raw, func(string) (Client, bool) { return Client{}, false }); err == nil {
		t.Fatal("unknown client accepted")
	}
}

func TestProfileMismatch(t *testing.T) {
	key := testKey(3)
	client := testClient("sm", key)
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh"}, key)
	lookup := func(id string) (Client, bool) { return client, id == client.ID }
	if _, _, err := Decode(raw, lookup); err == nil {
		t.Fatal("profile mismatch accepted")
	}
}

func TestReplayExpiry(t *testing.T) {
	c := NewReplayCache(time.Second)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	var n [16]byte
	n[0] = 1
	if !c.CheckAndAdd("a", n) {
		t.Fatal("first add")
	}
	if c.CheckAndAdd("a", n) {
		t.Fatal("duplicate add")
	}
	now = now.Add(2 * time.Second)
	if !c.CheckAndAdd("a", n) {
		t.Fatal("expired nonce rejected")
	}
	if c.Len() != 1 {
		t.Fatalf("len=%d", c.Len())
	}
}

func TestConfigLoad(t *testing.T) {
	dir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(testKey(1))
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"id":"a","key":"`+key+`","profile":"sm","allow_actions":["ssh"],"allow_cidrs":["10.0.0.0/8"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	clients, err := LoadClients(dir)
	if err != nil || len(clients) != 1 {
		t.Fatalf("clients=%v err=%v", clients, err)
	}
	if !clients["a"].ClientAllowsAction("ssh") || clients["a"].ClientAllowsAction("rm") {
		t.Fatal("action allow-list")
	}
	if !AllowedByCIDRs(mustAddr("10.1.2.3"), clients["a"].AllowCIDRs) {
		t.Fatal("cidr allow")
	}
	if AllowedByCIDRs(mustAddr("192.168.1.1"), clients["a"].AllowCIDRs) {
		t.Fatal("cidr reject")
	}

	if clients, err := LoadClients(t.TempDir()); err != nil || len(clients) != 0 {
		t.Fatalf("empty clients dir: %v %v", clients, err)
	}
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "b.json"), []byte(`{"id":"b","key":"bad","profile":"sm"}`), 0o600)
	if _, err := LoadClients(badDir); err == nil {
		t.Fatal("bad key accepted")
	}

	actions := filepath.Join(t.TempDir(), "actions.json")
	_ = os.WriteFile(actions, []byte(`{"actions":{"ssh":{"script":"/bin/true","ttl":60,"timeout":5,"open_ports":[22],"allow_cidrs":["0.0.0.0/0"]}}}`), 0o600)
	if _, err := LoadActions(actions); err != nil {
		t.Fatal(err)
	}
	badActions := filepath.Join(t.TempDir(), "actions.json")
	_ = os.WriteFile(badActions, []byte(`{"actions":{"ssh":{"script":"relative","ttl":60}}}`), 0o600)
	if _, err := LoadActions(badActions); err == nil {
		t.Fatal("relative script accepted")
	}
}

func TestProcessorMore(t *testing.T) {
	key := testKey(6)
	client := testClient("standard", key)
	client.AllowActions = []string{"ssh"}
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{
			"ssh": {TTL: 60, OpenPorts: []int{22}, Script: "/tmp/script.sh"},
		},
		Now:        func() time.Time { return time.Unix(1700000000, 0) },
		ScriptRoot: "/opt/apps/wukong/conf/knock/actions",
		Audit:      func(Event) {},
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, mustAddr("10.0.0.1")); err == nil {
		t.Fatal("script outside root accepted")
	}

	// Action CIDR rejection.
	p.ScriptRoot = ""
	p.Actions["ssh"] = Action{TTL: 60, OpenPorts: []int{22}, AllowCIDRs: []string{"192.168.0.0/16"}}
	raw, _ = Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, mustAddr("10.0.0.1")); err == nil {
		t.Fatal("action cidr rejection failed")
	}

	// Client action rejection.
	client.AllowActions = []string{"other"}
	p.Clients[client.ID] = client
	raw, _ = Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, mustAddr("10.0.0.1")); err == nil {
		t.Fatal("client action rejection failed")
	}
}

func TestCaptureOpenValidation(t *testing.T) {
	if _, err := OpenCapture(0, nil); err == nil {
		t.Fatal("invalid port accepted")
	}
	if _, _, ok := ParseFrame([]byte{1, 2}, 1); ok {
		t.Fatal("short frame accepted")
	}
	if ProfileStandard.String() != "standard" || ProfileSM.String() != "sm" {
		t.Fatal("profile string")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestLoadConfigErrors(t *testing.T) {
	dir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(testKey(1))
	write := func(name, body string) {
		_ = os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	write("bad.json", `{`)
	if _, err := LoadClients(dir); err == nil {
		t.Fatal("bad json accepted")
	}
	dir = t.TempDir()
	write("a.json", `{"id":"a","key":"`+key+`","profile":"sm"}`)
	write("b.json", `{"id":"a","key":"`+key+`","profile":"sm"}`)
	if _, err := LoadClients(dir); err == nil {
		t.Fatal("duplicate accepted")
	}
	dir = t.TempDir()
	write("a.json", `{"id":"a","key":"`+key+`","profile":"sm","allow_cidrs":["bad"]}`)
	if _, err := LoadClients(dir); err == nil {
		t.Fatal("bad cidr accepted")
	}

	ap := filepath.Join(t.TempDir(), "actions.json")
	_ = os.WriteFile(ap, []byte(`{"actions":{}}`), 0o600)
	if _, err := LoadActions(ap); err == nil {
		t.Fatal("empty actions accepted")
	}
	_ = os.WriteFile(ap, []byte(`{"actions":{"bad name":{"script":"/bin/true"}}}`), 0o600)
	if _, err := LoadActions(ap); err == nil {
		t.Fatal("bad action name accepted")
	}
	_ = os.WriteFile(ap, []byte(`{"actions":{"ssh":{"script":"/bin/true","open_ports":[0]}}}`), 0o600)
	if _, err := LoadActions(ap); err == nil {
		t.Fatal("bad port accepted")
	}
	_ = os.WriteFile(ap, []byte(`{"actions":{"ssh":{"script":"/bin/true","allow_cidrs":["bad"]}}}`), 0o600)
	if _, err := LoadActions(ap); err == nil {
		t.Fatal("bad action cidr accepted")
	}
}

func TestCaptureInvalidInterface(t *testing.T) {
	if _, err := OpenCapture(62201, []string{"not-a-real-iface"}); err == nil {
		t.Fatal("invalid interface accepted")
	}
}

func TestProcessorFirewallAndAudit(t *testing.T) {
	key := testKey(8)
	client := testClient("standard", key)
	var events []Event
	var fwCalls int
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{"ssh": {TTL: 60, OpenPorts: []int{22}}},
		FW: firewallFunc(func(netip.Addr, []int, time.Duration) error {
			fwCalls++
			return nil
		}),
		Now:   func() time.Time { return time.Unix(1700000000, 0) },
		Audit: func(e Event) { events = append(events, e) },
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, netip.MustParseAddr("10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	if fwCalls != 1 || len(events) != 1 || !events[0].Accepted {
		t.Fatalf("fwCalls=%d events=%+v", fwCalls, events)
	}

	p.FW = firewallFunc(func(netip.Addr, []int, time.Duration) error { return errBoom })
	raw, _ = Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Timestamp: time.Unix(1700000000, 0), Action: "ssh"}, key)
	if _, err := p.Handle(raw, netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("firewall failure accepted")
	}
}

var errBoom = &boomError{}

type boomError struct{}

func (*boomError) Error() string { return "boom" }

func TestEncodeDefaultsAndBadClientKey(t *testing.T) {
	key := testKey(11)
	raw, err := Encode(Packet{Profile: ProfileStandard, ClientID: "ops", Action: "ssh"}, key)
	if err != nil {
		t.Fatal(err)
	}
	client := Client{ID: "ops", Key: "not-base64", Profile: "standard"}
	if _, _, err := Decode(raw, func(id string) (Client, bool) { return client, id == "ops" }); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestCIDRHelpers(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.1")
	if !AllowedByCIDRs(ip, nil) {
		t.Fatal("empty cidr should allow")
	}
	if AllowedByCIDRs(ip, []string{"bad"}) {
		t.Fatal("bad cidr should not allow")
	}
	if !validID("ops-01") || validID("") || validID("a b") {
		t.Fatal("validID")
	}
}

func TestParseFrameNonUDP(t *testing.T) {
	frame := udpFrame([]byte("x"), 62201, false, false)
	frame[14+9] = 6 // TCP
	if _, _, ok := ParseFrame(frame, 62201); ok {
		t.Fatal("non-UDP accepted")
	}
}

func TestDecodeCipherLenAndKeyBytes(t *testing.T) {
	key := testKey(12)
	client := testClient("standard", key)
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh"}, key)
	bad := append([]byte(nil), raw...)
	bad[32], bad[33] = 0xff, 0xff
	if _, _, err := Decode(bad, func(string) (Client, bool) { return client, true }); err == nil {
		t.Fatal("bad cipher length accepted")
	}
	if _, err := client.KeyBytes(); err != nil {
		t.Fatal(err)
	}
	client.Key = "bad"
	if _, err := client.KeyBytes(); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestLoadActionsDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "actions.json")
	_ = os.WriteFile(p, []byte(`{"actions":{"ssh":{"script":"/bin/true","ttl":60,"open_ports":[22]}}}`), 0o600)
	actions, err := LoadActions(p)
	if err != nil {
		t.Fatal(err)
	}
	if actions["ssh"].Timeout != 30 {
		t.Fatalf("timeout default = %d", actions["ssh"].Timeout)
	}
	_ = os.WriteFile(p, []byte(`{"actions":{"ssh":{"script":"/bin/true","ttl":999999}}}`), 0o600)
	if _, err := LoadActions(p); err == nil {
		t.Fatal("ttl out of range accepted")
	}
}

func TestLoadClientsFilenameFallback(t *testing.T) {
	dir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(testKey(2))
	_ = os.WriteFile(filepath.Join(dir, "ops.json"), []byte(`{"key":"`+key+`","profile":"sm"}`), 0o600)
	clients, err := LoadClients(dir)
	if err != nil || clients["ops"].ID != "ops" {
		t.Fatalf("clients=%v err=%v", clients, err)
	}
}

func TestCaptureClosedAndProfileParse(t *testing.T) {
	var c Capture
	c.Close()
	if _, _, err := c.Read(); err == nil {
		t.Fatal("closed capture read accepted")
	}
	for _, s := range []string{"", "standard", "aes", "sm", "sm4"} {
		if _, err := ParseProfile(s); err != nil {
			t.Fatalf("profile %q: %v", s, err)
		}
	}
	if _, err := ParseProfile("nope"); err == nil {
		t.Fatal("bad profile accepted")
	}
}

func TestProcessorDefaultTTLAndNow(t *testing.T) {
	key := testKey(13)
	client := testClient("standard", key)
	p := &Processor{
		Clients: map[string]Client{client.ID: client},
		Actions: map[string]Action{"ssh": {OpenPorts: []int{22}}},
		Audit:   func(Event) {},
	}
	raw, _ := Encode(Packet{Profile: ProfileStandard, ClientID: client.ID, Action: "ssh"}, key)
	res, err := p.Handle(raw, netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if res.TTL != 10*time.Minute {
		t.Fatalf("default ttl = %s", res.TTL)
	}
}
