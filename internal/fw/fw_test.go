package fw

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wukong/internal/config"
)

type recorded struct {
	name string
	args []string
}

func newManager(t *testing.T, backend string) (*Manager, *[]recorded) {
	t.Helper()
	var calls []recorded
	m := New(backend, t.TempDir())
	m.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, recorded{name, args})
		return nil, nil
	}
	return m, &calls
}

func TestNFTRules(t *testing.T) {
	m, calls := newManager(t, "nftables")
	cfg := config.FirewallConfig{
		Backend: "nftables", DefaultPolicy: "drop",
		AllowPorts: []int{443, 80}, ManagementPorts: []int{22},
		AllowCIDRs: []string{"10.0.0.0/8", "fd00::/8"},
	}
	if _, err := m.Apply(context.Background(), cfg, 80); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(m.Dir, "wukong.nft"))
	if err != nil {
		t.Fatal(err)
	}
	rules := string(data)
	for _, want := range []string{
		"policy drop;",
		"tcp dport { 80,443 } accept",
		"ip saddr @allowed_v4 tcp dport { 22 } accept",
		"ip6 saddr @allowed_v6 tcp dport { 22 } accept",
		"ip saddr @banned_v4 drop",
		"ip saddr 10.0.0.0/8 tcp dport { 22 } accept",
		"ip6 saddr fd00::/8 tcp dport { 22 } accept",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q:\n%s", want, rules)
		}
	}
	foundApply := false
	for _, c := range *calls {
		if c.name == "nft" && len(c.args) >= 2 && c.args[0] == "-f" {
			foundApply = true
		}
	}
	if !foundApply {
		t.Fatal("nft -f not called")
	}
}

func TestAllowBanNFT(t *testing.T) {
	m, calls := newManager(t, "nftables")
	ip := netip.MustParseAddr("10.1.2.3")
	if err := m.Allow(context.Background(), ip, []int{22}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := m.Ban(context.Background(), ip, time.Minute); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range *calls {
		joined += c.name + " " + strings.Join(c.args, " ") + "\n"
	}
	for _, want := range []string{
		"nft add element inet wukong allowed_v4 { 10.1.2.3 timeout 60s }",
		"nft add element inet wukong banned_v4 { 10.1.2.3 timeout 60s }",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
}

func TestAllowIPTables(t *testing.T) {
	m, calls := newManager(t, "iptables")
	if err := m.Allow(context.Background(), netip.MustParseAddr("fd00::1"), []int{22}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(*calls) == 0 || (*calls)[0].name != "ipset" {
		t.Fatalf("calls: %+v", *calls)
	}
	args := strings.Join((*calls)[0].args, " ")
	if !strings.Contains(args, "wukong_allowed6") || !strings.Contains(args, "fd00::1") {
		t.Fatalf("args: %s", args)
	}
}

func TestApplyIPTables(t *testing.T) {
	m, calls := newManager(t, "iptables")
	cfg := config.FirewallConfig{
		Backend: "iptables", DefaultPolicy: "drop",
		AllowPorts: []int{443}, ManagementPorts: []int{22},
		AllowCIDRs: []string{"127.0.0.1/32"},
	}
	if _, err := m.Apply(context.Background(), cfg, 0); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range *calls {
		joined += c.name + " " + strings.Join(c.args, " ") + "\n"
	}
	for _, want := range []string{
		"ipset create wukong_allowed4",
		"iptables -w -A WUKONG_INPUT -p tcp --dport 443 -j ACCEPT",
		"iptables -w -A WUKONG_INPUT -m set --match-set wukong_allowed4 src",
		"iptables -w -P INPUT DROP",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
}

func TestBackendAuto(t *testing.T) {
	m := New("auto", t.TempDir())
	m.LookPath = func(name string) (string, error) {
		if name == "nft" {
			return "/usr/sbin/nft", nil
		}
		return "", os.ErrNotExist
	}
	if got, err := m.BackendName(); err != nil || got != "nftables" {
		t.Fatalf("backend=%s err=%v", got, err)
	}
	m.LookPath = func(string) (string, error) { return "", os.ErrNotExist }
	if _, err := m.BackendName(); err == nil {
		t.Fatal("expected no backend error")
	}
}

func TestSnapshotEmptyWhenNoTable(t *testing.T) {
	m := New("nftables", t.TempDir())
	m.Run = func(context.Context, string, ...string) ([]byte, error) {
		return nil, os.ErrNotExist
	}
	snap, err := m.Snapshot(context.Background())
	if err != nil || snap != nil {
		t.Fatalf("snap=%q err=%v", snap, err)
	}
}
