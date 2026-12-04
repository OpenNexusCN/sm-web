package fw

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wukong/internal/config"
)

func TestBanIPTables(t *testing.T) {
	m, calls := newManager(t, "iptables")
	if err := m.Ban(context.Background(), netip.MustParseAddr("10.9.8.7"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || !strings.Contains(strings.Join((*calls)[0].args, " "), "wukong_banned4") {
		t.Fatalf("calls=%+v", *calls)
	}
}

func TestBackendAutoIPTables(t *testing.T) {
	m := New("auto", t.TempDir())
	m.LookPath = func(name string) (string, error) {
		if name == "nft" {
			return "", os.ErrNotExist
		}
		return "/usr/sbin/" + name, nil
	}
	got, err := m.BackendName()
	if err != nil || got != "iptables" {
		t.Fatalf("backend=%s err=%v", got, err)
	}
}

func TestSnapshotAndRollbackNFT(t *testing.T) {
	m, calls := newManager(t, "nftables")
	m.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, recorded{name, args})
		if name == "nft" && len(args) > 0 && args[0] == "list" {
			return []byte("table inet wukong { }"), nil
		}
		return nil, nil
	}
	snap, err := m.Snapshot(context.Background())
	if err != nil || string(snap) != "table inet wukong { }" {
		t.Fatalf("snap=%q err=%v", snap, err)
	}
	if err := m.Rollback(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(m.Dir, "rollback.nft"))
	if err != nil || !strings.Contains(string(data), "table inet wukong") {
		t.Fatalf("rollback file: %v", err)
	}
	if err := m.Rollback(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotAndRollbackIPTables(t *testing.T) {
	m := New("iptables", t.TempDir())
	m.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "iptables-save":
			return []byte("*filter\nCOMMIT\n"), nil
		case "ip6tables-save":
			return []byte("*filter\nCOMMIT\n"), nil
		case "ipset":
			if len(args) > 0 && args[0] == "save" {
				return []byte("create wukong_allowed4 hash:ip\n"), nil
			}
		}
		return nil, nil
	}
	snap, err := m.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "rollback.iptables")); err != nil {
		t.Fatal(err)
	}
	if err := m.Rollback(context.Background(), []byte("%%bad")); err == nil {
		t.Fatal("bad snapshot accepted")
	}
}

func TestStatusAndErrors(t *testing.T) {
	m, _ := newManager(t, "nftables")
	m.Run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("rules"), nil
	}
	if out, err := m.Status(context.Background()); err != nil || string(out) != "rules" {
		t.Fatalf("status=%q err=%v", out, err)
	}
	if err := m.Allow(context.Background(), netip.Addr{}, nil, time.Minute); err == nil {
		t.Fatal("invalid ip accepted")
	}
	if _, err := m.BackendName(); err != nil {
		t.Fatal(err)
	}
	m2 := New("bogus", t.TempDir())
	if _, err := m2.BackendName(); err == nil {
		t.Fatal("bogus backend accepted")
	}
}

func TestApplyErrors(t *testing.T) {
	m := New("nftables", t.TempDir())
	m.Run = func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("boom")
	}
	_, err := m.Apply(context.Background(), config.FirewallConfig{
		Backend: "nftables", DefaultPolicy: "drop", AllowPorts: []int{443}, ManagementPorts: []int{22},
	}, 0)
	if err == nil {
		t.Fatal("expected apply error")
	}
}

func TestRollbackEmptyIPTables(t *testing.T) {
	m, calls := newManager(t, "iptables")
	if err := m.Rollback(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range *calls {
		joined += c.name + " " + strings.Join(c.args, " ") + "\n"
	}
	for _, want := range []string{"iptables -w -X WUKONG_INPUT", "ipset destroy wukong_allowed4"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
}
