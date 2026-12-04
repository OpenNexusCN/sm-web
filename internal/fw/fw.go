// Package fw applies wukong's default-deny firewall via nftables or
// iptables+ipset (CentOS 7 fallback). Commands are executed without a shell.
package fw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"wukong/internal/config"
)

// Runner executes an external firewall command.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Manager owns a firewall backend and its rule files.
type Manager struct {
	Backend  string
	Dir      string
	Run      Runner
	LookPath func(string) (string, error)
}

// New returns a manager. backend may be auto, nftables or iptables.
func New(backend, dir string) *Manager {
	return &Manager{
		Backend: backend, Dir: dir,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
		LookPath: exec.LookPath,
	}
}

// BackendName resolves auto to nftables or iptables.
func (m *Manager) BackendName() (string, error) {
	switch m.Backend {
	case "nftables", "iptables":
		return m.Backend, nil
	case "", "auto":
		if m.LookPath != nil {
			if _, err := m.LookPath("nft"); err == nil {
				return "nftables", nil
			}
			if _, err := m.LookPath("iptables"); err == nil {
				if _, err := m.LookPath("ipset"); err == nil {
					return "iptables", nil
				}
			}
		}
		return "", errors.New("no firewall backend found (need nft, or iptables+ipset)")
	default:
		return "", fmt.Errorf("unknown firewall backend %q", m.Backend)
	}
}

// Apply installs the default-deny ruleset. It returns the previous snapshot.
func (m *Manager) Apply(ctx context.Context, cfg config.FirewallConfig, httpPort int) ([]byte, error) {
	backend, err := m.BackendName()
	if err != nil {
		return nil, err
	}
	snap, _ := m.Snapshot(ctx)
	if backend == "nftables" {
		return snap, m.applyNFT(ctx, cfg, httpPort)
	}
	return snap, m.applyIPTables(ctx, cfg, httpPort)
}

// RenderNFT returns the default-deny nftables rules for cfg.
func RenderNFT(cfg config.FirewallConfig, httpPort int) string {
	ports := append([]int{}, cfg.AllowPorts...)
	if httpPort > 0 {
		ports = append(ports, httpPort)
	}
	ports = uniqueInts(ports)
	mgmt := uniqueInts(cfg.ManagementPorts)
	var b strings.Builder
	b.WriteString("table inet wukong {\n")
	b.WriteString("    set allowed_v4 { type ipv4_addr; flags timeout; }\n")
	b.WriteString("    set allowed_v6 { type ipv6_addr; flags timeout; }\n")
	b.WriteString("    set banned_v4 { type ipv4_addr; flags timeout; }\n")
	b.WriteString("    set banned_v6 { type ipv6_addr; flags timeout; }\n")
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority filter; policy drop;\n")
	b.WriteString("        ct state established,related accept\n")
	b.WriteString("        iif lo accept\n")
	b.WriteString("        ip saddr @banned_v4 drop\n")
	b.WriteString("        ip6 saddr @banned_v6 drop\n")
	if len(ports) > 0 {
		fmt.Fprintf(&b, "        tcp dport { %s } accept\n", joinInts(ports))
	}
	if len(mgmt) > 0 {
		fmt.Fprintf(&b, "        ip saddr @allowed_v4 tcp dport { %s } accept\n", joinInts(mgmt))
		fmt.Fprintf(&b, "        ip6 saddr @allowed_v6 tcp dport { %s } accept\n", joinInts(mgmt))
		for _, cidr := range cfg.AllowCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			if p.Addr().Is4() {
				fmt.Fprintf(&b, "        ip saddr %s tcp dport { %s } accept\n", cidr, joinInts(mgmt))
			} else {
				fmt.Fprintf(&b, "        ip6 saddr %s tcp dport { %s } accept\n", cidr, joinInts(mgmt))
			}
		}
	}
	b.WriteString("        icmp type echo-request limit rate 1/second accept\n")
	b.WriteString("        counter log prefix \"wukong-drop \" level info limit rate 10/minute\n")
	b.WriteString("    }\n")
	b.WriteString("    chain forward { type filter hook forward priority filter; policy drop; }\n")
	b.WriteString("    chain output { type filter hook output priority filter; policy accept; }\n")
	b.WriteString("}\n")
	return b.String()
}

func (m *Manager) applyNFT(ctx context.Context, cfg config.FirewallConfig, httpPort int) error {
	if err := os.MkdirAll(m.Dir, 0o750); err != nil {
		return err
	}
	file := filepath.Join(m.Dir, "wukong.nft")
	if err := os.WriteFile(file, []byte(RenderNFT(cfg, httpPort)), 0o600); err != nil {
		return err
	}
	// Replace our table atomically; ignore "table not found".
	_, _ = m.run(ctx, "nft", "delete", "table", "inet", "wukong")
	if _, err := m.run(ctx, "nft", "-f", file); err != nil {
		return fmt.Errorf("nft apply: %w", err)
	}
	return nil
}

func (m *Manager) applyIPTables(ctx context.Context, cfg config.FirewallConfig, httpPort int) error {
	ports := append([]int{}, cfg.AllowPorts...)
	if httpPort > 0 {
		ports = append(ports, httpPort)
	}
	ports = uniqueInts(ports)
	mgmt := uniqueInts(cfg.ManagementPorts)

	for _, name := range []string{"wukong_allowed4", "wukong_banned4"} {
		if _, err := m.run(ctx, "ipset", "create", name, "hash:ip", "timeout", "86400", "-exist"); err != nil {
			return fmt.Errorf("ipset create %s: %w", name, err)
		}
	}
	for _, name := range []string{"wukong_allowed6", "wukong_banned6"} {
		if _, err := m.run(ctx, "ipset", "create", name, "hash:ip", "family", "inet6", "timeout", "86400", "-exist"); err != nil {
			return fmt.Errorf("ipset create %s: %w", name, err)
		}
	}

	// INPUT chain (v4 and v6).
	for _, fam := range []struct {
		cmd string
		is4 bool
	}{
		{"iptables", true},
		{"ip6tables", false},
	} {
		cmd := fam.cmd
		_, _ = m.run(ctx, cmd, "-w", "-N", "WUKONG_INPUT")
		_, _ = m.run(ctx, cmd, "-w", "-F", "WUKONG_INPUT")

		add := func(args ...string) error {
			full := append([]string{"-w", "-A", "WUKONG_INPUT"}, args...)
			if _, err := m.run(ctx, cmd, full...); err != nil {
				return fmt.Errorf("%s add rule: %w", cmd, err)
			}
			return nil
		}
		if err := add("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
			return err
		}
		if err := add("-i", "lo", "-j", "ACCEPT"); err != nil {
			return err
		}
		for _, p := range ports {
			if err := add("-p", "tcp", "--dport", strconv.Itoa(p), "-j", "ACCEPT"); err != nil {
				return err
			}
		}
		if len(mgmt) > 0 {
			if err := add("-m", "set", "--match-set", setFor(fam.is4, "allowed"), "src", "-p", "tcp", "-m", "multiport", "--dports", joinInts(mgmt), "-j", "ACCEPT"); err != nil {
				return err
			}
			for _, cidr := range cfg.AllowCIDRs {
				p, err := netip.ParsePrefix(cidr)
				if err != nil || p.Addr().Is4() != fam.is4 {
					continue
				}
				if err := add("-s", cidr, "-p", "tcp", "-m", "multiport", "--dports", joinInts(mgmt), "-j", "ACCEPT"); err != nil {
					return err
				}
			}
		}
		if err := add("-m", "set", "--match-set", setFor(fam.is4, "banned"), "src", "-j", "DROP"); err != nil {
			return err
		}
		if err := add("-j", "DROP"); err != nil {
			return err
		}
		if _, err := m.run(ctx, cmd, "-w", "-C", "INPUT", "-j", "WUKONG_INPUT"); err != nil {
			if _, err := m.run(ctx, cmd, "-w", "-I", "INPUT", "1", "-j", "WUKONG_INPUT"); err != nil {
				return fmt.Errorf("%s hook input: %w", cmd, err)
			}
		}
		_, _ = m.run(ctx, cmd, "-w", "-P", "INPUT", "DROP")
	}
	return nil
}

// Snapshot captures the current wukong ruleset.
func (m *Manager) Snapshot(ctx context.Context) ([]byte, error) {
	backend, err := m.BackendName()
	if err != nil {
		return nil, err
	}
	if backend == "nftables" {
		out, err := m.run(ctx, "nft", "list", "table", "inet", "wukong")
		if err != nil {
			return nil, nil
		}
		return out, nil
	}
	var s struct {
		IPv4  string `json:"ipv4"`
		IPv6  string `json:"ipv6"`
		IPSet string `json:"ipset"`
	}
	if out, _ := m.run(ctx, "iptables-save"); out != nil {
		s.IPv4 = string(out)
	}
	if out, _ := m.run(ctx, "ip6tables-save"); out != nil {
		s.IPv6 = string(out)
	}
	if out, _ := m.run(ctx, "ipset", "save"); out != nil {
		s.IPSet = string(out)
	}
	return json.Marshal(s)
}

// Rollback restores a snapshot produced by Snapshot.
func (m *Manager) Rollback(ctx context.Context, snap []byte) error {
	backend, err := m.BackendName()
	if err != nil {
		return err
	}
	if len(snap) == 0 {
		// No previous wukong table: remove ours so a failed first apply cannot
		// leave the host in default-deny.
		if backend == "nftables" {
			_, _ = m.run(ctx, "nft", "delete", "table", "inet", "wukong")
			return nil
		}
		return m.removeIPTables(ctx)
	}
	if backend == "nftables" {
		if err := os.MkdirAll(m.Dir, 0o750); err != nil {
			return err
		}
		file := filepath.Join(m.Dir, "rollback.nft")
		if err := os.WriteFile(file, snap, 0o600); err != nil {
			return err
		}
		_, _ = m.run(ctx, "nft", "delete", "table", "inet", "wukong")
		if _, err := m.run(ctx, "nft", "-f", file); err != nil {
			return fmt.Errorf("nft rollback: %w", err)
		}
		return nil
	}
	var s struct {
		IPv4  string `json:"ipv4"`
		IPv6  string `json:"ipv6"`
		IPSet string `json:"ipset"`
	}
	if err := json.Unmarshal(snap, &s); err != nil {
		return err
	}
	writeTemp := func(name, data string) (string, error) {
		f := filepath.Join(m.Dir, name)
		if err := os.MkdirAll(m.Dir, 0o750); err != nil {
			return "", err
		}
		return f, os.WriteFile(f, []byte(data), 0o600)
	}
	if s.IPSet != "" {
		f, err := writeTemp("rollback.ipset", s.IPSet)
		if err != nil {
			return err
		}
		if _, err := m.run(ctx, "ipset", "restore", "-exist", f); err != nil {
			return err
		}
	}
	if s.IPv4 != "" {
		f, err := writeTemp("rollback.iptables", s.IPv4)
		if err != nil {
			return err
		}
		if _, err := m.run(ctx, "iptables-restore", f); err != nil {
			return err
		}
	}
	if s.IPv6 != "" {
		f, err := writeTemp("rollback.ip6tables", s.IPv6)
		if err != nil {
			return err
		}
		if _, err := m.run(ctx, "ip6tables-restore", f); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) removeIPTables(ctx context.Context) error {
	for _, cmd := range []string{"iptables", "ip6tables"} {
		_, _ = m.run(ctx, cmd, "-w", "-D", "INPUT", "-j", "WUKONG_INPUT")
		_, _ = m.run(ctx, cmd, "-w", "-F", "WUKONG_INPUT")
		_, _ = m.run(ctx, cmd, "-w", "-X", "WUKONG_INPUT")
		_, _ = m.run(ctx, cmd, "-w", "-P", "INPUT", "ACCEPT")
	}
	for _, set := range []string{
		"wukong_allowed4", "wukong_banned4",
		"wukong_allowed6", "wukong_banned6",
	} {
		_, _ = m.run(ctx, "ipset", "destroy", set)
	}
	return nil
}

// Allow adds ip to the temporary allow set.
func (m *Manager) Allow(ctx context.Context, ip netip.Addr, ports []int, ttl time.Duration) error {
	backend, err := m.BackendName()
	if err != nil {
		return err
	}
	if !ip.IsValid() {
		return errors.New("invalid ip")
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	secs := int(ttl.Seconds())
	if backend == "nftables" {
		set := "allowed_v4"
		if ip.Is6() {
			set = "allowed_v6"
		}
		_, err := m.run(ctx, "nft", "add", "element", "inet", "wukong", set, "{", ip.String(), "timeout", strconv.Itoa(secs)+"s", "}")
		return err
	}
	set := "wukong_allowed4"
	if ip.Is6() {
		set = "wukong_allowed6"
	}
	_, err = m.run(ctx, "ipset", "add", set, ip.String(), "timeout", strconv.Itoa(secs), "-exist")
	return err
}

// Ban adds ip to the banned set.
func (m *Manager) Ban(ctx context.Context, ip netip.Addr, ttl time.Duration) error {
	backend, err := m.BackendName()
	if err != nil {
		return err
	}
	if !ip.IsValid() {
		return errors.New("invalid ip")
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	secs := int(ttl.Seconds())
	if backend == "nftables" {
		set := "banned_v4"
		if ip.Is6() {
			set = "banned_v6"
		}
		_, err := m.run(ctx, "nft", "add", "element", "inet", "wukong", set, "{", ip.String(), "timeout", strconv.Itoa(secs)+"s", "}")
		return err
	}
	set := "wukong_banned4"
	if ip.Is6() {
		set = "wukong_banned6"
	}
	_, err = m.run(ctx, "ipset", "add", set, ip.String(), "timeout", strconv.Itoa(secs), "-exist")
	return err
}

// Status returns the current ruleset text.
func (m *Manager) Status(ctx context.Context) ([]byte, error) {
	backend, err := m.BackendName()
	if err != nil {
		return nil, err
	}
	if backend == "nftables" {
		return m.run(ctx, "nft", "list", "table", "inet", "wukong")
	}
	return m.run(ctx, "iptables-save")
}

func (m *Manager) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if m.Run == nil {
		return nil, errors.New("runner is nil")
	}
	return m.Run(ctx, name, args...)
}

func setFor(v4 bool, kind string) string {
	if v4 {
		if kind == "allowed" {
			return "wukong_allowed4"
		}
		return "wukong_banned4"
	}
	if kind == "allowed" {
		return "wukong_allowed6"
	}
	return "wukong_banned6"
}

func uniqueInts(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func joinInts(in []int) string {
	parts := make([]string, 0, len(in))
	for _, v := range in {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, ",")
}
