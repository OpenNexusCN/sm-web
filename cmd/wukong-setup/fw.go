package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wukong/internal/config"
	"wukong/internal/fw"
)

type pending struct {
	Snapshot string `json:"snapshot"`
	Deadline int64  `json:"deadline"`
}

func runFW(cmd string, args []string) {
	fs := flag.NewFlagSet("fw "+cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig, "path to wukong.json")
	prefix := fs.String("prefix", defaultPrefix, "installation prefix")
	backend := fs.String("backend", "auto", "auto|nftables|iptables")
	ipStr := fs.String("ip", "", "IP address")
	portsStr := fs.String("ports", "", "comma-separated management ports")
	ttl := fs.Int("ttl", 600, "allow/ban TTL seconds")
	safe := fs.Int("safe-seconds", 600, "auto-rollback window after apply")
	dryRun := fs.Bool("dry-run", false, "print rules without applying")
	snapshot := fs.String("snapshot", "", "watchdog snapshot path")
	deadline := fs.Int64("deadline", 0, "watchdog deadline unix seconds")
	_ = fs.Parse(args)

	dir := filepath.Join(*prefix, "data", "fw")
	m := fw.New(*backend, dir)

	switch cmd {
	case "apply":
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			fatal(err)
		}
		if *dryRun {
			fmt.Print(fw.RenderNFT(cfg.Firewall, cfg.Listen.HTTP))
			return
		}
		snap, err := m.Apply(context.Background(), cfg.Firewall, cfg.Listen.HTTP)
		if err != nil {
			fatal(fmt.Errorf("apply firewall: %w", err))
		}
		if err := os.MkdirAll(dir, 0o750); err != nil {
			fatal(err)
		}
		snapPath := filepath.Join(dir, fmt.Sprintf("snapshot-%d.bin", time.Now().UnixNano()))
		if err := os.WriteFile(snapPath, snap, 0o600); err != nil {
			fatal(err)
		}
		if *safe > 0 {
			p := pending{Snapshot: snapPath, Deadline: time.Now().Add(time.Duration(*safe) * time.Second).Unix()}
			data, _ := json.Marshal(p)
			if err := os.WriteFile(filepath.Join(dir, "pending.json"), data, 0o600); err != nil {
				fatal(err)
			}
			spawnWatchdog(*prefix, snapPath, p.Deadline)
			fmt.Printf("applied; confirm within %ds or auto-rollback: wukong-setup fw confirm\n", *safe)
		} else {
			fmt.Println("applied")
		}
	case "status":
		out, err := m.Status(context.Background())
		if err != nil {
			fatal(err)
		}
		fmt.Print(string(out))
	case "rollback":
		data, err := os.ReadFile(*snapshot)
		if err != nil {
			data, err = latestSnapshot(dir)
		}
		if err != nil {
			fatal(err)
		}
		if err := m.Rollback(context.Background(), data); err != nil {
			fatal(err)
		}
		_ = os.Remove(filepath.Join(dir, "pending.json"))
		fmt.Println("firewall rolled back")
	case "confirm":
		if err := os.Remove(filepath.Join(dir, "pending.json")); err != nil && !os.IsNotExist(err) {
			fatal(err)
		}
		fmt.Println("firewall apply confirmed")
	case "allow":
		ip, err := netip.ParseAddr(*ipStr)
		if err != nil {
			fatal(fmt.Errorf("invalid -ip: %w", err))
		}
		if err := m.Allow(context.Background(), ip, parsePorts(*portsStr), time.Duration(*ttl)*time.Second); err != nil {
			fatal(err)
		}
		fmt.Printf("allowed %s for %ds\n", ip, *ttl)
	case "ban":
		ip, err := netip.ParseAddr(*ipStr)
		if err != nil {
			fatal(fmt.Errorf("invalid -ip: %w", err))
		}
		if err := m.Ban(context.Background(), ip, time.Duration(*ttl)*time.Second); err != nil {
			fatal(err)
		}
		fmt.Printf("banned %s for %ds\n", ip, *ttl)
	case "watchdog":
		watchdog(*prefix, *snapshot, *deadline)
	default:
		fmt.Fprintf(os.Stderr, "unknown fw command %q\n", cmd)
		os.Exit(2)
	}
}

func spawnWatchdog(prefix, snapshot string, deadline int64) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	logPath := filepath.Join(prefix, "logs", "fw-watchdog.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o750)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	cmd := exec.Command(exe, "fw", "watchdog",
		"-prefix", prefix, "-snapshot", snapshot, "-deadline", strconv.FormatInt(deadline, 10))
	cmd.Stdout = f
	cmd.Stderr = f
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Start()
}

func watchdog(prefix, snapshot string, deadline int64) {
	if deadline <= 0 {
		return
	}
	for {
		wait := time.Until(time.Unix(deadline, 0))
		if wait <= 0 {
			break
		}
		time.Sleep(wait)
	}
	dir := filepath.Join(prefix, "data", "fw")
	data, err := os.ReadFile(filepath.Join(dir, "pending.json"))
	if err != nil {
		return // confirmed or already rolled back
	}
	var p pending
	if err := json.Unmarshal(data, &p); err != nil || p.Snapshot != snapshot {
		return
	}
	snap, err := os.ReadFile(snapshot)
	if err != nil {
		return
	}
	m := fw.New("auto", dir)
	if err := m.Rollback(context.Background(), snap); err != nil {
		return
	}
	_ = os.Remove(filepath.Join(dir, "pending.json"))
}

func latestSnapshot(dir string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var latest string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "snapshot-") && strings.HasSuffix(e.Name(), ".bin") {
			if e.Name() > latest {
				latest = e.Name()
			}
		}
	}
	if latest == "" {
		return nil, fmt.Errorf("no firewall snapshot in %s", dir)
	}
	return os.ReadFile(filepath.Join(dir, latest))
}

func parsePorts(s string) []int {
	if s == "" {
		return nil
	}
	var out []int
	for _, p := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n > 0 && n <= 65535 {
			out = append(out, n)
		}
	}
	return out
}
