// Command wukong-knockd is the SPA knock daemon. It sniffs UDP packets on a
// closed port via AF_PACKET, authenticates them, runs an action script and
// opens the source IP in the firewall for a limited time.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"wukong/internal/config"
	"wukong/internal/fw"
	"wukong/internal/knock"
)

func main() {
	cfgPath := flag.String("config", "/opt/apps/wukong/conf/wukong.json", "gateway config")
	actionsPath := flag.String("actions", "", "actions.json path")
	clientsDir := flag.String("clients", "", "clients.d directory")
	port := flag.Int("port", 0, "override knock UDP port")
	interfaces := flag.String("interfaces", "", "comma-separated interface list")
	auditPath := flag.String("audit", "/opt/apps/wukong/logs/knock.log", "audit log path")
	scriptRoot := flag.String("script-root", "/opt/apps/wukong/conf/knock/actions", "allowed action script root")
	check := flag.Bool("check", false, "validate configuration and exit")
	noFW := flag.Bool("no-firewall", false, "do not touch the firewall (testing)")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	k := cfg.Knock
	if !k.Enabled {
		fatal(fmt.Errorf("knock is disabled in %s", *cfgPath))
	}
	if *port != 0 {
		k.Port = *port
	}
	if *interfaces != "" {
		k.Interfaces = strings.Split(*interfaces, ",")
	}
	if *actionsPath != "" {
		k.ActionsFile = *actionsPath
	}
	if *clientsDir != "" {
		k.ClientsDir = *clientsDir
	}

	actions, err := knock.LoadActions(k.ActionsFile)
	if err != nil {
		fatal(err)
	}
	clients, err := knock.LoadClients(k.ClientsDir)
	if err != nil {
		fatal(err)
	}

	var fwm *fw.Manager
	if !*noFW {
		fwm = fw.New(cfg.Firewall.Backend, "/opt/apps/wukong/data/fw")
		if _, err := fwm.BackendName(); err != nil {
			fatal(err)
		}
	}

	audit, err := newAudit(*auditPath)
	if err != nil {
		fatal(err)
	}
	defer audit.Close()

	proc := &knock.Processor{
		Clients:    clients,
		Actions:    actions,
		Replay:     knock.NewReplayCache(2 * time.Duration(k.Window) * time.Second),
		Now:        time.Now,
		Window:     time.Duration(k.Window) * time.Second,
		Audit:      audit.Write,
		ScriptRoot: *scriptRoot,
	}
	if fwm != nil {
		proc.FW = fwAdapter{fwm}
	}

	if *check {
		fmt.Printf("knock config ok: port=%d clients=%d actions=%d backend=%s\n",
			k.Port, len(clients), len(actions), cfg.Firewall.Backend)
		return
	}

	cap, err := knock.OpenCapture(k.Port, k.Interfaces)
	if err != nil {
		fatal(fmt.Errorf("open capture: %w", err))
	}
	defer cap.Close()

	log.Printf("knockd listening port=%d interfaces=%v clients=%d", k.Port, k.Interfaces, len(clients))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		cap.Close()
	}()

	for {
		payload, src, err := cap.Read()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("capture read: %v", err)
				continue
			}
		}
		res, err := proc.Handle(payload, src)
		if err != nil {
			log.Printf("denied src=%s: %v", src, err)
			continue
		}
		log.Printf("accepted client=%s action=%s src=%s ttl=%s ports=%v",
			res.ClientID, res.Action, res.SourceIP, res.TTL, res.Ports)
	}
}

type fwAdapter struct{ m *fw.Manager }

func (a fwAdapter) Allow(ip netip.Addr, ports []int, ttl time.Duration) error {
	return a.m.Allow(context.Background(), ip, ports, ttl)
}

type auditLogger struct {
	mu   sync.Mutex
	f    *os.File
	enc  *json.Encoder
	seen time.Time
}

func newAudit(path string) (*auditLogger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &auditLogger{f: f, enc: json.NewEncoder(f)}, nil
}

func (a *auditLogger) Write(e knock.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.enc.Encode(e)
}

func (a *auditLogger) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.f == nil {
		return nil
	}
	return a.f.Close()
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
