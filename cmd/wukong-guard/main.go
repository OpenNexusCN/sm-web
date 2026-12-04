// Command wukong-guard watches the JSON access log and temporarily bans IPs
// that generate repeated 4xx/5xx responses.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"time"

	"wukong/internal/config"
	"wukong/internal/fw"
	"wukong/internal/guard"
)

type logEntry struct {
	RemoteAddr string `json:"remote_addr"`
	Status     int    `json:"status"`
	URI        string `json:"uri"`
}

func main() {
	cfgPath := flag.String("config", "/opt/apps/wukong/conf/wukong.json", "gateway config")
	logPath := flag.String("log", "", "access log (default from config)")
	prefix := flag.String("prefix", "/opt/apps/wukong", "installation prefix")
	once := flag.Bool("once", false, "process the current file and exit")
	dryRun := flag.Bool("dry-run", false, "log bans without touching the firewall")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	if !cfg.Guard.Enabled {
		fatal(fmt.Errorf("guard is disabled"))
	}
	if *logPath == "" {
		*logPath = cfg.Logs.AccessLog
	}
	th := config.GuardThreshold{Window: 60, Hits: 20, TTL: 600}
	if len(cfg.Guard.Thresholds) > 0 {
		th = cfg.Guard.Thresholds[0]
	}
	tracker := guard.New(time.Duration(th.Window)*time.Second, th.Hits, time.Duration(th.TTL)*time.Second)

	var fwm *fw.Manager
	if !*dryRun {
		fwm = fw.New(cfg.Firewall.Backend, *prefix+"/data/fw")
		if _, err := fwm.BackendName(); err != nil {
			fatal(err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := follow(ctx, *logPath, tracker, fwm, *once, *dryRun); err != nil {
		fatal(err)
	}
}

func follow(ctx context.Context, path string, tracker *guard.Tracker, fwm *fw.Manager, once, dryRun bool) error {
	var f *os.File
	var err error
	for {
		f, err = os.Open(path)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || once {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	defer f.Close()
	if !once {
		if _, err := f.Seek(0, 2); err != nil {
			return err
		}
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for {
		for sc.Scan() {
			handleLine(sc.Bytes(), tracker, fwm, dryRun)
		}
		if err := sc.Err(); err != nil {
			return err
		}
		if once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		sc = bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
	}
}

func handleLine(line []byte, tracker *guard.Tracker, fwm *fw.Manager, dryRun bool) {
	var e logEntry
	if err := json.Unmarshal(line, &e); err != nil {
		return
	}
	ip, err := netip.ParseAddr(e.RemoteAddr)
	if err != nil {
		return
	}
	ban, ttl := tracker.Observe(ip, e.Status)
	if !ban {
		return
	}
	log.Printf("ban ip=%s ttl=%s status=%d uri=%s", ip, ttl, e.Status, e.URI)
	if dryRun || fwm == nil {
		return
	}
	if err := fwm.Ban(context.Background(), ip, ttl); err != nil {
		log.Printf("ban failed ip=%s: %v", ip, err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
