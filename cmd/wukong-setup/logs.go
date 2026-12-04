package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"wukong/internal/config"
	"wukong/internal/logrotate"
)

func runLogs(cmd string, args []string) {
	fs := flag.NewFlagSet("logs "+cmd, flag.ExitOnError)
	prefix := fs.String("prefix", defaultPrefix, "installation prefix")
	cfgPath := fs.String("config", defaultConfig, "path to wukong.json")
	compress := fs.Bool("gzip", true, "gzip rotated files")
	_ = fs.Parse(args)
	if cmd != "rotate" {
		fmt.Fprintf(os.Stderr, "unknown logs command %q\n", cmd)
		os.Exit(2)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	keep := cfg.Logs.Keep
	// nginx logs: rename + USR1 so nginx reopens the paths.
	for _, p := range []string{cfg.Logs.AccessLog, cfg.Logs.ErrorLog} {
		if err := logrotate.Rotate(p, keep, *compress, false); err != nil {
			fmt.Fprintf(os.Stderr, "rotate %s: %v\n", p, err)
		}
	}
	reopenNginx(*prefix)
	// Go-managed logs: copy-truncate because their file descriptors stay open.
	for _, name := range []string{"audit.log", "knock.log", "fw-watchdog.log"} {
		p := filepath.Join(*prefix, "logs", name)
		if err := logrotate.Rotate(p, keep, *compress, true); err != nil {
			fmt.Fprintf(os.Stderr, "rotate %s: %v\n", p, err)
		}
	}
	fmt.Println("logs rotated")
}

func reopenNginx(prefix string) {
	data, err := os.ReadFile(filepath.Join(prefix, "run", "wukong.pid"))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(stringsTrim(string(data)))
	if err != nil || pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGUSR1)
}

func stringsTrim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

func runDirs(args []string) {
	fs := flag.NewFlagSet("dirs", flag.ExitOnError)
	prefix := fs.String("prefix", defaultPrefix, "installation prefix")
	_ = fs.Parse(args)
	for _, d := range []string{
		"bin", "conf/nginx", "conf/shield", "conf/knock/actions", "conf/knock/clients.d",
		"conf/firewall", "conf/systemd", "certs", "logs", "run", "cache",
		"data", "share/errors", "share/njs", "njs", "tools",
	} {
		if err := os.MkdirAll(filepath.Join(*prefix, d), 0o750); err != nil {
			fatal(err)
		}
	}
	fmt.Println("directories ready")
}
