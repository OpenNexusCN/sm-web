package main

import (
	"flag"
	"fmt"
	iofs "io/fs"
	"os"
	"os/user"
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

	uid, gid := -1, -1
	if os.Geteuid() == 0 {
		if u, err := user.Lookup("wukong"); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
		}
	}
	dirs := map[string]os.FileMode{
		"bin": 0o750, "conf/nginx": 0o750, "conf/nginx/custom": 0o750, "conf/shield": 0o750,
		"conf/knock/actions": 0o750, "conf/knock/clients.d": 0o750,
		"conf/firewall": 0o750, "conf/systemd": 0o750,
		"certs": 0o700, "logs": 0o770, "run": 0o770, "cache": 0o770,
		"data": 0o750, "share/errors": 0o750, "share/njs": 0o750,
		"njs": 0o750, "tools": 0o750,
	}
	for d, mode := range dirs {
		path := filepath.Join(*prefix, d)
		if err := os.MkdirAll(path, mode); err != nil {
			fatal(err)
		}
		if uid >= 0 {
			_ = os.Chown(path, uid, gid)
			_ = os.Chmod(path, mode)
		}
	}
	if uid >= 0 {
		// Recursively fix ownership of configuration/runtime trees. Binaries and
		// tools stay root-owned; everything the app reads/writes belongs to wukong.
		_ = os.Chown(*prefix, uid, gid)
		for _, d := range []string{"conf", "certs", "logs", "run", "cache", "data", "share", "njs"} {
			_ = filepath.WalkDir(filepath.Join(*prefix, d), func(path string, entry iofs.DirEntry, err error) error {
				if err == nil {
					_ = os.Chown(path, uid, gid)
				}
				return nil
			})
		}
	}
	// Pre-create the log files so nginx/systemd never fail on ownership.
	for _, name := range []string{"error.log", "access.log"} {
		path := filepath.Join(*prefix, "logs", name)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o660)
		if err == nil {
			_ = f.Close()
		}
		if uid >= 0 {
			_ = os.Chown(path, uid, gid)
			_ = os.Chmod(path, 0o660)
		}
	}
	fmt.Println("directories ready")
}
