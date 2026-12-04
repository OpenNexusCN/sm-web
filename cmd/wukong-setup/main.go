// Command wukong-setup manages wukong configuration and nginx reloads.
// This first slice covers P3: render, validate, apply and rollback nginx config.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"

	"wukong/internal/config"
	"wukong/internal/nginx"
	"wukong/internal/setup"
)

const (
	defaultPrefix = "/opt/apps/wukong"
	defaultConfig = defaultPrefix + "/conf/wukong.json"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("wukong-setup 0.1.0-p3")
	case "config":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		runConfig(os.Args[2], os.Args[3:])
	case "fw":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		runFW(os.Args[2], os.Args[3:])
	case "serve":
		runServe(os.Args[2:])
	case "logs":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		runLogs(os.Args[2], os.Args[3:])
	case "dirs":
		runDirs(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `wukong-setup - wukong gateway configuration helper

Usage:
  wukong-setup version
  wukong-setup config generate [flags]
  wukong-setup config validate [flags]
  wukong-setup config apply    [flags]
  wukong-setup config rollback [flags]
  wukong-setup fw apply|confirm|rollback|status [flags]
  wukong-setup fw allow|ban -ip ADDR [-ports 22] [-ttl 600]
  wukong-setup serve [-prefix DIR] [-addr 127.0.0.1:8443]
  wukong-setup logs rotate [-prefix DIR]
  wukong-setup dirs [-prefix DIR]
`)
}

func runConfig(cmd string, args []string) {
	fs := flag.NewFlagSet("config "+cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig, "path to wukong.json")
	prefix := fs.String("prefix", defaultPrefix, "installation prefix")
	out := fs.String("out", "", "generated nginx.conf path")
	binary := fs.String("binary", "", "wukong binary path")
	mime := fs.String("mime", "", "mime.types path")
	errorsDir := fs.String("errors", "", "custom error page directory")
	_ = fs.Parse(args)

	if *out == "" {
		*out = *prefix + "/conf/nginx/wukong.conf"
	}
	if *binary == "" {
		*binary = *prefix + "/bin/wukong"
	}
	if *mime == "" {
		*mime = *prefix + "/conf/nginx/mime.types"
	}
	if *errorsDir == "" {
		*errorsDir = *prefix + "/share/errors"
	}

	applier := &nginx.Applier{
		Prefix:      *prefix,
		Binary:      *binary,
		ConfigPath:  *out,
		SnapshotDir: *prefix + "/data/snapshots",
		Run:         defaultRunner,
	}

	if cmd == "rollback" {
		if err := applier.Rollback(); err != nil {
			fatal(err)
		}
		fmt.Println("rolled back to latest snapshot")
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	rendered, err := nginx.Render(cfg, nginx.Options{
		Prefix:    *prefix,
		MimeTypes: *mime,
		ErrorDir:  *errorsDir,
	})
	if err != nil {
		fatal(err)
	}

	switch cmd {
	case "generate":
		if err := writeAtomic(*out, rendered); err != nil {
			fatal(err)
		}
		fmt.Printf("generated %s (%d bytes)\n", *out, len(rendered))
	case "validate":
		if err := writeAtomic(*out, rendered); err != nil {
			fatal(err)
		}
		if err := applier.Validate(rendered); err != nil {
			fatal(err)
		}
		fmt.Printf("valid: %s\n", *out)
	case "apply":
		if err := applier.Apply(rendered); err != nil {
			fatal(err)
		}
		fmt.Printf("applied %s\n", *out)
	default:
		fmt.Fprintf(os.Stderr, "unknown config command %q\n", cmd)
		os.Exit(2)
	}
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".wukong-config-*.conf")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(name, 0o640); err != nil {
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func defaultRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	prefix := fs.String("prefix", defaultPrefix, "installation prefix")
	addr := fs.String("addr", "127.0.0.1:8443", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "allow binding a non-loopback address")
	_ = fs.Parse(args)

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fatal(err)
	}
	ip := net.ParseIP(host)
	if !*allowRemote && (ip == nil || !ip.IsLoopback()) {
		fatal(fmt.Errorf("refusing to bind non-loopback address %s (use --allow-remote)", *addr))
	}
	srv, err := setup.New(*prefix, *addr)
	if err != nil {
		fatal(err)
	}
	if token := srv.SetupToken(); token != "" {
		fmt.Printf("first-run setup token: %s\n", token)
		fmt.Printf("token file: %s/data/setup-token\n", *prefix)
	}
	fmt.Printf("wukong setup console listening on http://%s\n", *addr)
	fmt.Println("建议通过 SSH 隧道访问：ssh -L 8443:127.0.0.1:8443 <host>")
	if err := srv.ListenAndServe(); err != nil {
		fatal(err)
	}
}
