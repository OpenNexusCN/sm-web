package nginx

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Runner executes a command and returns combined output. It is injectable so
// the apply pipeline can be tested without a real nginx binary.
type Runner func(name string, args ...string) ([]byte, error)

// Applier validates, snapshots, atomically replaces and reloads nginx.
type Applier struct {
	Prefix      string
	Binary      string
	ConfigPath  string
	SnapshotDir string
	PidPath     string
	Service     string
	Run         Runner
}

// DefaultApplier returns the production apply pipeline.
func DefaultApplier() *Applier {
	return &Applier{
		Prefix:      "/opt/apps/wukong",
		Binary:      "/opt/apps/wukong/bin/wukong",
		ConfigPath:  "/opt/apps/wukong/conf/nginx/wukong.conf",
		SnapshotDir: "/opt/apps/wukong/data/snapshots",
		PidPath:     "/opt/apps/wukong/run/wukong.pid",
		Service:     "wukong.service",
		Run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
	}
}

// Validate writes cfg to a staging file and runs `wukong -t`.
func (a *Applier) Validate(cfg []byte) error {
	if a.Run == nil {
		return fmt.Errorf("runner is not configured")
	}
	staging, err := a.writeStaging(cfg)
	if err != nil {
		return err
	}
	defer os.Remove(staging)

	out, err := a.Run(a.Binary, "-t", "-c", staging)
	if err != nil {
		return fmt.Errorf("nginx -t failed: %w\n%s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Apply validates, snapshots the current config, installs the new one and
// reloads. On reload failure the previous config is restored and reloaded.
func (a *Applier) Apply(cfg []byte) error {
	if err := a.Validate(cfg); err != nil {
		return err
	}
	if err := os.MkdirAll(a.SnapshotDir, 0o750); err != nil {
		return fmt.Errorf("create snapshot dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.ConfigPath), 0o750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	backup, hadOld, err := a.snapshot()
	if err != nil {
		return err
	}

	staging, err := a.writeStaging(cfg)
	if err != nil {
		return err
	}
	if err := os.Chmod(staging, 0o640); err != nil {
		_ = os.Remove(staging)
		return fmt.Errorf("chmod staging: %w", err)
	}
	if err := os.Rename(staging, a.ConfigPath); err != nil {
		_ = os.Remove(staging)
		return fmt.Errorf("install config: %w", err)
	}

	if err := a.reload(); err != nil {
		if hadOld {
			_ = os.WriteFile(a.ConfigPath, backup, 0o640)
			_ = a.reload()
		}
		return fmt.Errorf("reload failed, rolled back: %w", err)
	}
	return nil
}

// Rollback restores the latest snapshot and reloads.
func (a *Applier) Rollback() error {
	entries, err := os.ReadDir(a.SnapshotDir)
	if err != nil {
		return fmt.Errorf("read snapshots: %w", err)
	}
	var latest string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".conf" {
			continue
		}
		if latest == "" || e.Name() > latest {
			latest = e.Name()
		}
	}
	if latest == "" {
		return fmt.Errorf("no snapshot available")
	}
	data, err := os.ReadFile(filepath.Join(a.SnapshotDir, latest))
	if err != nil {
		return fmt.Errorf("read snapshot: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.ConfigPath), 0o750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if err := os.WriteFile(a.ConfigPath, data, 0o640); err != nil {
		return fmt.Errorf("restore snapshot: %w", err)
	}
	return a.reload()
}

func (a *Applier) writeStaging(cfg []byte) (string, error) {
	dir := filepath.Dir(a.ConfigPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("create config dir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".wukong-staging-*.conf")
	if err != nil {
		return "", fmt.Errorf("create staging: %w", err)
	}
	name := f.Name()
	if _, err := f.Write(cfg); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", fmt.Errorf("write staging: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("close staging: %w", err)
	}
	return name, nil
}

func (a *Applier) snapshot() ([]byte, bool, error) {
	data, err := os.ReadFile(a.ConfigPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read current config: %w", err)
	}
	name := fmt.Sprintf("wukong-%s.conf", time.Now().Format("20060102T150405.000000000"))
	if err := os.WriteFile(filepath.Join(a.SnapshotDir, name), data, 0o640); err != nil {
		return nil, false, fmt.Errorf("write snapshot: %w", err)
	}
	return data, true, nil
}

func (a *Applier) reload() error {
	if a.Run == nil {
		return fmt.Errorf("runner is not configured")
	}
	// Legacy/test mode: always signal reload.
	if a.PidPath == "" && a.Service == "" {
		return a.signalReload()
	}
	if a.pidAlive() {
		if err := a.signalReload(); err == nil {
			return nil
		}
	}
	// nginx is not running (or its master disappeared): restart via systemd
	// when available, otherwise start the daemon directly.
	if a.Service != "" {
		if out, err := a.Run("systemctl", "restart", a.Service); err == nil {
			return nil
		} else {
			_ = out
		}
	}
	out, err := a.Run(a.Binary, "-c", a.ConfigPath)
	if err != nil {
		return fmt.Errorf("nginx start failed: %w\n%s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (a *Applier) signalReload() error {
	out, err := a.Run(a.Binary, "-s", "reload", "-c", a.ConfigPath)
	if err != nil {
		return fmt.Errorf("nginx reload failed: %w\n%s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (a *Applier) pidAlive() bool {
	if a.PidPath == "" {
		return false
	}
	data, err := os.ReadFile(a.PidPath)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return false
	}
	_, err = os.Stat(filepath.Join("/proc", strconv.Itoa(pid)))
	return err == nil
}
