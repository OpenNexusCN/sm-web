package nginx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type call struct {
	name string
	args []string
}

func TestApplySuccess(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "conf", "nginx", "wukong.conf")
	snapDir := filepath.Join(dir, "data", "snapshots")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}

	var calls []call
	a := &Applier{
		Prefix: dir, Binary: filepath.Join(dir, "bin", "wukong"),
		ConfigPath: cfgPath, SnapshotDir: snapDir,
		Run: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, call{name, args})
			return nil, nil
		},
	}
	if err := a.Apply([]byte("new")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("config = %q, want new", got)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %v, want -t and reload", calls)
	}
	entries, _ := os.ReadDir(snapDir)
	if len(entries) != 1 {
		t.Fatalf("snapshots = %d, want 1", len(entries))
	}
}

func TestApplyRollsBackOnReloadFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "conf", "nginx", "wukong.conf")
	snapDir := filepath.Join(dir, "data", "snapshots")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}

	reloads := 0
	a := &Applier{
		Prefix: dir, Binary: filepath.Join(dir, "bin", "wukong"),
		ConfigPath: cfgPath, SnapshotDir: snapDir,
		Run: func(name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-s" {
				reloads++
				if reloads == 1 {
					return []byte("boom"), errors.New("reload failed")
				}
			}
			return nil, nil
		},
	}
	if err := a.Apply([]byte("new")); err == nil {
		t.Fatal("expected reload error")
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("config not rolled back: %q", got)
	}
}

func TestValidateFailureLeavesNoStaging(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "conf", "nginx", "wukong.conf")
	a := &Applier{
		Prefix: dir, Binary: filepath.Join(dir, "bin", "wukong"),
		ConfigPath: cfgPath, SnapshotDir: filepath.Join(dir, "snapshots"),
		Run: func(name string, args ...string) ([]byte, error) {
			return []byte("syntax error"), errors.New("exit 1")
		},
	}
	if err := a.Validate([]byte("bad")); err == nil {
		t.Fatal("expected validation error")
	}
	entries, err := os.ReadDir(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".wukong-staging-") {
			t.Fatalf("staging file leaked: %s", e.Name())
		}
	}
}
