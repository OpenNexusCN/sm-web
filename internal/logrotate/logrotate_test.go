package logrotate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotateRenameAndPrune(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte("line\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := Rotate(path, 2, true, false); err != nil {
			t.Fatal(err)
		}
		// nginx would recreate; emulate for next round.
		if err := os.WriteFile(path, []byte("line\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	matches, _ := filepath.Glob(path + ".*")
	if len(matches) > 2 {
		t.Fatalf("prune failed: %v", matches)
	}
}

func TestCopyTruncate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, []byte("audit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rotate(path, 5, false, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 0 {
		t.Fatalf("source not truncated: %q %v", data, err)
	}
	matches, _ := filepath.Glob(path + ".*")
	if len(matches) != 1 {
		t.Fatalf("rotated files=%v", matches)
	}
	if err := Rotate(filepath.Join(dir, "missing.log"), 5, false, true); err != nil {
		t.Fatal("missing file should be ignored")
	}
}

func TestRotateErrorsAndPrune(t *testing.T) {
	dir := t.TempDir()
	dirPath := filepath.Join(dir, "asdir")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Rotate(dirPath, 2, false, false); err == nil {
		t.Fatal("directory accepted")
	}
	if err := copyTruncateFile(filepath.Join(dir, "missing"), filepath.Join(dir, "out")); err == nil {
		t.Fatal("missing copy accepted")
	}
	if err := gzipFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing gzip accepted")
	}
	path := filepath.Join(dir, "x.log")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := Rotate(path, 1, false, false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	matches, _ := filepath.Glob(path + ".*")
	if len(matches) != 1 {
		t.Fatalf("keep=1 matches=%v", matches)
	}
	// keep < 1 falls back to 14
	if err := Rotate(path, 0, false, true); err != nil {
		t.Fatal(err)
	}
}

func TestHelperErrors(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.log")
	if err := os.WriteFile(src, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dstDir := filepath.Join(dir, "dst")
	if err := os.Mkdir(dstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyTruncateFile(src, dstDir); err == nil {
		t.Fatal("copy into directory accepted")
	}
	if err := gzipFile(src); err != nil {
		t.Fatal(err)
	}
	gzDir := filepath.Join(dir, "gz.log.gz")
	if err := os.Mkdir(gzDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := gzipFile(filepath.Join(dir, "gz.log")); err == nil {
		t.Fatal("gzip destination directory accepted")
	}
}

func TestPruneRemoveErrorAndGzipDir(t *testing.T) {
	dir := t.TempDir()
	if err := gzipFile(dir); err == nil {
		t.Fatal("gzip of directory accepted")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sub, "a.log")
	for i := 0; i < 3; i++ {
		if err := os.WriteFile(path+"."+string(rune('a'+i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o700)
	if err := prune(path, 1); err == nil {
		t.Fatal("prune should fail on read-only dir")
	}
}
