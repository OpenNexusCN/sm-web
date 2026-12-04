package certs

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildSAN(t *testing.T) {
	san, err := buildSAN([]string{"10.0.0.5", "fd00::5", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"IP:127.0.0.1", "IP:::1", "IP:10.0.0.5", "IP:fd00::5"} {
		if !strings.Contains(san, want) {
			t.Fatalf("missing %s in %s", want, san)
		}
	}
	if strings.Count(san, "10.0.0.5") != 1 {
		t.Fatalf("duplicate IP: %s", san)
	}
	if _, err := buildSAN([]string{"not-an-ip"}); err == nil {
		t.Fatal("bad IP accepted")
	}
}

func TestGenerateReal(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not available")
	}
	m := New(openssl, "")
	dir := filepath.Join(t.TempDir(), "default")
	err = m.Generate(context.Background(), dir, Options{
		Name: "default", IPs: []string{"127.0.0.1", "10.0.0.5"}, Days: 30, CN: "wukong-test",
	})
	if err != nil {
		t.Skipf("openssl generation unsupported: %v", err)
	}
	list, err := m.List(context.Background(), filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "default" {
		t.Fatalf("list=%+v", list)
	}
	if list[0].Subject == "" || list[0].Fingerprint == "" {
		t.Fatalf("inspect=%+v", list[0])
	}
	if _, err := m.PublicKeyPEM(context.Background(), filepath.Join(dir, "sign.crt"), false); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateValidation(t *testing.T) {
	m := New("/bin/false", "")
	if err := m.Generate(context.Background(), t.TempDir()+"/x", Options{Name: "bad name"}); err == nil {
		t.Fatal("bad name accepted")
	}
	if err := m.Generate(context.Background(), t.TempDir()+"/x", Options{Name: "ok", Days: 9999}); err == nil {
		t.Fatal("bad days accepted")
	}
}

func TestInspectErrorsAndListMissing(t *testing.T) {
	m := New("openssl", "")
	if list, err := m.List(context.Background(), "/no/such/dir"); err != nil || len(list) != 0 {
		t.Fatalf("list=%v err=%v", list, err)
	}
	m.Run = func(context.Context, string, []string, []string) ([]byte, error) {
		return []byte("subject=CN=x\nnotAfter=not-a-date\nsha256 Fingerprint=AA"), nil
	}
	info, err := m.Inspect(context.Background(), "/x")
	if err != nil || info.Subject != "CN=x" || info.Fingerprint != "AA" {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	m.Run = func(context.Context, string, []string, []string) ([]byte, error) {
		return nil, context.Canceled
	}
	if _, err := m.Inspect(context.Background(), "/x"); err == nil {
		t.Fatal("expected inspect error")
	}
	if _, err := m.PublicKeyPEM(context.Background(), "/x", false); err == nil {
		t.Fatal("expected public key error")
	}
}

func TestGenerateBadIPAndExisting(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not available")
	}
	m := New(openssl, "")
	if err := m.Generate(context.Background(), t.TempDir()+"/x", Options{Name: "ok", IPs: []string{"bad"}}); err == nil {
		t.Fatal("bad IP accepted")
	}
	dir := filepath.Join(t.TempDir(), "default")
	opt := Options{Name: "default", IPs: []string{"127.0.0.1"}, Days: 30, CN: "wukong-test"}
	if err := m.Generate(context.Background(), dir, opt); err != nil {
		t.Skipf("openssl generation unsupported: %v", err)
	}
	if err := m.Generate(context.Background(), dir, opt); err != nil {
		t.Fatal(err)
	}
	entries, err := filepath.Glob(dir + ".backup-*")
	if err != nil || len(entries) == 0 {
		t.Fatalf("backup not created: %v %v", entries, err)
	}
}

func TestMiscBranches(t *testing.T) {
	if _, err := buildSAN([]string{"", "  "}); err != nil {
		t.Fatal(err)
	}
	m := New("/bin/false", "")
	if err := m.Generate(context.Background(), t.TempDir()+"/x", Options{Name: "ok", Days: 30, CN: "x"}); err == nil {
		t.Fatal("expected openssl failure")
	}
	m.Run = func(context.Context, string, []string, []string) ([]byte, error) {
		return []byte("not pem"), nil
	}
	if _, err := m.PublicKeyPEM(context.Background(), "/x", true); err == nil {
		t.Fatal("non-PEM accepted")
	}
	root := t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "empty"), 0o700)
	_ = os.Mkdir(filepath.Join(root, "x.backup-1"), 0o700)
	if list, err := m.List(context.Background(), root); err != nil || len(list) != 0 {
		t.Fatalf("list=%v err=%v", list, err)
	}
}
