package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wukong/internal/config"
)

func TestRenderAliasAndMultiUpstream(t *testing.T) {
	cfg := testConfig()
	cfg.Listen.HTTPDisabled = true
	cfg.Listen.IPv6 = false
	cfg.Routing.DefaultSite = "alias1"
	cfg.Sites = []config.Site{{
		ID: "alias1", Mode: "alias", Path: "/", ListenIP: "10.0.0.5",
		TLSProfile: "dual", Cert: "/opt/apps/wukong/certs/default",
		Upstreams: []config.Upstream{
			{URL: "http://127.0.0.1:8080", Weight: 2},
			{URL: "https://127.0.0.1:8443", Weight: 1},
		},
	}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"listen 10.0.0.5:18443 ssl;",
		"upstream wukong_alias1 {",
		"server 127.0.0.1:8080 weight=2",
		"server 127.0.0.1:8443 weight=1",
		"proxy_pass http://wukong_alias1;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "listen 80;") {
		t.Fatal("http listener should be disabled")
	}
}

func TestRenderIPModeNoAccessAndNoLimits(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = "root"
	cfg.Sites = []config.Site{{
		ID: "root", Mode: "ip", Path: "/", TLSProfile: "dual",
		Cert:      "/opt/apps/wukong/certs/default",
		Upstreams: []config.Upstream{{URL: "unix:///run/app.sock"}},
		Limits:    config.Limits{Rate: "", Conn: 0, Burst: 0, Body: "1m"},
		Access:    config.Access{AllowCIDRs: []string{"10.0.0.0/8", "192.168.0.0/16"}},
	}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if !strings.Contains(got, "allow 10.0.0.0/8;") || !strings.Contains(got, "deny all;") {
		t.Fatalf("access rules missing:\n%s", got)
	}
	if !strings.Contains(got, "proxy_pass http://unix:/run/app.sock:;") {
		t.Fatalf("unix upstream missing:\n%s", got)
	}
}

func TestRenderNoDefaultSites(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = "host1"
	cfg.Sites = []config.Site{{
		ID: "host1", Mode: "host", Path: "/", ServerNames: []string{"h.internal"},
		TLSProfile: "dual", Cert: "/opt/apps/wukong/certs/default",
		Upstreams: []config.Upstream{{URL: "http://127.0.0.1:9000"}},
	}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "return 404;") {
		t.Fatalf("expected default 404:\n%s", out)
	}
}

func TestRenderStreamUDP(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = ""
	cfg.Sites = []config.Site{{
		ID: "dns", Mode: "stream", Protocol: "udp", ListenPort: 15353,
		Upstreams: []config.Upstream{{URL: "udp://127.0.0.1:53"}},
	}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "proxy_pass 127.0.0.1:53;") {
		t.Fatalf("udp stream missing:\n%s", out)
	}
}

func TestRenderMissingTLSProfile(t *testing.T) {
	cfg := testConfig()
	cfg.Sites[0].TLSProfile = "missing"
	if err := cfg.Validate(); err == nil {
		t.Fatal("validate should reject missing tls profile")
	}
}

func TestRenderTLSVariants(t *testing.T) {
	cfg := testConfig()
	cfg.TLS.Profiles["rsa"] = config.TLSProfile{
		NTLS: false, TLS12: true, TLS13: false, HSTS: 0,
		Ciphers: "ECDHE-RSA-AES256-GCM-SHA384",
	}
	cfg.Sites[0].TLSProfile = "rsa"
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	if strings.Contains(got, "enable_ntls on;") {
		t.Fatal("ntls should be off")
	}
	if strings.Contains(got, "TLSv1.3") {
		t.Fatal("tls1.3 should be off")
	}
	if strings.Contains(got, "Strict-Transport-Security") {
		t.Fatal("hsts should be off")
	}
}

func TestHelpersRender(t *testing.T) {
	if zoneName("a-b.c") != "a_b_c" || zoneName("") != "site" {
		t.Fatal("zoneName")
	}
	if formatAddress("::1") != "[::1]" || formatAddress("127.0.0.1") != "127.0.0.1" {
		t.Fatal("formatAddress")
	}
	if httpsPortSuffix(443) != "" || httpsPortSuffix(8443) != ":8443" {
		t.Fatal("httpsPortSuffix")
	}
	if upstreamHost("http://127.0.0.1:8080") != "127.0.0.1:8080" {
		t.Fatal("upstreamHost")
	}
	if upstreamHost("%%%") != "127.0.0.1:65535" {
		t.Fatal("upstreamHost invalid")
	}
	cfg := testConfig()
	if !hasStream(&config.Config{Sites: []config.Site{{Mode: "stream"}}}) {
		t.Fatal("hasStream")
	}
	if hasStream(cfg) {
		t.Fatal("hasStream false")
	}
}

func TestApplierRollback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "conf", "nginx", "wukong.conf")
	snapDir := filepath.Join(dir, "snapshots")
	if err := os.MkdirAll(snapDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "wukong-1.conf"), []byte("old"), 0o640); err != nil {
		t.Fatal(err)
	}
	a := &Applier{
		Prefix: dir, Binary: filepath.Join(dir, "wukong"),
		ConfigPath: cfgPath, SnapshotDir: snapDir,
		Run: func(string, ...string) ([]byte, error) { return nil, nil },
	}
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old" {
		t.Fatalf("rollback config = %q", got)
	}
}

func TestApplierRollbackNoSnapshot(t *testing.T) {
	a := &Applier{SnapshotDir: t.TempDir(), Run: func(string, ...string) ([]byte, error) { return nil, nil }}
	if err := a.Rollback(); err == nil {
		t.Fatal("expected no snapshot error")
	}
}
