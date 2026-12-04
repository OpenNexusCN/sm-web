package config

import (
	"os"
	"path/filepath"
	"testing"
)

func validConfig() Config {
	return Config{
		Version: 1,
		Brand:   "wukong",
		Listen:  Listen{HTTPS: 443, HTTP: 80, IPv6: true},
		Routing: Routing{Mode: "path", DefaultSite: "app1"},
		TLS: TLS{
			DefaultProfile: "dual",
			Profiles: map[string]TLSProfile{
				"dual": {NTLS: true, TLS12: true, TLS13: true},
			},
		},
		Sites: []Site{
			{
				ID: "app1", Mode: "path", Path: "/app1/", StripPrefix: true,
				WebSocket: true, Upstreams: []Upstream{{URL: "http://127.0.0.1:8080"}},
			},
		},
		Logs: LogsConfig{
			AccessLog: "/opt/apps/wukong/logs/access.log",
			ErrorLog:  "/opt/apps/wukong/logs/error.log",
			Keep:      14,
		},
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	cfg := validConfig()
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if cfg.Sites[0].Limits.Rate != "20r/s" {
		t.Fatalf("default rate = %q", cfg.Sites[0].Limits.Rate)
	}
	if cfg.Sites[0].Cert == "" {
		t.Fatal("default cert not set")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wukong.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestValidateErrors(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"bad version", func(c *Config) { c.Version = 9 }},
		{"bad mode", func(c *Config) { c.Sites[0].Mode = "ftp" }},
		{"bad path", func(c *Config) { c.Sites[0].Path = "app1" }},
		{"reserved path", func(c *Config) { c.Sites[0].Path = "/__wukong/x/" }},
		{"injection in path", func(c *Config) { c.Sites[0].Path = "/app1/;include /etc/passwd/" }},
		{"bad rate", func(c *Config) { c.Sites[0].Limits.Rate = "20/s" }},
		{"zero rate", func(c *Config) { c.Sites[0].Limits.Rate = "0r/s" }},
		{"bad cidr", func(c *Config) { c.Sites[0].Access.AllowCIDRs = []string{"10.0.0.0/99"} }},
		{"bad upstream scheme", func(c *Config) { c.Sites[0].Upstreams[0].URL = "file:///etc/passwd" }},
		{"upstream injection", func(c *Config) { c.Sites[0].Upstreams[0].URL = "http://127.0.0.1:8080;evil" }},
		{"duplicate id", func(c *Config) { c.Sites = append(c.Sites, c.Sites[0]) }},
		{"path without slash", func(c *Config) { c.Sites[0].Path = "/app1" }},
		{"host without names", func(c *Config) {
			c.Sites[0].Mode = "host"
			c.Sites[0].Path = "/"
		}},
		{"stream bad proto", func(c *Config) {
			c.Sites[0].Mode = "stream"
			c.Sites[0].Protocol = "icmp"
		}},
		{"ws path", func(c *Config) { c.Sites[0].WebSocketPath = "/ws" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.ApplyDefaults()
			tc.edit(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestMultipleIPSitesRejected(t *testing.T) {
	cfg := validConfig()
	cfg.Sites = []Site{
		{ID: "a", Mode: "ip", Path: "/", Upstreams: []Upstream{{URL: "http://127.0.0.1:1"}}},
		{ID: "b", Mode: "ip", Path: "/", Upstreams: []Upstream{{URL: "http://127.0.0.1:2"}}},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected multiple ip sites error")
	}
}
