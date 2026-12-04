package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wukong.json")
	data := `{
	  "version": 1,
	  "brand": "wukong",
	  "listen": {"https": 443, "http": 80, "ipv6": true, "admin": "127.0.0.1:8443"},
	  "routing": {"mode": "path", "default_site": "app"},
	  "tls": {"default_profile": "dual", "profiles": {"dual": {"ntls": true, "tls12": true, "tls13": true}}},
	  "sites": [{"id": "app", "mode": "path", "path": "/app/", "upstreams": [{"url": "http://127.0.0.1:8080"}]}],
	  "logs": {"access_log": "/opt/apps/wukong/logs/access.log", "error_log": "/opt/apps/wukong/logs/error.log", "keep": 14}
	}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sites[0].Limits.Rate != "20r/s" {
		t.Fatalf("defaults not applied: %+v", cfg.Sites[0].Limits)
	}
}

func TestApplyDefaultsEmpty(t *testing.T) {
	var c Config
	c.ApplyDefaults()
	if c.Version != 1 || c.Brand != "wukong" || c.Listen.HTTPS != 443 || c.Listen.HTTP != 80 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.TLS.Profiles["dual"].SMCiphers == "" {
		t.Fatal("dual tls profile not created")
	}
	if c.Logs.Keep != 14 {
		t.Fatalf("logs.keep = %d", c.Logs.Keep)
	}
}

func TestValidateMoreBranches(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"http equals https", func(c *Config) { c.Listen.HTTP = c.Listen.HTTPS }},
		{"bad admin", func(c *Config) { c.Listen.Admin = "127.0.0.1:8443;evil" }},
		{"bad brand", func(c *Config) { c.Brand = "wu kong" }},
		{"missing tls profile", func(c *Config) { c.TLS.DefaultProfile = "nope" }},
		{"no sites", func(c *Config) { c.Sites = nil }},
		{"missing default site", func(c *Config) { c.Routing.DefaultSite = "nope" }},
		{"bad tls cipher", func(c *Config) {
			p := c.TLS.Profiles["dual"]
			p.Ciphers = "A;B"
			c.TLS.Profiles["dual"] = p
		}},
		{"negative hsts", func(c *Config) {
			p := c.TLS.Profiles["dual"]
			p.HSTS = -1
			c.TLS.Profiles["dual"] = p
		}},
		{"bad site id", func(c *Config) { c.Sites[0].ID = "bad id" }},
		{"missing tls profile site", func(c *Config) { c.Sites[0].TLSProfile = "nope" }},
		{"bad cert path", func(c *Config) { c.Sites[0].Cert = "relative/path" }},
		{"bad shield profile", func(c *Config) { c.Sites[0].ShieldProfile = "bad id" }},
		{"path listen ip", func(c *Config) { c.Sites[0].ListenIP = "127.0.0.1" }},
		{"ip strip prefix", func(c *Config) {
			c.Sites[0].Mode = "ip"
			c.Sites[0].Path = "/"
			c.Sites[0].StripPrefix = true
		}},
		{"ip path not root", func(c *Config) {
			c.Sites[0].Mode = "ip"
			c.Sites[0].Path = "/x/"
		}},
		{"alias bad ip", func(c *Config) { c.Sites[0].Mode = "alias"; c.Sites[0].ListenIP = "nope" }},
		{"host bad name", func(c *Config) {
			c.Sites[0].Mode = "host"
			c.Sites[0].ServerNames = []string{"bad name"}
		}},
		{"bad ws path", func(c *Config) { c.Sites[0].WebSocketPath = "ws" }},
		{"bad body", func(c *Config) { c.Sites[0].Limits.Body = "10x" }},
		{"bad timeout", func(c *Config) { c.Sites[0].Timeouts.Read = "60" }},
		{"bad method", func(c *Config) { c.Sites[0].Access.Methods = []string{"TRACE"} }},
		{"no upstream", func(c *Config) { c.Sites[0].Upstreams = nil }},
		{"bad weight", func(c *Config) { c.Sites[0].Upstreams[0].Weight = 0 }},
		{"bad health", func(c *Config) { c.Sites[0].Upstreams[0].HealthCheck = "health" }},
		{"stream multiple", func(c *Config) {
			c.Sites[0].Mode = "stream"
			c.Sites[0].Protocol = "tcp"
			c.Sites[0].ListenPort = 1234
			c.Sites[0].Upstreams = append(c.Sites[0].Upstreams, Upstream{URL: "tcp://127.0.0.1:2"})
		}},
		{"stream wrong scheme", func(c *Config) {
			c.Sites[0].Mode = "stream"
			c.Sites[0].Protocol = "tcp"
			c.Sites[0].ListenPort = 1234
			c.Sites[0].Upstreams[0].URL = "udp://127.0.0.1:2"
		}},
		{"bad log path", func(c *Config) { c.Logs.AccessLog = "logs/access.log" }},
		{"bad log keep", func(c *Config) { c.Logs.Keep = 0 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.ApplyDefaults()
			tc.edit(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestHelpers(t *testing.T) {
	if !safeText("abc-_.:[]*") {
		t.Fatal("safeText rejected safe input")
	}
	for _, s := range []string{"", "a b", "a;b", "a{b", "a$b", "a\nb"} {
		if safeText(s) {
			t.Fatalf("safeText accepted %q", s)
		}
	}
	if safePath("/a/b") != true || safePath("a/b") || safePath("/a/../b") || safePath("/a//b") {
		t.Fatal("safePath behavior unexpected")
	}
	if !hasSite(validConfig().Sites, "app1") || hasSite(validConfig().Sites, "nope") {
		t.Fatal("hasSite behavior unexpected")
	}
}

func TestUnixUpstreamValid(t *testing.T) {
	cfg := validConfig()
	cfg.Sites[0].Upstreams[0].URL = "unix:///run/app.sock"
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
