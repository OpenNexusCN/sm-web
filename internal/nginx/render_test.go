package nginx

import (
	"strings"
	"testing"

	"wukong/internal/config"
)

func testConfig() *config.Config {
	c := &config.Config{
		Version: 1,
		Brand:   "wukong",
		Listen:  config.Listen{HTTPS: 18443, HTTP: 18080, IPv6: true},
		Routing: config.Routing{Mode: "path", DefaultSite: "app1"},
		TLS: config.TLS{
			DefaultProfile: "dual",
			Profiles: map[string]config.TLSProfile{
				"dual": {
					NTLS: true, TLS12: true, TLS13: true, HSTS: 31536000,
					SMCiphers: "ECC-SM2-SM4-CBC-SM3",
					Ciphers:   "ECDHE-RSA-AES256-GCM-SHA384",
					Curves:    "X25519:prime256v1",
				},
			},
		},
		Sites: []config.Site{
			{
				ID: "app1", Mode: "path", Path: "/app1/", StripPrefix: true,
				WebSocket: true, TLSProfile: "dual", Cert: "/opt/apps/wukong/certs/default",
				Upstreams: []config.Upstream{{URL: "http://127.0.0.1:8080"}},
			},
		},
		Logs: config.LogsConfig{
			AccessLog: "/opt/apps/wukong/logs/access.log",
			ErrorLog:  "/opt/apps/wukong/logs/error.log",
			Keep:      14,
		},
	}
	c.ApplyDefaults()
	return c
}

func TestRenderPathWebSocket(t *testing.T) {
	cfg := testConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, Options{
		Prefix:    "/opt/apps/wukong",
		MimeTypes: "/opt/apps/wukong/conf/nginx/mime.types",
		ErrorDir:  "/opt/apps/wukong/share/errors",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"listen 18443 ssl default_server;",
		"enable_ntls on;",
		"ssl_sign_certificate     /opt/apps/wukong/certs/default/sign.crt;",
		"location ^~ /app1/ {",
		"proxy_pass http://127.0.0.1:8080/;",
		"location ^~ /app1/ws/ {",
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"error_page 404 /__wukong/404.html;",
		"return 301 https://$wukong_redirect_host:18443$request_uri;",
		"server_tokens off;",
		"worker_shutdown_timeout 10s;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in generated config:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Server: nginx") {
		t.Fatal("generated config leaks nginx")
	}
}

func TestRenderHostMode(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = "host1"
	cfg.Sites = []config.Site{{
		ID: "host1", Mode: "host", Path: "/", ServerNames: []string{"app.internal"},
		TLSProfile: "dual", Cert: "/opt/apps/wukong/certs/default",
		Upstreams: []config.Upstream{{URL: "http://127.0.0.1:9090"}},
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
	if !strings.Contains(got, "server_name app.internal;") {
		t.Fatalf("host server_name missing:\n%s", got)
	}
	if !strings.Contains(got, "proxy_pass http://127.0.0.1:9090;") {
		t.Fatalf("host proxy_pass missing:\n%s", got)
	}
}

func TestRenderStream(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = ""
	cfg.Sites = []config.Site{{
		ID: "db", Mode: "stream", Protocol: "tcp", ListenPort: 13306,
		Upstreams: []config.Upstream{{URL: "tcp://127.0.0.1:3306"}},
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
	for _, want := range []string{"stream {", "listen 13306;", "proxy_pass 127.0.0.1:3306;"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
}

func TestRenderShield(t *testing.T) {
	cfg := testConfig()
	cfg.Sites[0].ShieldProfile = "java-strict"
	cfg.Sites[0].InterceptErrors = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	out, err := Render(cfg, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{
		"js_import shield from shield.js;",
		"js_preload_object wukong_shield_rules from /opt/apps/wukong/conf/shield/rules.json;",
		"js_set $wukong_verdict shield.verdict;",
		`set $wukong_shield_profile "java-strict";`,
		`if ($wukong_verdict = "drop") { return 444; }`,
		"js_header_filter shield.headerFilter;",
		"js_body_filter shield.bodyFilter buffer_type=string;",
		"proxy_intercept_errors on;",
		"proxy_set_header Cookie $wukong_cookie;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in generated config:\n%s", want, got)
		}
	}
}

func TestProxyPassUnix(t *testing.T) {
	s := &config.Site{ID: "u", Mode: "path", Path: "/u/", StripPrefix: true,
		Upstreams: []config.Upstream{{URL: "unix:///run/app.sock"}}}
	if got := proxyPass(s); got != "http://unix:/run/app.sock:/" {
		t.Fatalf("unix proxy_pass = %q", got)
	}
}

func TestRenderCustomSite(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.DefaultSite = "legacy"
	cfg.Sites = []config.Site{{
		ID: "legacy", Mode: "custom",
		CustomFile: "/opt/apps/wukong/conf/nginx/custom/legacy.conf",
		TLSProfile: "dual", Cert: "/opt/apps/wukong/certs/default",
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
		"listen 18443 ssl default_server;",
		"include /opt/apps/wukong/conf/nginx/custom/legacy.conf;",
		"proxy_hide_header Server;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "return 404;") {
		t.Fatalf("custom default should not emit 404 server:\n%s", got)
	}
}
