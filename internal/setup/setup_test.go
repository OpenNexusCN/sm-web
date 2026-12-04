package setup

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wukong/internal/certs"
	"wukong/internal/config"
)

type fakeApplier struct {
	applied, validated int
	err                error
}

func (f *fakeApplier) Apply([]byte) error    { f.applied++; return f.err }
func (f *fakeApplier) Validate([]byte) error { f.validated++; return f.err }
func (f *fakeApplier) Rollback() error       { return f.err }

type fakeFW struct {
	applied   int
	rollbacks atomic.Int64
	snap      []byte
	err       error
}

func (f *fakeFW) BackendName() (string, error) { return "nftables", nil }
func (f *fakeFW) Apply(context.Context, config.FirewallConfig, int) ([]byte, error) {
	f.applied++
	return f.snap, f.err
}
func (f *fakeFW) Rollback(context.Context, []byte) error                        { f.rollbacks.Add(1); return f.err }
func (f *fakeFW) Allow(context.Context, netip.Addr, []int, time.Duration) error { return f.err }
func (f *fakeFW) Ban(context.Context, netip.Addr, time.Duration) error          { return f.err }
func (f *fakeFW) Status(context.Context) ([]byte, error)                        { return []byte("rules"), f.err }

type fakeCerts struct {
	list []certs.Info
	gen  int
	err  error
}

func (f *fakeCerts) List(context.Context, string) ([]certs.Info, error) { return f.list, f.err }
func (f *fakeCerts) Generate(context.Context, string, certs.Options) error {
	f.gen++
	return f.err
}
func (f *fakeCerts) Inspect(context.Context, string) (certs.Info, error) { return certs.Info{}, nil }

func testConfigJSON() []byte {
	return []byte(`{
	  "version": 1,
	  "listen": {"https": 18443, "http": 18080, "ipv6": true},
	  "routing": {"mode": "path", "default_site": "app"},
	  "tls": {"default_profile": "dual", "profiles": {"dual": {"ntls": true, "tls12": true, "tls13": true}}},
	  "sites": [{"id": "app", "mode": "path", "path": "/app/", "upstreams": [{"url": "http://127.0.0.1:8080"}]}],
	  "logs": {"access_log": "/tmp/access.log", "error_log": "/tmp/error.log"}
	}`)
}

func newTestServer(t *testing.T) (*Server, *fakeApplier, *fakeFW, *fakeCerts) {
	t.Helper()
	prefix := t.TempDir()
	s, err := New(prefix, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fa := &fakeApplier{}
	ff := &fakeFW{snap: []byte("old-rules")}
	fc := &fakeCerts{list: []certs.Info{{Name: "default", Subject: "CN=test", NotAfter: "2099-01-01"}}}
	s.Auth.Iterations = 1000
	s.Applier, s.FW, s.Certs = fa, ff, fc
	if err := os.WriteFile(s.ConfigPath, testConfigJSON(), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(s.ActionsFile, []byte(`{"actions":{"ssh":{"script":"/bin/true","ttl":60,"open_ports":[22]}}}`), 0o640)
	return s, fa, ff, fc
}

type apiResult struct {
	status int
	body   map[string]any
	cookie string
}

func call(t *testing.T, ts *httptest.Server, method, path string, payload any, cookie, csrf string) apiResult {
	t.Helper()
	var body io.Reader
	if payload != nil {
		data, _ := json.Marshal(payload)
		body = strings.NewReader(string(data))
	}
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.Header.Set("Cookie", "wukong_session="+cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	res := apiResult{status: resp.StatusCode, body: out}
	for _, c := range resp.Cookies() {
		if c.Name == "wukong_session" {
			res.cookie = c.Value
		}
	}
	return res
}

func setupAdmin(t *testing.T, s *Server, ts *httptest.Server) (string, string) {
	t.Helper()
	token := s.SetupToken()
	if token == "" {
		t.Fatal("missing setup token")
	}
	res := call(t, ts, "POST", "/api/v1/setup", map[string]string{"token": token, "password": "correct horse battery"}, "", "")
	if res.status != 200 {
		t.Fatalf("setup status=%d body=%v", res.status, res.body)
	}
	data, _ := res.body["data"].(map[string]any)
	csrf, _ := data["csrf"].(string)
	if csrf == "" || res.cookie == "" {
		t.Fatalf("missing session: %v", res.body)
	}
	return res.cookie, csrf
}

func TestSetupAndConfigAPI(t *testing.T) {
	s, fa, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	res := call(t, ts, "GET", "/api/v1/session", nil, "", "")
	if res.status != 200 || res.body["data"].(map[string]any)["setup_required"] != true {
		t.Fatalf("session: %v", res.body)
	}
	cookie, csrf := setupAdmin(t, s, ts)

	res = call(t, ts, "GET", "/api/v1/status", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("status=%d %v", res.status, res.body)
	}
	res = call(t, ts, "GET", "/api/v1/config", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("config=%d %v", res.status, res.body)
	}
	// CSRF required for writes.
	res = call(t, ts, "POST", "/api/v1/config/apply", nil, cookie, "")
	if res.status != http.StatusForbidden {
		t.Fatalf("csrf expected 403, got %d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/config/apply", nil, cookie, csrf)
	if res.status != 200 || fa.applied != 1 {
		t.Fatalf("apply=%d %v applied=%d", res.status, res.body, fa.applied)
	}
	res = call(t, ts, "POST", "/api/v1/config/validate", nil, cookie, csrf)
	if res.status != 200 || fa.validated == 0 {
		t.Fatalf("validate=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/config/rollback", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("rollback=%d %v", res.status, res.body)
	}
}

func TestLoginFlow(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	_, _ = setupAdmin(t, s, ts)

	res := call(t, ts, "POST", "/api/v1/login", map[string]string{"password": "wrong"}, "", "")
	if res.status != 401 {
		t.Fatalf("wrong password status=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/login", map[string]string{"password": "correct horse battery"}, "", "")
	if res.status != 200 || res.cookie == "" {
		t.Fatalf("login=%d %v", res.status, res.body)
	}
	res = call(t, ts, "GET", "/api/v1/status", nil, res.cookie, "")
	if res.status != 200 {
		t.Fatalf("status=%d", res.status)
	}
}

func TestSitesCRUD(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)

	site := map[string]any{
		"id": "app2", "mode": "path", "path": "/app2/", "strip_prefix": true,
		"upstreams": []map[string]any{{"url": "http://127.0.0.1:9090"}},
	}
	res := call(t, ts, "POST", "/api/v1/sites", site, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("create site=%d %v", res.status, res.body)
	}
	res = call(t, ts, "GET", "/api/v1/sites", nil, cookie, "")
	data := res.body["data"].(map[string]any)
	if len(data["sites"].([]any)) != 2 {
		t.Fatalf("sites=%v", data)
	}
	res = call(t, ts, "DELETE", "/api/v1/sites/app2", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("delete=%d %v", res.status, res.body)
	}
}

func TestKnockCertShieldFirewall(t *testing.T) {
	s, _, ff, fc := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)

	res := call(t, ts, "GET", "/api/v1/certs", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("certs=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/certs/generate", map[string]any{"name": "default", "ips": []string{"10.0.0.5"}}, cookie, csrf)
	if res.status != 200 || fc.gen != 1 {
		t.Fatalf("cert gen=%d %v gen=%d", res.status, res.body, fc.gen)
	}

	res = call(t, ts, "GET", "/api/v1/shield", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("shield=%d %v", res.status, res.body)
	}
	res = call(t, ts, "PUT", "/api/v1/shield", map[string]any{"profiles": map[string]any{"medium": map[string]any{"request": map[string]any{}}}}, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("shield put=%d %v", res.status, res.body)
	}

	res = call(t, ts, "GET", "/api/v1/firewall", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("fw=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/apply?safe_seconds=0", nil, cookie, csrf)
	if res.status != 200 || ff.applied != 1 {
		t.Fatalf("fw apply=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/confirm", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("fw confirm=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/allow", map[string]any{"ip": "10.0.0.5", "ttl": 60}, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("fw allow=%d %v", res.status, res.body)
	}

	res = call(t, ts, "POST", "/api/v1/knock/clients", map[string]any{"id": "ops", "profile": "sm", "allow_actions": []string{"ssh"}}, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("knock create=%d %v", res.status, res.body)
	}
	data := res.body["data"].(map[string]any)
	if data["key"] == "" {
		t.Fatal("missing key")
	}
	res = call(t, ts, "GET", "/api/v1/knock", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("knock=%d %v", res.status, res.body)
	}
	res = call(t, ts, "DELETE", "/api/v1/knock/clients/ops", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("knock delete=%d %v", res.status, res.body)
	}

	res = call(t, ts, "GET", "/api/v1/logs?type=audit&lines=10", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("logs=%d %v", res.status, res.body)
	}
}

func TestBindHelpers(t *testing.T) {
	if randomToken(8) == randomToken(8) {
		t.Fatal("tokens collided")
	}
	l := newLimiter(2, time.Minute)
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Fatal("limiter")
	}
	if _, _, err := net.SplitHostPort("127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if filepath.Base("/a/b") != "b" {
		t.Fatal("filepath")
	}
}

func TestNginxConfigAPI(t *testing.T) {
	s, fa, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	if err := os.MkdirAll(filepath.Dir(s.NginxConfig), 0o750); err != nil {
		t.Fatal(err)
	}
	content := "worker_processes 1;\n"
	if err := os.WriteFile(s.NginxConfig, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	res := call(t, ts, "GET", "/api/v1/nginx/config", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("get nginx=%d %v", res.status, res.body)
	}
	data := res.body["data"].(map[string]any)
	if data["content"] != content {
		t.Fatalf("content=%v", data["content"])
	}
	res = call(t, ts, "POST", "/api/v1/nginx/validate", map[string]string{"content": content}, cookie, csrf)
	if res.status != 200 || fa.validated == 0 {
		t.Fatalf("validate nginx=%d %v", res.status, res.body)
	}
	res = call(t, ts, "PUT", "/api/v1/nginx/config", map[string]string{"content": content}, cookie, csrf)
	if res.status != 200 || fa.applied == 0 {
		t.Fatalf("put nginx=%d %v", res.status, res.body)
	}
}
