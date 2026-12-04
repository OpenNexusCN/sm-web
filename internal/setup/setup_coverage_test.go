package setup

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSetupErrorsAndLogout(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	res := call(t, ts, "POST", "/api/v1/login", map[string]string{"password": "x"}, "", "")
	if res.status != 401 {
		t.Fatalf("login before setup=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/setup", map[string]string{"token": "bad", "password": "correct horse battery"}, "", "")
	if res.status != 401 {
		t.Fatalf("bad token=%d %v", res.status, res.body)
	}
	token := s.SetupToken()
	res = call(t, ts, "POST", "/api/v1/setup", map[string]string{"token": token, "password": "short"}, "", "")
	if res.status != 401 {
		t.Fatalf("short password=%d", res.status)
	}
	cookie, csrf := setupAdmin(t, s, ts)
	res = call(t, ts, "POST", "/api/v1/setup", map[string]string{"token": token, "password": "correct horse battery"}, "", "")
	if res.status != 401 {
		t.Fatalf("duplicate setup=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/logout", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("logout=%d", res.status)
	}
	res = call(t, ts, "GET", "/api/v1/status", nil, cookie, "")
	if res.status != 401 {
		t.Fatalf("old session=%d", res.status)
	}
}

func TestSessionsAndAudit(t *testing.T) {
	sess := NewSessions(20 * time.Millisecond)
	tok, csrf := sess.Create("127.0.0.1")
	if tok == "" || csrf == "" {
		t.Fatal("empty session")
	}
	if _, ok := sess.Get(tok); !ok {
		t.Fatal("session missing")
	}
	time.Sleep(30 * time.Millisecond)
	if _, ok := sess.Get(tok); ok {
		t.Fatal("expired session accepted")
	}
	sess.Delete(tok)

	a, err := NewAudit(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	a.Write("admin", "127.0.0.1", "test", "detail", true)
	a.Write("admin", "127.0.0.1", "test2", "", true)
	lines, err := a.Tail(1)
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "test2") {
		t.Fatalf("tail=%v err=%v", lines, err)
	}
	_ = a.Close()
}

func TestStaticAndSecurityHeaders(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	resp, err := ts.Client().Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("static status=%d csp=%q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"))
	}
}

func TestConfigPutAndValidate(t *testing.T) {
	s, fa, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)

	var cfg map[string]any
	_ = json.Unmarshal(testConfigJSON(), &cfg)
	// Put the valid config with apply.
	res := call(t, ts, "PUT", "/api/v1/config?apply=1", cfg, cookie, csrf)
	if res.status != 200 || fa.applied == 0 {
		t.Fatalf("put=%d %v", res.status, res.body)
	}
	res = call(t, ts, "PUT", "/api/v1/config", map[string]any{"bad": true}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("bad put=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/config/validate", cfg, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("validate body=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/config/validate", map[string]any{"bad": true}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("validate bad=%d", res.status)
	}
	fa.err = contextErr{}
	res = call(t, ts, "POST", "/api/v1/config/apply", nil, cookie, csrf)
	if res.status == 200 {
		t.Fatal("apply error accepted")
	}
}

func TestSitesPutErrors(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)

	site := map[string]any{
		"id": "app", "mode": "path", "path": "/app/", "strip_prefix": true,
		"upstreams": []map[string]any{{"url": "http://127.0.0.1:9090"}},
	}
	res := call(t, ts, "PUT", "/api/v1/sites/app", site, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("put site=%d %v", res.status, res.body)
	}
	res = call(t, ts, "PUT", "/api/v1/sites/other", site, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("id mismatch=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/sites", map[string]any{"id": "bad id"}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("bad site=%d", res.status)
	}
	res = call(t, ts, "DELETE", "/api/v1/sites/missing", nil, cookie, csrf)
	if res.status != 404 {
		t.Fatalf("missing delete=%d", res.status)
	}
}

func TestOpsErrors(t *testing.T) {
	s, _, ff, fc := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)

	fc.err = contextErr{}
	res := call(t, ts, "POST", "/api/v1/certs/generate", map[string]any{"name": "default"}, cookie, csrf)
	if res.status == 200 {
		t.Fatal("cert error accepted")
	}
	res = call(t, ts, "PUT", "/api/v1/shield", map[string]any{"bad": true}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("shield bad=%d", res.status)
	}
	res = call(t, ts, "PUT", "/api/v1/knock/actions", map[string]any{"actions": map[string]any{"x": map[string]any{"script": "relative"}}}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("actions bad=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/knock/clients", map[string]any{"id": "bad id"}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("client bad id=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/knock/clients", map[string]any{"id": "x", "profile": "nope"}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("client bad profile=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/knock/clients", map[string]any{"id": "x", "profile": "sm", "allow_cidrs": []string{"bad"}}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("client bad cidr=%d", res.status)
	}
	res = call(t, ts, "DELETE", "/api/v1/knock/clients/missing", nil, cookie, csrf)
	if res.status != 404 {
		t.Fatalf("client missing=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/allow", map[string]any{"ip": "bad"}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("fw allow bad ip=%d", res.status)
	}
	ff.err = contextErr{}
	res = call(t, ts, "POST", "/api/v1/firewall/apply?safe_seconds=0", nil, cookie, csrf)
	if res.status == 200 {
		t.Fatal("fw apply error accepted")
	}
	res = call(t, ts, "POST", "/api/v1/firewall/rollback", nil, cookie, csrf)
	if res.status == 200 {
		t.Fatal("fw rollback error accepted")
	}
}

func TestLogsTypesAndErrors(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, _ := setupAdmin(t, s, ts)
	for _, name := range []string{"access.log", "error.log", "knock.log"} {
		_ = os.WriteFile(filepath.Join(s.LogDir, name), []byte("line\n"), 0o640)
	}
	for _, typ := range []string{"audit", "access", "error", "knock", "shield"} {
		res := call(t, ts, "GET", "/api/v1/logs?type="+typ, nil, cookie, "")
		if res.status != 200 {
			t.Fatalf("logs %s=%d %v", typ, res.status, res.body)
		}
	}
	res := call(t, ts, "GET", "/api/v1/logs?type=nope", nil, cookie, "")
	if res.status != 400 {
		t.Fatalf("bad log type=%d", res.status)
	}
}

func TestAuthHelpers(t *testing.T) {
	if err := checkPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := checkPassword(strings.Repeat("a", 300)); err == nil {
		t.Fatal("long password accepted")
	}
	a := NewAuth(t.TempDir())
	if a.SetupRequired() != true {
		t.Fatal("new auth not setup")
	}
	if a.Verify("x") {
		t.Fatal("verify without admin")
	}
	if err := a.Setup("bad", "correct horse battery"); err == nil {
		t.Fatal("setup without token accepted")
	}
}

type contextErr struct{}

func (contextErr) Error() string { return "boom" }

func TestShieldApplyAndFirewallBan(t *testing.T) {
	s, fa, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	res := call(t, ts, "PUT", "/api/v1/shield?apply=1", map[string]any{"profiles": map[string]any{"medium": map[string]any{"request": map[string]any{}}}}, cookie, csrf)
	if res.status != 200 || fa.applied == 0 {
		t.Fatalf("shield apply=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/ban", map[string]any{"ip": "10.0.0.9", "ttl": 60}, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("fw ban=%d %v", res.status, res.body)
	}
}

func TestMissingConfigAndErrors(t *testing.T) {
	prefix := t.TempDir()
	s, err := New(prefix, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Applier, s.FW, s.Certs = &fakeApplier{}, &fakeFW{}, &fakeCerts{err: contextErr{}}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	for _, path := range []string{"/api/v1/config", "/api/v1/config/apply", "/api/v1/sites", "/api/v1/firewall"} {
		method := "GET"
		if strings.Contains(path, "apply") {
			method = "POST"
		}
		res := call(t, ts, method, path, nil, cookie, csrf)
		if res.status != 404 && res.status != 405 {
			t.Fatalf("%s %s=%d %v", method, path, res.status, res.body)
		}
	}
	res := call(t, ts, "GET", "/api/v1/certs", nil, cookie, "")
	if res.status != 500 {
		t.Fatalf("cert error=%d", res.status)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/apply?safe_seconds=0", nil, cookie, csrf)
	if res.status == 200 {
		t.Fatal("fw apply without config accepted")
	}
}

func TestKnockActionsValidAndMethods(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	res := call(t, ts, "PUT", "/api/v1/knock/actions", map[string]any{"actions": map[string]any{"ssh": map[string]any{"script": "/bin/true", "ttl": 60, "open_ports": []int{22}}}}, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("actions=%d %v", res.status, res.body)
	}
	res = call(t, ts, "GET", "/api/v1/sites/app", nil, cookie, "")
	if res.status != 405 {
		t.Fatalf("site get=%d", res.status)
	}
	res = call(t, ts, "PUT", "/api/v1/sites/app", map[string]any{"bad": true}, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("site put bad=%d", res.status)
	}
}

func TestAuthReloadAndStatic(t *testing.T) {
	dir := t.TempDir()
	a := NewAuth(dir)
	a.Iterations = 1000
	required, token, err := a.Init()
	if err != nil || !required || token == "" {
		t.Fatalf("init=%v %q %v", required, token, err)
	}
	if err := a.Setup(token, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	b := NewAuth(dir)
	required, _, err = b.Init()
	if err != nil || required {
		t.Fatalf("reload required=%v err=%v", required, err)
	}
	if !b.Verify("correct horse battery") || b.Verify("wrong") {
		t.Fatal("verify reload")
	}
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	resp, err := ts.Client().Get(ts.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("app.js=%d", resp.StatusCode)
	}
}

func TestConfigTrailingAndLogsEmpty(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	req, _ := http.NewRequest("PUT", ts.URL+"/api/v1/config", strings.NewReader(`{"version":1}{"x":2}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "wukong_session="+cookie)
	req.Header.Set("X-CSRF-Token", csrf)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("trailing config=%d", resp.StatusCode)
	}
	_ = os.Remove(filepath.Join(s.LogDir, "access.log"))
	res := call(t, ts, "GET", "/api/v1/logs?type=access", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("empty logs=%d", res.status)
	}
}

func TestConfigNoApplyAndRollbackErrors(t *testing.T) {
	s, fa, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	var cfg map[string]any
	_ = json.Unmarshal(testConfigJSON(), &cfg)
	res := call(t, ts, "PUT", "/api/v1/config", cfg, cookie, csrf)
	if res.status != 200 || fa.validated == 0 {
		t.Fatalf("put validate=%d %v", res.status, res.body)
	}
	fa.err = contextErr{}
	res = call(t, ts, "POST", "/api/v1/config/rollback", nil, cookie, csrf)
	if res.status == 200 {
		t.Fatal("rollback error accepted")
	}
}

func TestJSONErrorsAndPath(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	for _, tc := range []struct{ method, path, cookie, csrf string }{
		{"POST", "/api/v1/login", "", ""},
		{"POST", "/api/v1/sites", cookie, csrf},
		{"PUT", "/api/v1/shield", cookie, csrf},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader("{"))
		if tc.cookie != "" {
			req.Header.Set("Cookie", "wukong_session="+tc.cookie)
			req.Header.Set("X-CSRF-Token", tc.csrf)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("%s %s=%d", tc.method, tc.path, resp.StatusCode)
		}
	}
	res := call(t, ts, "GET", "/api/v1/sites/a/b", nil, cookie, "")
	if res.status != 400 {
		t.Fatalf("bad path=%d", res.status)
	}
}

func TestFirewallStatusErrorAndRollback(t *testing.T) {
	s, _, ff, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	ff.err = contextErr{}
	res := call(t, ts, "GET", "/api/v1/firewall", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("fw status=%d", res.status)
	}
	ff.err = nil
	res = call(t, ts, "POST", "/api/v1/firewall/apply?safe_seconds=0", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("fw apply=%d %v", res.status, res.body)
	}
	res = call(t, ts, "POST", "/api/v1/firewall/rollback", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("fw rollback=%d %v", res.status, res.body)
	}
}

func TestSessionAfterLogin(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, _ := setupAdmin(t, s, ts)
	res := call(t, ts, "GET", "/api/v1/session", nil, cookie, "")
	if res.status != 200 || res.body["data"].(map[string]any)["authenticated"] != true {
		t.Fatalf("session=%v", res.body)
	}
}

func TestAuthBadAdminJSON(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "admin.json"), []byte("{"), 0o600)
	a := NewAuth(dir)
	if _, _, err := a.Init(); err == nil {
		t.Fatal("bad admin json accepted")
	}
	l := newLimiter(1, 10*time.Millisecond)
	if !l.allow("x") || l.allow("x") {
		t.Fatal("limiter initial")
	}
	time.Sleep(20 * time.Millisecond)
	if !l.allow("x") {
		t.Fatal("limiter expiry")
	}
}

func TestFirewallTimerAndMisc(t *testing.T) {
	s, _, ff, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	res := call(t, ts, "POST", "/api/v1/firewall/apply?safe_seconds=1", nil, cookie, csrf)
	if res.status != 200 {
		t.Fatalf("apply=%d", res.status)
	}
	time.Sleep(1200 * time.Millisecond)
	if ff.rollbacks.Load() == 0 {
		t.Fatal("auto rollback not called")
	}
	// setup with malformed JSON
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/setup", strings.NewReader("{"))
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("setup bad json: %v %d", err, resp.StatusCode)
	}
	resp.Body.Close()
	// knock with missing actions file
	_ = os.Remove(s.ActionsFile)
	res = call(t, ts, "GET", "/api/v1/knock", nil, cookie, "")
	if res.status != 200 {
		t.Fatalf("knock missing actions=%d %v", res.status, res.body)
	}
	// logs path that is a directory
	if err := os.Mkdir(filepath.Join(s.LogDir, "bad.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	res = call(t, ts, "GET", "/api/v1/logs?type=access", nil, cookie, "")
	if res.status != 200 && res.status != 500 {
		t.Fatalf("logs dir=%d", res.status)
	}
	// invalid knock client path
	res = call(t, ts, "DELETE", "/api/v1/knock/clients/bad/id", nil, cookie, csrf)
	if res.status != 400 {
		t.Fatalf("bad client id=%d", res.status)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	s, _, _, _ := newTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cookie, csrf := setupAdmin(t, s, ts)
	cases := []struct{ method, path string }{
		{"GET", "/api/v1/setup"},
		{"GET", "/api/v1/login"},
		{"POST", "/api/v1/session"},
		{"POST", "/api/v1/status"},
		{"DELETE", "/api/v1/config"},
		{"PUT", "/api/v1/config/validate"},
		{"GET", "/api/v1/config/apply"},
		{"GET", "/api/v1/config/rollback"},
		{"PUT", "/api/v1/sites"},
		{"POST", "/api/v1/sites/app"},
		{"POST", "/api/v1/certs"},
		{"GET", "/api/v1/certs/generate"},
		{"DELETE", "/api/v1/shield"},
		{"POST", "/api/v1/firewall"},
		{"GET", "/api/v1/firewall/apply"},
		{"GET", "/api/v1/firewall/confirm"},
		{"GET", "/api/v1/firewall/rollback"},
		{"GET", "/api/v1/firewall/allow"},
		{"GET", "/api/v1/firewall/ban"},
		{"POST", "/api/v1/knock"},
		{"GET", "/api/v1/knock/clients"},
		{"POST", "/api/v1/knock/clients/x"},
		{"GET", "/api/v1/knock/actions"},
		{"POST", "/api/v1/logs"},
	}
	for _, tc := range cases {
		res := call(t, ts, tc.method, tc.path, map[string]any{}, cookie, csrf)
		if res.status != 405 {
			t.Fatalf("%s %s=%d %v", tc.method, tc.path, res.status, res.body)
		}
	}
}
