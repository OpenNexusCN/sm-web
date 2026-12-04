// Package setup implements the wukong admin console and HTTP API.
package setup

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"wukong/internal/certs"
	"wukong/internal/config"
	"wukong/internal/fw"
	"wukong/internal/nginx"
	"wukong/web"
)

// Applier is the nginx config apply pipeline (injectable for tests).
type Applier interface {
	Apply([]byte) error
	Validate([]byte) error
	Rollback() error
}

// FirewallOps is the subset of fw.Manager used by the console.
type FirewallOps interface {
	BackendName() (string, error)
	Apply(context.Context, config.FirewallConfig, int) ([]byte, error)
	Rollback(context.Context, []byte) error
	Allow(context.Context, netip.Addr, []int, time.Duration) error
	Ban(context.Context, netip.Addr, time.Duration) error
	Status(context.Context) ([]byte, error)
}

// CertManager is the certificate bundle manager used by the console.
type CertManager interface {
	List(context.Context, string) ([]certs.Info, error)
	Generate(context.Context, string, certs.Options) error
	Inspect(context.Context, string) (certs.Info, error)
}

// Server is the admin console.
type Server struct {
	Prefix string
	Addr   string

	ConfigPath  string
	NginxConfig string
	DataDir     string
	LogDir      string
	CertDir     string
	ShieldRules string
	ActionsFile string
	ClientsDir  string
	AuditPath   string

	Auth     *Auth
	Sessions *Sessions
	Audit    *Audit
	Applier  Applier
	FW       FirewallOps
	Certs    CertManager

	setupToken   string
	loginLimiter *limiter
	setupLimiter *limiter

	fwMu       sync.Mutex
	fwSnapshot []byte
	fwTimer    *time.Timer

	mux *http.ServeMux
	now func() time.Time
}

// New creates a server and initializes first-run auth. The setup token is
// available through SetupToken (and printed by the CLI when non-empty).
func New(prefix, addr string) (*Server, error) {
	if prefix == "" {
		prefix = "/opt/apps/wukong"
	}
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	s := &Server{
		Prefix:       prefix,
		Addr:         addr,
		ConfigPath:   filepath.Join(prefix, "conf", "wukong.json"),
		NginxConfig:  filepath.Join(prefix, "conf", "nginx", "wukong.conf"),
		DataDir:      filepath.Join(prefix, "data"),
		LogDir:       filepath.Join(prefix, "logs"),
		CertDir:      filepath.Join(prefix, "certs"),
		ShieldRules:  filepath.Join(prefix, "conf", "shield", "rules.json"),
		ActionsFile:  filepath.Join(prefix, "conf", "knock", "actions.json"),
		ClientsDir:   filepath.Join(prefix, "conf", "knock", "clients.d"),
		AuditPath:    filepath.Join(prefix, "data", "audit.log"),
		loginLimiter: newLimiter(8, time.Minute),
		setupLimiter: newLimiter(5, 10*time.Minute),
		now:          time.Now,
	}
	for _, dir := range []string{s.DataDir, s.LogDir, s.CertDir,
		filepath.Dir(s.ConfigPath), filepath.Dir(s.ShieldRules),
		filepath.Dir(s.ActionsFile), s.ClientsDir,
		filepath.Join(prefix, "run"), filepath.Join(prefix, "cache", "client_temp"),
		filepath.Join(prefix, "cache", "proxy_temp"), filepath.Join(prefix, "njs"),
		filepath.Join(prefix, "share", "errors")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	s.Auth = NewAuth(s.DataDir)
	required, token, err := s.Auth.Init()
	if err != nil {
		return nil, err
	}
	if required {
		s.setupToken = token
	}
	s.Sessions = NewSessions(30 * time.Minute)
	s.Audit, err = NewAudit(s.AuditPath)
	if err != nil {
		return nil, err
	}
	s.Applier = &nginx.Applier{
		Prefix:      prefix,
		Binary:      filepath.Join(prefix, "bin", "wukong"),
		ConfigPath:  filepath.Join(prefix, "conf", "nginx", "wukong.conf"),
		SnapshotDir: filepath.Join(prefix, "data", "snapshots"),
		PidPath:     filepath.Join(prefix, "run", "wukong.pid"),
		Service:     "wukong.service",
		Run: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
	}
	s.FW = fw.New("auto", filepath.Join(prefix, "data", "fw"))
	s.Certs = certs.New(filepath.Join(prefix, "tools", "openssl"), filepath.Join(prefix, "conf", "openssl.cnf"))
	s.routes()
	return s, nil
}

// SetupToken returns the first-run token when setup is required.
func (s *Server) SetupToken() string { return s.setupToken }

// Handler returns the HTTP handler with security middleware.
func (s *Server) Handler() http.Handler {
	return s.withSecurity(s.mux)
}

// ListenAndServe starts the console.
func (s *Server) ListenAndServe() error {
	srv := &http.Server{
		Addr:              s.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	// Static UI.
	sub, _ := fs.Sub(web.FS, ".")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/v1/session", s.handleSession)
	mux.HandleFunc("/api/v1/setup", s.handleSetup)
	mux.HandleFunc("/api/v1/login", s.handleLogin)
	mux.HandleFunc("/api/v1/logout", s.handleLogout)
	mux.HandleFunc("/api/v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("/api/v1/config", s.auth(s.handleConfig))
	mux.HandleFunc("/api/v1/config/validate", s.auth(s.handleConfigValidate))
	mux.HandleFunc("/api/v1/config/apply", s.auth(s.handleConfigApply))
	mux.HandleFunc("/api/v1/config/rollback", s.auth(s.handleConfigRollback))
	mux.HandleFunc("/api/v1/nginx/config", s.auth(s.handleNginxConfig))
	mux.HandleFunc("/api/v1/nginx/validate", s.auth(s.handleNginxValidate))
	mux.HandleFunc("/api/v1/sites", s.auth(s.handleSites))
	mux.HandleFunc("/api/v1/sites/", s.auth(s.handleSiteByID))
	mux.HandleFunc("/api/v1/certs", s.auth(s.handleCerts))
	mux.HandleFunc("/api/v1/certs/generate", s.auth(s.handleCertGenerate))
	mux.HandleFunc("/api/v1/shield", s.auth(s.handleShield))
	mux.HandleFunc("/api/v1/firewall", s.auth(s.handleFirewall))
	mux.HandleFunc("/api/v1/firewall/apply", s.auth(s.handleFirewallApply))
	mux.HandleFunc("/api/v1/firewall/confirm", s.auth(s.handleFirewallConfirm))
	mux.HandleFunc("/api/v1/firewall/rollback", s.auth(s.handleFirewallRollback))
	mux.HandleFunc("/api/v1/firewall/allow", s.auth(s.handleFirewallAllow))
	mux.HandleFunc("/api/v1/firewall/ban", s.auth(s.handleFirewallBan))
	mux.HandleFunc("/api/v1/knock", s.auth(s.handleKnock))
	mux.HandleFunc("/api/v1/knock/clients", s.auth(s.handleKnockClients))
	mux.HandleFunc("/api/v1/knock/clients/", s.auth(s.handleKnockClientByID))
	mux.HandleFunc("/api/v1/knock/actions", s.auth(s.handleKnockActions))
	mux.HandleFunc("/api/v1/logs", s.auth(s.handleLogs))
	s.mux = mux
}

func (s *Server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

type ctxKey int

const sessionKey ctxKey = 1

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "not authenticated")
			return
		}
		sess, ok := s.Sessions.Get(c.Value)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			got := r.Header.Get(csrfHeader)
			if subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
				writeErr(w, http.StatusForbidden, "invalid csrf token")
				return
			}
		}
		ctx := context.WithValue(r.Context(), sessionKey, sess)
		next(w, r.WithContext(ctx))
	}
}

func sessionFrom(r *http.Request) session {
	s, _ := r.Context().Value(sessionKey).(session)
	return s
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	resp := map[string]any{
		"setup_required": s.Auth.SetupRequired(),
		"authenticated":  false,
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		if sess, ok := s.Sessions.Get(c.Value); ok {
			resp["authenticated"] = true
			resp["csrf"] = sess.CSRF
		}
	}
	writeOK(w, resp)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := s.clientIP(r)
	if !s.setupLimiter.allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	var body struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.Auth.Setup(body.Token, body.Password); err != nil {
		s.Audit.Write("setup", ip, "setup", err.Error(), false)
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.setupToken = ""
	tok, csrf := s.Sessions.Create(ip)
	s.setCookie(w, r, tok)
	s.Audit.Write("admin", ip, "setup", "admin password created", true)
	writeOK(w, map[string]any{"csrf": csrf})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := s.clientIP(r)
	if !s.loginLimiter.allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if !s.Auth.Verify(body.Password) {
		s.Audit.Write("admin", ip, "login", "invalid password", false)
		writeErr(w, http.StatusUnauthorized, "invalid password")
		return
	}
	tok, csrf := s.Sessions.Create(ip)
	s.setCookie(w, r, tok)
	s.Audit.Write("admin", ip, "login", "", true)
	writeOK(w, map[string]any{"csrf": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.Sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
	writeOK(w, map[string]any{})
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
		Expires: s.now().Add(30 * time.Minute),
	})
}

func (s *Server) actor(r *http.Request) string { return "admin" }

func writeOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	defer r.Body.Close()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return false
	}
	return true
}

func atomicWrite(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".wukong-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}
