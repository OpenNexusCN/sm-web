package setup

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	pbkdf2Iterations = 600000
	sessionCookie    = "wukong_session"
	csrfHeader       = "X-CSRF-Token"
)

type adminRecord struct {
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
	Created    string `json:"created"`
}

// Auth manages first-run setup and password login.
type Auth struct {
	dir       string
	adminPath string
	tokenPath string

	mu         sync.Mutex
	rec        *adminRecord
	Iterations int // tests may lower this; production default is 600000
}

// NewAuth returns an auth store rooted at dir.
func NewAuth(dir string) *Auth {
	return &Auth{
		dir:       dir,
		adminPath: filepath.Join(dir, "admin.json"),
		tokenPath: filepath.Join(dir, "setup-token"),
	}
}

// Init loads the admin record or creates a first-run token. The returned
// token is only non-empty when setup is required.
func (a *Auth) Init() (bool, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return false, "", err
	}
	data, err := os.ReadFile(a.adminPath)
	if err == nil {
		var rec adminRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return false, "", fmt.Errorf("decode admin: %w", err)
		}
		a.rec = &rec
		return false, "", nil
	}
	if !os.IsNotExist(err) {
		return false, "", err
	}
	token, err := os.ReadFile(a.tokenPath)
	if err == nil && len(token) >= 16 {
		return true, string(token), nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return false, "", err
	}
	token = []byte(base64.RawURLEncoding.EncodeToString(raw))
	if err := os.WriteFile(a.tokenPath, token, 0o600); err != nil {
		return false, "", err
	}
	return true, string(token), nil
}

// SetupRequired reports whether no admin exists yet.
func (a *Auth) SetupRequired() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rec == nil
}

// Setup consumes the first-run token and creates the admin password.
func (a *Auth) Setup(token, password string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.rec != nil {
		return errors.New("admin already configured")
	}
	expected, err := os.ReadFile(a.tokenPath)
	if err != nil {
		return errors.New("setup token missing")
	}
	if subtle.ConstantTimeCompare([]byte(token), expected) != 1 {
		return errors.New("invalid setup token")
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	iters := a.Iterations
	if iters <= 0 {
		iters = pbkdf2Iterations
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, iters, 32)
	if err != nil {
		return err
	}
	rec := adminRecord{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Hash:       base64.StdEncoding.EncodeToString(hash),
		Iterations: iters,
		Created:    time.Now().UTC().Format(time.RFC3339),
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	tmp := a.adminPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, a.adminPath); err != nil {
		return err
	}
	a.rec = &rec
	_ = os.Remove(a.tokenPath)
	return nil
}

// Verify checks a password against the admin record.
func (a *Auth) Verify(password string) bool {
	a.mu.Lock()
	rec := a.rec
	a.mu.Unlock()
	if rec == nil {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(rec.Salt)
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(rec.Hash)
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rec.Iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func checkPassword(p string) error {
	if len(p) < 12 {
		return errors.New("password must be at least 12 characters")
	}
	if len(p) > 256 {
		return errors.New("password too long")
	}
	return nil
}

type session struct {
	CSRF    string
	IP      string
	Expires time.Time
}

// Sessions is an in-memory session store.
type Sessions struct {
	mu      sync.Mutex
	timeout time.Duration
	m       map[string]session
}

// NewSessions creates a store with an idle timeout.
func NewSessions(timeout time.Duration) *Sessions {
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}
	return &Sessions{timeout: timeout, m: make(map[string]session)}
}

// Create returns a new session token and CSRF token.
func (s *Sessions) Create(ip string) (string, string) {
	tok := randomToken(32)
	csrf := randomToken(24)
	s.mu.Lock()
	s.m[tok] = session{CSRF: csrf, IP: ip, Expires: time.Now().Add(s.timeout)}
	s.mu.Unlock()
	return tok, csrf
}

// Get returns a live session and extends its idle timeout.
func (s *Sessions) Get(tok string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[tok]
	if !ok {
		return session{}, false
	}
	if time.Now().After(sess.Expires) {
		delete(s.m, tok)
		return session{}, false
	}
	sess.Expires = time.Now().Add(s.timeout)
	s.m[tok] = sess
	return sess, true
}

// Delete removes a session.
func (s *Sessions) Delete(tok string) {
	s.mu.Lock()
	delete(s.m, tok)
	s.mu.Unlock()
}

func randomToken(n int) string {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, hits: make(map[string][]time.Time)}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	h := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			h = append(h, t)
		}
	}
	if len(h) >= l.limit {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}
