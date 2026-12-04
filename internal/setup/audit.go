package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type auditEvent struct {
	Time   string `json:"time"`
	Actor  string `json:"actor"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Detail string `json:"detail,omitempty"`
	OK     bool   `json:"ok"`
}

// Audit appends admin actions to a JSONL file.
type Audit struct {
	mu sync.Mutex
	f  *os.File
}

// NewAudit opens (or creates) the audit file.
func NewAudit(path string) (*Audit, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Audit{f: f}, nil
}

// Write records one action.
func (a *Audit) Write(actor, ip, action, detail string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := auditEvent{
		Time: time.Now().UTC().Format(time.RFC3339), Actor: actor, IP: ip,
		Action: action, Detail: detail, OK: ok,
	}
	data, _ := json.Marshal(e)
	_, _ = a.f.Write(append(data, '\n'))
}

// Tail returns the last n lines.
func (a *Audit) Tail(n int) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	name := a.f.Name()
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if n > 0 && len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines, nil
}

// Close closes the audit file.
func (a *Audit) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}
