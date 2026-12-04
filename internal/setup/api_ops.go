package setup

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"wukong/internal/knock"
)

func (s *Server) handleShield(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data, err := os.ReadFile(s.ShieldRules)
		if err != nil {
			if os.IsNotExist(err) {
				writeOK(w, map[string]any{"rules": json.RawMessage(`{"profiles":{}}`)})
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !json.Valid(data) {
			writeErr(w, http.StatusInternalServerError, "rules file is not valid json")
			return
		}
		writeOK(w, map[string]any{"rules": json.RawMessage(data)})
	case http.MethodPut:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err != nil || !json.Valid(body) {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		var doc struct {
			Profiles map[string]json.RawMessage `json:"profiles"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || len(doc.Profiles) == 0 {
			writeErr(w, http.StatusBadRequest, "profiles are required")
			return
		}
		if err := atomicWrite(s.ShieldRules, body, 0o640); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		applied := false
		if r.URL.Query().Get("apply") == "1" {
			cfg, err := s.loadConfig()
			if err != nil {
				writeErr(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			rendered, err := s.render(cfg)
			if err == nil {
				err = s.Applier.Apply(rendered)
			}
			if err != nil {
				writeErr(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
			applied = true
		}
		s.Audit.Write(s.actor(r), s.clientIP(r), "shield.update", "", true)
		writeOK(w, map[string]any{"saved": true, "applied": applied})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	backend, _ := s.FW.BackendName()
	out, statusErr := s.FW.Status(r.Context())
	resp := map[string]any{
		"config":  cfg.Firewall,
		"backend": backend,
		"status":  string(out),
	}
	if statusErr != nil {
		resp["status_error"] = statusErr.Error()
	}
	writeOK(w, resp)
}

func (s *Server) handleFirewallApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	safe := 600
	if v := r.URL.Query().Get("safe_seconds"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 3600 {
			safe = n
		}
	}
	httpPort := cfg.Listen.HTTP
	if cfg.Listen.HTTPDisabled {
		httpPort = 0
	}
	snap, err := s.FW.Apply(context.Background(), cfg.Firewall, httpPort)
	if err != nil {
		s.Audit.Write(s.actor(r), s.clientIP(r), "firewall.apply", "", false)
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.fwMu.Lock()
	s.fwSnapshot = snap
	if s.fwTimer != nil {
		s.fwTimer.Stop()
	}
	if safe > 0 {
		s.fwTimer = time.AfterFunc(time.Duration(safe)*time.Second, func() {
			s.fwMu.Lock()
			snapshot := s.fwSnapshot
			s.fwSnapshot = nil
			s.fwTimer = nil
			s.fwMu.Unlock()
			// nil snapshot is meaningful: rollback removes our rules, which is
			// exactly what is needed after a failed first apply.
			_ = s.FW.Rollback(context.Background(), snapshot)
		})
	}
	s.fwMu.Unlock()
	s.Audit.Write(s.actor(r), s.clientIP(r), "firewall.apply", "safe="+strconv.Itoa(safe), true)
	writeOK(w, map[string]any{"applied": true, "safe_seconds": safe})
}

func (s *Server) handleFirewallConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.fwMu.Lock()
	if s.fwTimer != nil {
		s.fwTimer.Stop()
		s.fwTimer = nil
	}
	s.fwSnapshot = nil
	s.fwMu.Unlock()
	s.Audit.Write(s.actor(r), s.clientIP(r), "firewall.confirm", "", true)
	writeOK(w, map[string]any{"confirmed": true})
}

func (s *Server) handleFirewallRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.fwMu.Lock()
	if s.fwTimer != nil {
		s.fwTimer.Stop()
		s.fwTimer = nil
	}
	snapshot := s.fwSnapshot
	s.fwSnapshot = nil
	s.fwMu.Unlock()
	if err := s.FW.Rollback(context.Background(), snapshot); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "firewall.rollback", "", true)
	writeOK(w, map[string]any{"rolled_back": true})
}

func (s *Server) handleFirewallAllow(w http.ResponseWriter, r *http.Request) {
	s.firewallIPAction(w, r, false)
}

func (s *Server) handleFirewallBan(w http.ResponseWriter, r *http.Request) {
	s.firewallIPAction(w, r, true)
}

func (s *Server) firewallIPAction(w http.ResponseWriter, r *http.Request, ban bool) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		IP    string `json:"ip"`
		Ports []int  `json:"ports"`
		TTL   int    `json:"ttl"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	ip, err := netip.ParseAddr(body.IP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid ip")
		return
	}
	if body.TTL <= 0 {
		body.TTL = 600
	}
	if ban {
		err = s.FW.Ban(r.Context(), ip, time.Duration(body.TTL)*time.Second)
	} else {
		err = s.FW.Allow(r.Context(), ip, body.Ports, time.Duration(body.TTL)*time.Second)
	}
	action := "firewall.allow"
	if ban {
		action = "firewall.ban"
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), action, ip.String(), err == nil)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"ip": ip.String(), "ttl": body.TTL})
}

type knockClientView struct {
	ID           string   `json:"id"`
	Profile      string   `json:"profile"`
	AllowActions []string `json:"allow_actions"`
	AllowCIDRs   []string `json:"allow_cidrs"`
}

func (s *Server) handleKnock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	actions, err := knock.LoadActions(s.ActionsFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var views []knockClientView
	clients, err := knock.LoadClients(s.ClientsDir)
	if err == nil {
		for _, c := range clients {
			views = append(views, knockClientView{ID: c.ID, Profile: c.Profile, AllowActions: c.AllowActions, AllowCIDRs: c.AllowCIDRs})
		}
	}
	writeOK(w, map[string]any{
		"config":  cfg.Knock,
		"actions": actions,
		"clients": views,
	})
}

func (s *Server) handleKnockClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body knockClientView
	if !readJSON(w, r, &body) {
		return
	}
	if !safeID(body.ID) {
		writeErr(w, http.StatusBadRequest, "invalid client id")
		return
	}
	if body.Profile == "" {
		body.Profile = "sm"
	}
	if _, err := knock.ParseProfile(body.Profile); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, cidr := range body.AllowCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid cidr: "+cidr)
			return
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		writeErr(w, http.StatusInternalServerError, "random key")
		return
	}
	client := knock.Client{
		ID: body.ID, Key: base64.StdEncoding.EncodeToString(key), Profile: body.Profile,
		AllowActions: body.AllowActions, AllowCIDRs: body.AllowCIDRs,
	}
	data, _ := json.MarshalIndent(client, "", "  ")
	if err := atomicWrite(filepath.Join(s.ClientsDir, body.ID+".json"), append(data, '\n'), 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "knock.client.create", body.ID, true)
	writeOK(w, map[string]any{"id": body.ID, "key": client.Key, "profile": body.Profile})
}

func (s *Server) handleKnockClientByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/knock/clients/")
	if !safeID(id) {
		writeErr(w, http.StatusBadRequest, "invalid client id")
		return
	}
	if err := os.Remove(filepath.Join(s.ClientsDir, id+".json")); err != nil {
		writeErr(w, http.StatusNotFound, "client not found")
		return
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "knock.client.delete", id, true)
	writeOK(w, map[string]any{"deleted": id})
}

func (s *Server) handleKnockActions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil || !json.Valid(body) {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.ActionsFile), ".actions-*.json")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = tmp.Close()
	if _, err := knock.LoadActions(tmpName); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.Rename(tmpName, s.ActionsFile); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "knock.actions.update", "", true)
	writeOK(w, map[string]any{"saved": true})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	typ := r.URL.Query().Get("type")
	if typ == "" {
		typ = "audit"
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 2000 {
		lines = 200
	}
	var path string
	switch typ {
	case "audit":
		path = s.AuditPath
	case "access":
		path = filepath.Join(s.LogDir, "access.log")
	case "error":
		path = filepath.Join(s.LogDir, "error.log")
	case "knock":
		path = filepath.Join(s.LogDir, "knock.log")
	case "shield":
		path = filepath.Join(s.LogDir, "error.log")
	default:
		writeErr(w, http.StatusBadRequest, "unknown log type")
		return
	}
	data, err := tailFile(path, lines)
	if err != nil {
		if os.IsNotExist(err) {
			writeOK(w, map[string]any{"type": typ, "lines": []string{}})
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]any{"type": typ, "lines": data})
}

func tailFile(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ring []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ring = append(ring, sc.Text())
		if len(ring) > n {
			ring = ring[len(ring)-n:]
		}
	}
	return ring, sc.Err()
}

func safeID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) handleNginxConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		data, err := os.ReadFile(s.NginxConfig)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeOK(w, map[string]any{"content": string(data), "path": s.NginxConfig})
	case http.MethodPut:
		var body struct {
			Content string `json:"content"`
		}
		if !readJSON(w, r, &body) {
			return
		}
		if strings.TrimSpace(body.Content) == "" {
			writeErr(w, http.StatusBadRequest, "content is empty")
			return
		}
		if err := s.Applier.Apply([]byte(body.Content)); err != nil {
			s.Audit.Write(s.actor(r), s.clientIP(r), "nginx.config.apply", "", false)
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.Audit.Write(s.actor(r), s.clientIP(r), "nginx.config.apply", "", true)
		writeOK(w, map[string]any{"saved": true, "applied": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleNginxValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if err := s.Applier.Validate([]byte(body.Content)); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"valid": true})
}
