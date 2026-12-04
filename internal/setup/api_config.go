package setup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"wukong/internal/certs"
	"wukong/internal/config"
	"wukong/internal/knock"
	"wukong/internal/nginx"
)

func (s *Server) loadConfig() (*config.Config, error) {
	return config.Load(s.ConfigPath)
}

func (s *Server) saveConfig(cfg *config.Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWrite(s.ConfigPath, data, 0o640)
}

func decodeConfig(data []byte) (*config.Config, error) {
	var cfg config.Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (s *Server) render(cfg *config.Config) ([]byte, error) {
	return nginx.Render(cfg, nginx.Options{
		Prefix:      s.Prefix,
		MimeTypes:   filepath.Join(s.Prefix, "conf", "nginx", "mime.types"),
		ErrorDir:    filepath.Join(s.Prefix, "share", "errors"),
		ShieldJS:    filepath.Join(s.Prefix, "njs", "shield.js"),
		ShieldRules: s.ShieldRules,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	resp := map[string]any{
		"prefix": s.Prefix,
		"config": s.ConfigPath,
	}
	cfg, err := s.loadConfig()
	if err != nil {
		resp["configured"] = false
		resp["config_error"] = err.Error()
	} else {
		resp["configured"] = true
		resp["sites"] = len(cfg.Sites)
		resp["knock_enabled"] = cfg.Knock.Enabled
		resp["guard_enabled"] = cfg.Guard.Enabled
	}
	if backend, err := s.FW.BackendName(); err == nil {
		resp["firewall_backend"] = backend
	} else {
		resp["firewall_backend"] = ""
		resp["firewall_error"] = err.Error()
	}
	if list, err := s.Certs.List(r.Context(), s.CertDir); err == nil {
		resp["certs"] = list
	}
	if clients, err := knock.LoadClients(s.ClientsDir); err == nil {
		resp["knock_clients"] = len(clients)
	} else {
		resp["knock_clients"] = 0
	}
	writeOK(w, resp)
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, err := s.loadConfig()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeOK(w, map[string]any{"config": cfg})
	case http.MethodPut:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "read body")
			return
		}
		cfg, err := decodeConfig(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.saveConfig(cfg); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		rendered, err := s.render(cfg)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		apply := r.URL.Query().Get("apply") == "1"
		if apply {
			err = s.Applier.Apply(rendered)
		} else {
			err = s.Applier.Validate(rendered)
		}
		s.Audit.Write(s.actor(r), s.clientIP(r), "config.update", "apply="+fmt.Sprint(apply), err == nil)
		if err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeOK(w, map[string]any{"saved": true, "applied": apply})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var cfg *config.Config
	if r.Method == http.MethodPost && r.ContentLength != 0 {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "read body")
			return
		}
		cfg, err = decodeConfig(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		var err error
		cfg, err = s.loadConfig()
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
	}
	rendered, err := s.render(cfg)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := s.Applier.Validate(rendered); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"valid": true, "bytes": len(rendered)})
}

func (s *Server) handleConfigApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	rendered, err := s.render(cfg)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err = s.Applier.Apply(rendered)
	s.Audit.Write(s.actor(r), s.clientIP(r), "config.apply", "", err == nil)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"applied": true})
}

func (s *Server) handleConfigRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	err := s.Applier.Rollback()
	s.Audit.Write(s.actor(r), s.clientIP(r), "config.rollback", "", err == nil)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"rolled_back": true})
}

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeOK(w, map[string]any{"sites": cfg.Sites})
	case http.MethodPost:
		var site config.Site
		if !readJSON(w, r, &site) {
			return
		}
		if err := s.upsertSite(cfg, site); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.finishSiteUpdate(w, r, cfg, site.ID)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleSiteByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/sites/")
	if id == "" || strings.Contains(id, "/") {
		writeErr(w, http.StatusBadRequest, "invalid site id")
		return
	}
	cfg, err := s.loadConfig()
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	switch r.Method {
	case http.MethodPut:
		var site config.Site
		if !readJSON(w, r, &site) {
			return
		}
		if site.ID == "" {
			site.ID = id
		}
		if site.ID != id {
			writeErr(w, http.StatusBadRequest, "site id mismatch")
			return
		}
		if err := s.upsertSite(cfg, site); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.finishSiteUpdate(w, r, cfg, id)
	case http.MethodDelete:
		out := cfg.Sites[:0]
		found := false
		for _, site := range cfg.Sites {
			if site.ID == id {
				found = true
				continue
			}
			out = append(out, site)
		}
		if !found {
			writeErr(w, http.StatusNotFound, "site not found")
			return
		}
		cfg.Sites = out
		if err := cfg.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.finishSiteUpdate(w, r, cfg, id)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) upsertSite(cfg *config.Config, site config.Site) error {
	for i := range cfg.Sites {
		if cfg.Sites[i].ID == site.ID {
			cfg.Sites[i] = site
			cfg.ApplyDefaults()
			return cfg.Validate()
		}
	}
	cfg.Sites = append(cfg.Sites, site)
	cfg.ApplyDefaults()
	return cfg.Validate()
}

func (s *Server) finishSiteUpdate(w http.ResponseWriter, r *http.Request, cfg *config.Config, id string) {
	if err := s.saveConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rendered, err := s.render(cfg)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	apply := r.URL.Query().Get("apply") == "1"
	if apply {
		err = s.Applier.Apply(rendered)
	} else {
		err = s.Applier.Validate(rendered)
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "site.upsert", id, err == nil)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeOK(w, map[string]any{"saved": true, "applied": apply})
}

func (s *Server) handleCerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	list, err := s.Certs.List(r.Context(), s.CertDir)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]any{"certs": list, "dir": s.CertDir})
}

func (s *Server) handleCertGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Name string   `json:"name"`
		IPs  []string `json:"ips"`
		Days int      `json:"days"`
		CN   string   `json:"cn"`
		Org  string   `json:"org"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.Name == "" {
		body.Name = "default"
	}
	if len(body.IPs) == 0 {
		body.IPs = localIPs()
	}
	dir := filepath.Join(s.CertDir, body.Name)
	if err := s.Certs.Generate(r.Context(), dir, certsOptions(body.Name, body.IPs, body.Days, body.CN, body.Org)); err != nil {
		s.Audit.Write(s.actor(r), s.clientIP(r), "cert.generate", body.Name, false)
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// Certificates use stable filenames; reload nginx so the new bundle is active.
	reloaded := false
	reloadErr := ""
	if data, err := os.ReadFile(s.NginxConfig); err == nil {
		if err := s.Applier.Apply(data); err != nil {
			reloadErr = err.Error()
		} else {
			reloaded = true
		}
	}
	s.Audit.Write(s.actor(r), s.clientIP(r), "cert.generate", body.Name, reloadErr == "")
	if reloadErr != "" {
		writeErr(w, http.StatusUnprocessableEntity, "证书已生成，但 reload 失败: "+reloadErr)
		return
	}
	writeOK(w, map[string]any{"generated": body.Name, "dir": dir, "reloaded": reloaded})
}

func localIPs() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ipnet.IP.String())
	}
	return out
}

func certsOptions(name string, ips []string, days int, cn, org string) certs.Options {
	return certs.Options{Name: name, IPs: ips, Days: days, CN: cn, Org: org}
}

func (s *Server) readTextFile(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return "", err
	}
	return string(data), nil
}
