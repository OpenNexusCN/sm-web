// Package config defines the wukong gateway configuration model.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// Config is the root document at /opt/apps/wukong/conf/wukong.json.
type Config struct {
	Version  int            `json:"version"`
	Brand    string         `json:"brand"`
	Listen   Listen         `json:"listen"`
	Routing  Routing        `json:"routing"`
	TLS      TLS            `json:"tls"`
	Sites    []Site         `json:"sites"`
	Shield   ShieldConfig   `json:"shield"`
	Knock    KnockConfig    `json:"knock"`
	Firewall FirewallConfig `json:"firewall"`
	Guard    GuardConfig    `json:"guard"`
	Logs     LogsConfig     `json:"logs"`
}

// Listen controls the public and management listeners.
type Listen struct {
	HTTPS        int    `json:"https"`
	HTTP         int    `json:"http"`
	HTTPDisabled bool   `json:"http_disabled"`
	IPv6         bool   `json:"ipv6"`
	Admin        string `json:"admin"`
}

// Routing selects how requests without a matching host are dispatched.
type Routing struct {
	Mode        string `json:"mode"`
	DefaultSite string `json:"default_site"`
}

// TLS holds the named TLS profiles.
type TLS struct {
	DefaultProfile string                `json:"default_profile"`
	Profiles       map[string]TLSProfile `json:"profiles"`
}

// TLSProfile describes one dual-stack / international TLS policy.
type TLSProfile struct {
	NTLS      bool   `json:"ntls"`
	TLS12     bool   `json:"tls12"`
	TLS13     bool   `json:"tls13"`
	HSTS      int    `json:"hsts"`
	SMCiphers string `json:"sm_ciphers"`
	Ciphers   string `json:"ciphers"`
	Curves    string `json:"curves"`
}

// Site is one logical backend entry.
type Site struct {
	ID              string     `json:"id"`
	Mode            string     `json:"mode"` // ip | path | alias | host | stream | custom
	Path            string     `json:"path"`
	CustomFile      string     `json:"custom_file"`
	StripPrefix     bool       `json:"strip_prefix"`
	WebSocket       bool       `json:"websocket"`
	WebSocketPath   string     `json:"websocket_path"`
	ServerNames     []string   `json:"server_names"`
	ListenIP        string     `json:"listen_ip"`
	Protocol        string     `json:"protocol"` // tcp | udp (stream mode)
	ListenPort      int        `json:"listen_port"`
	Upstreams       []Upstream `json:"upstreams"`
	TLSProfile      string     `json:"tls_profile"`
	Cert            string     `json:"cert"`
	ShieldProfile   string     `json:"shield_profile"`
	InterceptErrors bool       `json:"intercept_errors"`
	Limits          Limits     `json:"limits"`
	Access          Access     `json:"access"`
	Timeouts        Timeouts   `json:"timeouts"`
}

// Upstream is one backend endpoint.
type Upstream struct {
	URL         string `json:"url"`
	Weight      int    `json:"weight"`
	HealthCheck string `json:"health_check"`
}

// Limits maps to nginx limit_req/limit_conn/client_max_body_size.
type Limits struct {
	Rate  string `json:"rate"`
	Burst int    `json:"burst"`
	Conn  int    `json:"conn"`
	Body  string `json:"body"`
}

// Access is a CIDR/method allow-list. An empty allow list means allow all.
type Access struct {
	AllowCIDRs []string `json:"allow_cidrs"`
	Methods    []string `json:"methods"`
}

// Timeouts are nginx proxy timeouts; empty values use defaults.
type Timeouts struct {
	Connect string `json:"connect"`
	Read    string `json:"read"`
	Send    string `json:"send"`
}

// ShieldConfig is consumed by the njs shield; P3 stores profiles only.
type ShieldConfig struct {
	Profiles map[string]json.RawMessage `json:"profiles"`
}

// KnockConfig is consumed by wukong-knockd in P5.
type KnockConfig struct {
	Enabled     bool     `json:"enabled"`
	Interfaces  []string `json:"interfaces"`
	Port        int      `json:"port"`
	Window      int      `json:"window"`
	ActionsFile string   `json:"actions_file"`
	ClientsDir  string   `json:"clients_dir"`
}

// FirewallConfig is consumed by wukong-setup fw in P5.
type FirewallConfig struct {
	Backend         string   `json:"backend"`
	DefaultPolicy   string   `json:"default_policy"`
	AllowPorts      []int    `json:"allow_ports"`
	AllowCIDRs      []string `json:"allow_cidrs"`
	ManagementPorts []int    `json:"management_ports"`
}

// GuardConfig is consumed by wukong-guard in P5.
type GuardConfig struct {
	Enabled    bool             `json:"enabled"`
	BanTTL     int              `json:"ban_ttl"`
	Thresholds []GuardThreshold `json:"thresholds"`
}

// GuardThreshold is one log-driven ban rule.
type GuardThreshold struct {
	Window int `json:"window"`
	Hits   int `json:"hits"`
	TTL    int `json:"ttl"`
}

// LogsConfig controls log paths and rotation.
type LogsConfig struct {
	AccessLog string `json:"access_log"`
	ErrorLog  string `json:"error_log"`
	Keep      int    `json:"keep"`
}

// Load reads and strictly decodes a JSON configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config %s: %w", path, err)
	}
	return &cfg, nil
}

// ApplyDefaults fills zero values with production-safe defaults.
func (c *Config) ApplyDefaults() {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Brand == "" {
		c.Brand = "wukong"
	}
	if c.Listen.HTTPS == 0 {
		c.Listen.HTTPS = 443
	}
	if c.Listen.HTTP == 0 {
		c.Listen.HTTP = 80
	}
	if c.Listen.Admin == "" {
		c.Listen.Admin = "127.0.0.1:8443"
	}
	if c.Routing.Mode == "" {
		c.Routing.Mode = "path"
	}
	if c.Logs.AccessLog == "" {
		c.Logs.AccessLog = "/opt/apps/wukong/logs/access.log"
	}
	if c.Logs.ErrorLog == "" {
		c.Logs.ErrorLog = "/opt/apps/wukong/logs/error.log"
	}
	if c.Logs.Keep == 0 {
		c.Logs.Keep = 14
	}
	if c.Knock.Port == 0 {
		c.Knock.Port = 62201
	}
	if c.Knock.Window == 0 {
		c.Knock.Window = 60
	}
	if c.Knock.ActionsFile == "" {
		c.Knock.ActionsFile = "/opt/apps/wukong/conf/knock/actions.json"
	}
	if c.Knock.ClientsDir == "" {
		c.Knock.ClientsDir = "/opt/apps/wukong/conf/knock/clients.d"
	}
	if c.Firewall.Backend == "" {
		c.Firewall.Backend = "auto"
	}
	if c.Firewall.DefaultPolicy == "" {
		c.Firewall.DefaultPolicy = "drop"
	}
	if len(c.Firewall.AllowPorts) == 0 {
		c.Firewall.AllowPorts = []int{80, 443}
	}
	if len(c.Firewall.ManagementPorts) == 0 {
		c.Firewall.ManagementPorts = []int{22}
	}
	if len(c.Firewall.AllowCIDRs) == 0 {
		c.Firewall.AllowCIDRs = []string{"127.0.0.1/32", "::1/128"}
	}
	if c.TLS.DefaultProfile == "" {
		c.TLS.DefaultProfile = "dual"
	}
	if c.TLS.Profiles == nil {
		c.TLS.Profiles = make(map[string]TLSProfile)
	}
	if _, ok := c.TLS.Profiles["dual"]; !ok {
		c.TLS.Profiles["dual"] = TLSProfile{
			NTLS:      true,
			TLS12:     true,
			TLS13:     true,
			HSTS:      31536000,
			SMCiphers: "ECC-SM2-SM4-GCM-SM3:ECDHE-SM2-SM4-GCM-SM3:ECC-SM2-SM4-CBC-SM3:ECDHE-SM2-SM4-CBC-SM3",
			Ciphers:   "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
			Curves:    "X25519:prime256v1:secp384r1",
		}
	}

	for i := range c.Sites {
		s := &c.Sites[i]
		if s.Mode == "" {
			s.Mode = "path"
		}
		if s.Mode == "ip" && s.Path == "" {
			s.Path = "/"
		}
		if s.TLSProfile == "" {
			s.TLSProfile = c.TLS.DefaultProfile
		}
		if s.Cert == "" {
			s.Cert = "/opt/apps/wukong/certs/default"
		}
		if s.Limits.Rate == "" {
			s.Limits.Rate = "20r/s"
		}
		if s.Limits.Burst == 0 {
			s.Limits.Burst = 40
		}
		if s.Limits.Conn == 0 {
			s.Limits.Conn = 50
		}
		if s.Limits.Body == "" {
			s.Limits.Body = "10m"
		}
		if s.Timeouts.Connect == "" {
			s.Timeouts.Connect = "5s"
		}
		if s.Timeouts.Read == "" {
			s.Timeouts.Read = "60s"
		}
		if s.Timeouts.Send == "" {
			s.Timeouts.Send = "60s"
		}
		for j := range s.Upstreams {
			if s.Upstreams[j].Weight == 0 {
				s.Upstreams[j].Weight = 1
			}
		}
	}
}
