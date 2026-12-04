package knock

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

func base64Decode(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty key")
	}
	return base64.StdEncoding.DecodeString(s)
}

// KeyBytes returns the decoded 32-byte client key.
func (c Client) KeyBytes() ([]byte, error) { return decodeKey(c.Key) }

// LoadClients reads all *.json files in dir. An empty dir is an error: a
// knock daemon without clients is a configuration mistake.
func LoadClients(dir string) (map[string]Client, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read clients dir: %w", err)
	}
	out := make(map[string]Client)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		var c Client
		if err := json.Unmarshal(data, &c); err != nil {
			return nil, fmt.Errorf("decode client %s: %w", e.Name(), err)
		}
		if c.ID == "" {
			c.ID = strings.TrimSuffix(e.Name(), ".json")
		}
		if !validID(c.ID) {
			return nil, fmt.Errorf("invalid client id %q", c.ID)
		}
		if _, err := c.KeyBytes(); err != nil {
			return nil, fmt.Errorf("client %s: %w", c.ID, err)
		}
		if _, err := ParseProfile(c.Profile); err != nil {
			return nil, fmt.Errorf("client %s: %w", c.ID, err)
		}
		for _, cidr := range c.AllowCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return nil, fmt.Errorf("client %s: bad cidr %q", c.ID, cidr)
			}
		}
		if _, exists := out[c.ID]; exists {
			return nil, fmt.Errorf("duplicate client id %q", c.ID)
		}
		out[c.ID] = c
	}
	// An empty clients directory is valid: the daemon runs fail-closed and
	// the setup console can add clients later.
	return out, nil
}

// Action is a knock-triggered operation.
type Action struct {
	Description string   `json:"description"`
	Script      string   `json:"script"`
	TTL         int      `json:"ttl"`
	Timeout     int      `json:"timeout"`
	AllowCIDRs  []string `json:"allow_cidrs"`
	OpenPorts   []int    `json:"open_ports"`
	Services    []string `json:"services"`
}

// ActionFile is the JSON document at conf/knock/actions.json.
type ActionFile struct {
	Actions map[string]Action `json:"actions"`
}

// LoadActions reads and validates the action file.
func LoadActions(path string) (map[string]Action, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read actions: %w", err)
	}
	var af ActionFile
	if err := json.Unmarshal(data, &af); err != nil {
		return nil, fmt.Errorf("decode actions: %w", err)
	}
	if len(af.Actions) == 0 {
		return nil, fmt.Errorf("no actions configured")
	}
	for name, a := range af.Actions {
		if !validID(name) {
			return nil, fmt.Errorf("invalid action name %q", name)
		}
		if a.Script != "" && !filepath.IsAbs(a.Script) {
			return nil, fmt.Errorf("action %s: script must be absolute", name)
		}
		if a.TTL < 0 || a.TTL > 86400 {
			return nil, fmt.Errorf("action %s: ttl out of range", name)
		}
		if a.Timeout <= 0 {
			a.Timeout = 30
			af.Actions[name] = a
		}
		for _, cidr := range a.AllowCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return nil, fmt.Errorf("action %s: bad cidr %q", name, cidr)
			}
		}
		for _, p := range a.OpenPorts {
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("action %s: bad port %d", name, p)
			}
		}
	}
	return af.Actions, nil
}

// AllowedByCIDRs reports whether ip is inside any CIDR (empty means allow all).
func AllowedByCIDRs(ip netip.Addr, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientAllowsAction reports whether the client may invoke action.
func (c Client) ClientAllowsAction(action string) bool {
	if len(c.AllowActions) == 0 {
		return true
	}
	for _, a := range c.AllowActions {
		if a == action {
			return true
		}
	}
	return false
}

func validID(s string) bool {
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
