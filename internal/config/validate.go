package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	siteIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	rateRe    = regexp.MustCompile(`^[0-9]+r/[sm]$`)
	bodyRe    = regexp.MustCompile(`^[0-9]+[kKmMgG]?$`)
	timeoutRe = regexp.MustCompile(`^[0-9]+(ms|s|m|h)$`)
	hostRe    = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
)

var allowedMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"DELETE": true, "OPTIONS": true, "PATCH": true,
}

// Validate checks the configuration for values that are safe to embed in
// generated nginx configuration.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d", c.Version)
	}
	if c.Brand == "" || strings.ContainsAny(c.Brand, " \t\r\n;{}\"'$\\") {
		return fmt.Errorf("invalid brand %q", c.Brand)
	}
	if c.Listen.HTTPS < 1 || c.Listen.HTTPS > 65535 {
		return fmt.Errorf("listen.https out of range: %d", c.Listen.HTTPS)
	}
	if c.Listen.HTTP < 0 || c.Listen.HTTP > 65535 {
		return fmt.Errorf("listen.http out of range: %d", c.Listen.HTTP)
	}
	if c.Listen.Admin != "" && !safeText(c.Listen.Admin) {
		return fmt.Errorf("invalid listen.admin %q", c.Listen.Admin)
	}
	if !c.Listen.HTTPDisabled && c.Listen.HTTP != 0 && c.Listen.HTTP == c.Listen.HTTPS {
		return fmt.Errorf("listen.http and listen.https must differ")
	}
	switch c.Routing.Mode {
	case "ip", "path", "alias", "host":
	default:
		return fmt.Errorf("invalid routing.mode %q", c.Routing.Mode)
	}
	if _, ok := c.TLS.Profiles[c.TLS.DefaultProfile]; !ok {
		return fmt.Errorf("tls.default_profile %q not found", c.TLS.DefaultProfile)
	}
	for name, p := range c.TLS.Profiles {
		if !siteIDRe.MatchString(name) {
			return fmt.Errorf("invalid tls profile name %q", name)
		}
		if err := validateTLSProfile(p); err != nil {
			return fmt.Errorf("tls profile %q: %w", name, err)
		}
	}
	if c.Routing.DefaultSite != "" && !hasSite(c.Sites, c.Routing.DefaultSite) {
		return fmt.Errorf("routing.default_site %q not found", c.Routing.DefaultSite)
	}
	if len(c.Sites) == 0 {
		return fmt.Errorf("at least one site is required")
	}

	seen := make(map[string]bool, len(c.Sites))
	pathSeen := make(map[string]bool)
	ipSites := 0
	customSites := 0
	for i := range c.Sites {
		if err := validateSite(&c.Sites[i], c); err != nil {
			return fmt.Errorf("site %q: %w", c.Sites[i].ID, err)
		}
		if c.Sites[i].Mode == "ip" {
			ipSites++
		}
		if c.Sites[i].Mode == "custom" {
			customSites++
		}
		if seen[c.Sites[i].ID] {
			return fmt.Errorf("duplicate site id %q", c.Sites[i].ID)
		}
		seen[c.Sites[i].ID] = true
		if c.Sites[i].Mode == "path" {
			if pathSeen[c.Sites[i].Path] {
				return fmt.Errorf("duplicate path %q", c.Sites[i].Path)
			}
			pathSeen[c.Sites[i].Path] = true
		}
	}
	if ipSites > 1 {
		return fmt.Errorf("at most one ip-mode site is supported")
	}
	if customSites > 1 || (customSites == 1 && len(c.Sites) != 1) {
		return fmt.Errorf("custom mode currently supports a single site only")
	}
	if err := validateLogs(c.Logs); err != nil {
		return err
	}
	if err := validateFirewall(c.Firewall); err != nil {
		return err
	}
	if err := validateKnock(c.Knock); err != nil {
		return err
	}
	return nil
}

func validateFirewall(f FirewallConfig) error {
	switch f.Backend {
	case "auto", "nftables", "iptables":
	default:
		return fmt.Errorf("invalid firewall.backend %q", f.Backend)
	}
	if f.DefaultPolicy != "drop" {
		return fmt.Errorf("firewall.default_policy must be drop")
	}
	for _, p := range append(append([]int{}, f.AllowPorts...), f.ManagementPorts...) {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid firewall port %d", p)
		}
	}
	for _, cidr := range f.AllowCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid firewall cidr %q", cidr)
		}
	}
	return nil
}

func validateKnock(k KnockConfig) error {
	if !k.Enabled {
		return nil
	}
	if k.Port < 1 || k.Port > 65535 {
		return fmt.Errorf("invalid knock.port")
	}
	if k.Window < 10 || k.Window > 600 {
		return fmt.Errorf("knock.window out of range (10..600)")
	}
	if !safePath(k.ActionsFile) || !safePath(k.ClientsDir) {
		return fmt.Errorf("invalid knock paths")
	}
	return nil
}

func validateTLSProfile(p TLSProfile) error {
	if p.SMCiphers != "" && !safeText(p.SMCiphers) {
		return fmt.Errorf("invalid sm_ciphers")
	}
	if p.Ciphers != "" && !safeText(p.Ciphers) {
		return fmt.Errorf("invalid ciphers")
	}
	if p.Curves != "" && !safeText(p.Curves) {
		return fmt.Errorf("invalid curves")
	}
	if p.HSTS < 0 {
		return fmt.Errorf("invalid hsts")
	}
	return nil
}

func validateSite(s *Site, c *Config) error {
	if !siteIDRe.MatchString(s.ID) {
		return fmt.Errorf("invalid id")
	}
	switch s.Mode {
	case "ip", "path", "alias", "host", "stream", "custom":
	default:
		return fmt.Errorf("invalid mode %q", s.Mode)
	}
	if _, ok := c.TLS.Profiles[s.TLSProfile]; !ok && s.Mode != "stream" {
		return fmt.Errorf("tls_profile %q not found", s.TLSProfile)
	}
	if !safePath(s.Cert) {
		return fmt.Errorf("invalid cert path %q", s.Cert)
	}
	if s.ShieldProfile != "" && !siteIDRe.MatchString(s.ShieldProfile) {
		return fmt.Errorf("invalid shield_profile %q", s.ShieldProfile)
	}

	if s.Mode == "custom" {
		if !safePath(s.CustomFile) {
			return fmt.Errorf("custom mode requires an absolute custom_file")
		}
		return nil
	}

	if s.Mode == "stream" {
		if s.Protocol != "tcp" && s.Protocol != "udp" {
			return fmt.Errorf("stream protocol must be tcp or udp")
		}
		if s.ListenPort < 1 || s.ListenPort > 65535 {
			return fmt.Errorf("stream listen_port out of range")
		}
		if len(s.Upstreams) != 1 {
			return fmt.Errorf("stream mode requires exactly one upstream")
		}
		return validateStreamUpstream(s.Upstreams[0], s.Protocol)
	}

	if !safePath(s.Path) {
		return fmt.Errorf("invalid path %q", s.Path)
	}
	if strings.HasPrefix(s.Path, "/__wukong/") {
		return fmt.Errorf("path /__wukong/ is reserved")
	}
	if s.Mode == "path" {
		if s.Path == "/" || !strings.HasSuffix(s.Path, "/") {
			return fmt.Errorf("path mode requires a path with trailing slash, e.g. /app/")
		}
		if s.ListenIP != "" {
			return fmt.Errorf("path mode does not support listen_ip; use alias mode")
		}
	}
	if s.Mode == "ip" {
		if s.Path != "/" {
			return fmt.Errorf("ip mode path must be /")
		}
		if s.StripPrefix {
			return fmt.Errorf("ip mode does not support strip_prefix")
		}
	}
	if s.Mode == "host" {
		if len(s.ServerNames) == 0 {
			return fmt.Errorf("host mode requires server_names")
		}
		for _, h := range s.ServerNames {
			if !hostRe.MatchString(h) {
				return fmt.Errorf("invalid server name %q", h)
			}
		}
	}
	if s.Mode == "alias" {
		if _, err := netip.ParseAddr(s.ListenIP); err != nil {
			return fmt.Errorf("invalid listen_ip %q", s.ListenIP)
		}
	}
	if s.WebSocketPath != "" {
		if !safePath(s.WebSocketPath) || !strings.HasSuffix(s.WebSocketPath, "/") {
			return fmt.Errorf("invalid websocket_path %q (must be an absolute prefix ending in /)", s.WebSocketPath)
		}
	}
	if len(s.Upstreams) == 0 {
		return fmt.Errorf("at least one upstream is required")
	}
	for _, u := range s.Upstreams {
		if err := validateHTTPUpstream(u); err != nil {
			return err
		}
	}
	if err := validateLimits(s.Limits); err != nil {
		return err
	}
	if err := validateAccess(s.Access); err != nil {
		return err
	}
	if err := validateTimeouts(s.Timeouts); err != nil {
		return err
	}
	return nil
}

func validateHTTPUpstream(u Upstream) error {
	if u.Weight < 1 || u.Weight > 1000 {
		return fmt.Errorf("upstream weight out of range")
	}
	if u.HealthCheck != "" && !safePath(u.HealthCheck) {
		return fmt.Errorf("invalid health_check %q", u.HealthCheck)
	}
	parsed, err := url.Parse(u.URL)
	if err != nil {
		return fmt.Errorf("invalid upstream url %q: %w", u.URL, err)
	}
	switch parsed.Scheme {
	case "http", "https":
		if parsed.Host == "" || !safeText(parsed.Host) {
			return fmt.Errorf("invalid upstream host %q", parsed.Host)
		}
	case "unix":
		if parsed.Path == "" || !safePath(parsed.Path) {
			return fmt.Errorf("invalid unix upstream path %q", parsed.Path)
		}
	default:
		return fmt.Errorf("unsupported upstream scheme %q", parsed.Scheme)
	}
	return nil
}

func validateStreamUpstream(u Upstream, protocol string) error {
	parsed, err := url.Parse(u.URL)
	if err != nil {
		return fmt.Errorf("invalid stream upstream %q: %w", u.URL, err)
	}
	if parsed.Scheme != protocol || parsed.Host == "" || !safeText(parsed.Host) {
		return fmt.Errorf("stream upstream must be %s://host:port", protocol)
	}
	return nil
}

func validateLimits(l Limits) error {
	if l.Rate != "" {
		if !rateRe.MatchString(l.Rate) {
			return fmt.Errorf("invalid limits.rate %q (expected e.g. 20r/s)", l.Rate)
		}
		v := strings.TrimSuffix(strings.TrimSuffix(l.Rate, "/s"), "/m")
		n, _ := strconv.Atoi(strings.TrimSuffix(v, "r"))
		if n < 1 {
			return fmt.Errorf("limits.rate must be greater than zero")
		}
	}
	if l.Burst < 0 || l.Conn < 0 {
		return fmt.Errorf("limits.burst/conn must be >= 0")
	}
	if l.Body != "" && !bodyRe.MatchString(l.Body) {
		return fmt.Errorf("invalid limits.body %q", l.Body)
	}
	return nil
}

func validateAccess(a Access) error {
	for _, cidr := range a.AllowCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid allow_cidr %q: %w", cidr, err)
		}
	}
	for _, m := range a.Methods {
		if !allowedMethods[strings.ToUpper(m)] {
			return fmt.Errorf("invalid method %q", m)
		}
	}
	return nil
}

func validateTimeouts(t Timeouts) error {
	for name, v := range map[string]string{"connect": t.Connect, "read": t.Read, "send": t.Send} {
		if v != "" && !timeoutRe.MatchString(v) {
			return fmt.Errorf("invalid timeouts.%s %q", name, v)
		}
	}
	return nil
}

func validateLogs(l LogsConfig) error {
	if !safePath(l.AccessLog) || !safePath(l.ErrorLog) {
		return fmt.Errorf("invalid log path")
	}
	if l.Keep < 1 || l.Keep > 365 {
		return fmt.Errorf("logs.keep out of range")
	}
	return nil
}

// safeText rejects characters that could break out of an nginx directive.
func safeText(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case ';', '{', '}', '"', '\'', '$', '\\', ' ', '\n', '\r', '\t':
			return false
		}
	}
	return true
}

// safePath allows absolute POSIX paths without traversal or directive chars.
func safePath(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") || strings.Contains(s, "//") {
		return false
	}
	if len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case ';', '{', '}', '"', '\'', '$', '\\', ' ', '\t':
			return false
		}
	}
	return true
}

func hasSite(sites []Site, id string) bool {
	for _, s := range sites {
		if s.ID == id {
			return true
		}
	}
	return false
}
