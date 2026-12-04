// Package certs generates and inspects the SM2 + RSA certificate bundle used
// by the gateway. It shells out to the bundled Tongsuo openssl binary.
package certs

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Runner executes an external command with an optional environment.
type Runner func(ctx context.Context, name string, args []string, env []string) ([]byte, error)

// Manager generates and inspects certificate bundles.
type Manager struct {
	OpenSSL string
	Conf    string
	Run     Runner
}

// New returns a manager using the bundled openssl and its config.
func New(openssl, conf string) *Manager {
	return &Manager{
		OpenSSL: openssl, Conf: conf,
		Run: func(ctx context.Context, name string, args []string, env []string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), env...)
			return cmd.CombinedOutput()
		},
	}
}

// Options controls bundle generation.
type Options struct {
	Name string
	IPs  []string
	Days int
	CN   string
	Org  string
}

// Info is one certificate bundle's metadata.
type Info struct {
	Name        string `json:"name"`
	Dir         string `json:"dir"`
	Subject     string `json:"subject"`
	NotAfter    string `json:"not_after"`
	Fingerprint string `json:"fingerprint"`
	Expired     bool   `json:"expired"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Generate creates a new bundle in a temporary directory and atomically swaps
// it into place, keeping the previous bundle as .backup-<timestamp>.
func (m *Manager) Generate(ctx context.Context, dir string, opt Options) error {
	if !nameRe.MatchString(opt.Name) {
		return errors.New("invalid certificate name")
	}
	if opt.Days == 0 {
		opt.Days = 825
	}
	if opt.Days < 1 || opt.Days > 3650 {
		return errors.New("days out of range")
	}
	if opt.Org == "" {
		opt.Org = "Wukong"
	}
	if opt.CN == "" {
		opt.CN = opt.Name
	}
	san, err := buildSAN(opt.IPs)
	if err != nil {
		return err
	}

	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".cert-new-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o700); err != nil {
		return err
	}

	env := []string{}
	if m.Conf != "" {
		env = append(env, "OPENSSL_CONF="+m.Conf)
	}
	run := func(args ...string) error {
		out, err := m.Run(ctx, m.OpenSSL, args, env)
		if err != nil {
			return fmt.Errorf("openssl %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	leafExt := filepath.Join(tmp, "leaf.ext")
	encExt := filepath.Join(tmp, "enc.ext")
	rsaExt := filepath.Join(tmp, "rsa.ext")
	if err := os.WriteFile(leafExt, []byte("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(encExt, []byte("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(rsaExt, []byte("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n"), 0o600); err != nil {
		return err
	}

	p := func(name string) string { return filepath.Join(tmp, name) }
	subj := func(cn string) string { return "/C=CN/O=" + opt.Org + "/CN=" + cn }

	if err := run("ecparam", "-genkey", "-name", "SM2", "-out", p("ca.key")); err != nil {
		return err
	}
	if err := run("req", "-new", "-x509", "-sm3", "-key", p("ca.key"), "-out", p("ca.crt"),
		"-days", "3650", "-subj", subj(opt.CN+" SM2 Root CA"),
		"-addext", "basicConstraints=critical,CA:TRUE",
		"-addext", "keyUsage=critical,keyCertSign,cRLSign"); err != nil {
		return err
	}
	if err := run("ecparam", "-genkey", "-name", "SM2", "-out", p("sign.key")); err != nil {
		return err
	}
	if err := run("req", "-new", "-sm3", "-key", p("sign.key"), "-out", p("sign.csr"), "-subj", subj(opt.CN)); err != nil {
		return err
	}
	if err := run("x509", "-req", "-sm3", "-in", p("sign.csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"),
		"-CAcreateserial", "-out", p("sign.crt"), "-days", strconv.Itoa(opt.Days), "-extfile", leafExt); err != nil {
		return err
	}
	if err := run("ecparam", "-genkey", "-name", "SM2", "-out", p("enc.key")); err != nil {
		return err
	}
	if err := run("req", "-new", "-sm3", "-key", p("enc.key"), "-out", p("enc.csr"), "-subj", subj(opt.CN)); err != nil {
		return err
	}
	if err := run("x509", "-req", "-sm3", "-in", p("enc.csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"),
		"-CAcreateserial", "-out", p("enc.crt"), "-days", strconv.Itoa(opt.Days), "-extfile", encExt); err != nil {
		return err
	}
	if err := run("req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes",
		"-keyout", p("rsa-ca.key"), "-out", p("rsa-ca.crt"), "-days", "3650",
		"-subj", subj(opt.CN+" RSA Root CA"),
		"-addext", "basicConstraints=critical,CA:TRUE",
		"-addext", "keyUsage=critical,keyCertSign,cRLSign"); err != nil {
		return err
	}
	if err := run("req", "-new", "-newkey", "rsa:3072", "-sha256", "-nodes",
		"-keyout", p("rsa.key"), "-out", p("rsa.csr"), "-subj", subj(opt.CN)); err != nil {
		return err
	}
	if err := run("x509", "-req", "-sha256", "-in", p("rsa.csr"), "-CA", p("rsa-ca.crt"), "-CAkey", p("rsa-ca.key"),
		"-CAcreateserial", "-out", p("rsa.crt"), "-days", strconv.Itoa(opt.Days), "-extfile", rsaExt); err != nil {
		return err
	}
	ca, err := os.ReadFile(p("ca.crt"))
	if err != nil {
		return err
	}
	rsaCA, err := os.ReadFile(p("rsa-ca.crt"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(p("trust.crt"), append(ca, rsaCA...), 0o644); err != nil {
		return err
	}
	if err := run("verify", "-CAfile", p("ca.crt"), p("sign.crt"), p("enc.crt")); err != nil {
		return err
	}
	if err := run("verify", "-CAfile", p("rsa-ca.crt"), p("rsa.crt")); err != nil {
		return err
	}

	for _, name := range []string{"ca.key", "sign.key", "enc.key", "rsa-ca.key", "rsa.key"} {
		if err := os.Chmod(p(name), 0o600); err != nil {
			return err
		}
	}
	for _, name := range []string{"ca.crt", "sign.crt", "enc.crt", "rsa-ca.crt", "rsa.crt", "trust.crt"} {
		if err := os.Chmod(p(name), 0o644); err != nil {
			return err
		}
	}
	for _, name := range []string{"sign.csr", "enc.csr", "rsa.csr", "leaf.ext", "enc.ext", "rsa.ext", "ca.srl", "rsa-ca.srl"} {
		_ = os.Remove(p(name))
	}

	if _, err := os.Stat(dir); err == nil {
		backup := dir + ".backup-" + time.Now().Format("20060102T150405")
		if err := os.Rename(dir, backup); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	return nil
}

// List returns bundles under root.
func (m *Manager) List(ctx context.Context, root string) ([]Info, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Info
	for _, e := range entries {
		if !e.IsDir() || strings.Contains(e.Name(), ".backup-") || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		crt := filepath.Join(root, e.Name(), "sign.crt")
		if _, err := os.Stat(crt); err != nil {
			continue
		}
		info, err := m.Inspect(ctx, crt)
		if err != nil {
			continue
		}
		info.Name = e.Name()
		info.Dir = filepath.Join(root, e.Name())
		out = append(out, info)
	}
	return out, nil
}

// Inspect returns subject/expiry/fingerprint for a certificate.
func (m *Manager) Inspect(ctx context.Context, certPath string) (Info, error) {
	env := []string{}
	if m.Conf != "" {
		env = append(env, "OPENSSL_CONF="+m.Conf)
	}
	out, err := m.Run(ctx, m.OpenSSL, []string{"x509", "-in", certPath, "-noout", "-subject", "-enddate", "-fingerprint", "-sha256"}, env)
	if err != nil {
		return Info{}, fmt.Errorf("inspect cert: %w", err)
	}
	var info Info
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "subject="):
			info.Subject = strings.TrimPrefix(line, "subject=")
		case strings.HasPrefix(line, "notAfter="):
			info.NotAfter = strings.TrimPrefix(line, "notAfter=")
		case strings.HasPrefix(line, "sha256 Fingerprint="):
			info.Fingerprint = strings.TrimPrefix(line, "sha256 Fingerprint=")
		}
	}
	if t, err := time.Parse("Jan 2 15:04:05 2006 MST", info.NotAfter); err == nil {
		info.Expired = time.Now().After(t)
	}
	return info, nil
}

// PublicKeyPEM returns the public key of a cert or key as normalized PEM.
func (m *Manager) PublicKeyPEM(ctx context.Context, path string, isKey bool) ([]byte, error) {
	env := []string{}
	if m.Conf != "" {
		env = append(env, "OPENSSL_CONF="+m.Conf)
	}
	args := []string{"x509", "-in", path, "-pubkey", "-noout"}
	if isKey {
		args = []string{"pkey", "-in", path, "-pubout"}
	}
	out, err := m.Run(ctx, m.OpenSSL, args, env)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	block, _ := pem.Decode(out)
	if block == nil {
		return nil, errors.New("no PEM public key")
	}
	return pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes}), nil
}

func buildSAN(ips []string) (string, error) {
	san := []string{"IP:127.0.0.1", "IP:::1"}
	seen := map[string]bool{"127.0.0.1": true, "::1": true}
	for _, s := range ips {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "", fmt.Errorf("invalid IP %q", s)
		}
		if seen[addr.String()] {
			continue
		}
		seen[addr.String()] = true
		san = append(san, "IP:"+addr.String())
	}
	return strings.Join(san, ","), nil
}
