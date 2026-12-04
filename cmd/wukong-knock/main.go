// Command wukong-knock is the SPA client (Linux/Windows/macOS).
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"wukong/internal/knock"
)

type clientConfig struct {
	Server        string `json:"server"`
	Port          int    `json:"port"`
	ClientID      string `json:"client_id"`
	Key           string `json:"key"`
	Profile       string `json:"profile"`
	DefaultAction string `json:"default_action"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		cmdInit(os.Args[2:])
	case "send":
		cmdSend(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "rotate":
		cmdRotate(os.Args[2:])
	case "version":
		fmt.Println("wukong-knock 0.1.0-p5")
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `wukong-knock - SPA client

Usage:
  wukong-knock init   --server HOST --port 62201 --client-id ops-01 [--profile sm] [--force]
  wukong-knock send   [--action ssh] [--message note] [--config PATH]
  wukong-knock list   [--config PATH]
  wukong-knock rotate [--config PATH]
`)
}

func defaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "wukong", "knock.json")
}

func loadConfig(path string) (clientConfig, error) {
	var c clientConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("decode config: %w", err)
	}
	if c.Port == 0 {
		c.Port = 62201
	}
	if c.Profile == "" {
		c.Profile = "sm"
	}
	if c.DefaultAction == "" {
		c.DefaultAction = "ssh"
	}
	return c, nil
}

func saveConfig(path string, c clientConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	server := fs.String("server", "", "gateway host or IP")
	port := fs.Int("port", 62201, "SPA UDP port")
	clientID := fs.String("client-id", "", "client identifier")
	profile := fs.String("profile", "sm", "crypto profile: sm or standard")
	action := fs.String("action", "ssh", "default action")
	path := fs.String("config", defaultPath(), "client config path")
	force := fs.Bool("force", false, "overwrite existing config")
	_ = fs.Parse(args)
	if *server == "" || *clientID == "" {
		fmt.Fprintln(os.Stderr, "--server and --client-id are required")
		os.Exit(2)
	}
	if !*force {
		if _, err := os.Stat(*path); err == nil {
			fmt.Fprintf(os.Stderr, "config exists: %s (use --force)\n", *path)
			os.Exit(1)
		}
	}
	if _, err := knock.ParseProfile(*profile); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c := clientConfig{
		Server: *server, Port: *port, ClientID: *clientID,
		Key:     base64.StdEncoding.EncodeToString(key),
		Profile: *profile, DefaultAction: *action,
	}
	if err := saveConfig(*path, c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s\n", *path)
	fmt.Println("server-side client file (place under conf/knock/clients.d/):")
	clientFile := map[string]any{
		"id": *clientID, "key": c.Key, "profile": *profile,
		"allow_actions": []string{*action}, "allow_cidrs": []string{},
	}
	out, _ := json.MarshalIndent(clientFile, "", "  ")
	fmt.Println(string(out))
}

func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	path := fs.String("config", defaultPath(), "client config path")
	action := fs.String("action", "", "action to trigger")
	message := fs.String("message", "", "optional note")
	_ = fs.Parse(args)
	c, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *action == "" {
		*action = c.DefaultAction
	}
	key, err := base64.StdEncoding.DecodeString(c.Key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad key:", err)
		os.Exit(1)
	}
	profile, err := knock.ParseProfile(c.Profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	payload, err := knock.Encode(knock.Packet{
		Profile: profile, ClientID: c.ClientID, Action: *action, Note: *message,
	}, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	conn, err := net.Dial("udp", net.JoinHostPort(c.Server, strconv.Itoa(c.Port)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("sent action=%s to %s:%d (%d bytes)\n", *action, c.Server, c.Port, len(payload))
}

func cmdList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	path := fs.String("config", defaultPath(), "client config path")
	_ = fs.Parse(args)
	c, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("server=%s:%d client=%s profile=%s action=%s key=***\n",
		c.Server, c.Port, c.ClientID, c.Profile, c.DefaultAction)
}

func cmdRotate(args []string) {
	fs := flag.NewFlagSet("rotate", flag.ExitOnError)
	path := fs.String("config", defaultPath(), "client config path")
	_ = fs.Parse(args)
	c, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	c.Key = base64.StdEncoding.EncodeToString(key)
	if err := saveConfig(*path, c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("rotated local key; update the server-side client file with the new key")
}
