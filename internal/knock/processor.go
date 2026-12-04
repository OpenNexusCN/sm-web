package knock

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Firewall is the subset of the firewall manager used by knockd.
type Firewall interface {
	Allow(ip netip.Addr, ports []int, ttl time.Duration) error
}

// Runner executes an action script.
type Runner func(ctx context.Context, script string, env []string) error

// Event is one audit record for a knock attempt.
type Event struct {
	Time     time.Time `json:"time"`
	Accepted bool      `json:"accepted"`
	Reason   string    `json:"reason,omitempty"`
	ClientID string    `json:"client_id,omitempty"`
	Action   string    `json:"action,omitempty"`
	SourceIP string    `json:"source_ip"`
	Note     string    `json:"note,omitempty"`
}

// Result is returned for accepted knocks.
type Result struct {
	ClientID string
	Action   string
	SourceIP netip.Addr
	TTL      time.Duration
	Ports    []int
}

// Processor authenticates packets and executes actions.
type Processor struct {
	Clients    map[string]Client
	Actions    map[string]Action
	FW         Firewall
	Replay     *ReplayCache
	Now        func() time.Time
	Window     time.Duration
	Run        Runner
	Audit      func(Event)
	ScriptRoot string
}

// Handle processes one SPA payload from src.
func (p *Processor) Handle(payload []byte, src netip.Addr) (Result, error) {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	window := p.Window
	if window <= 0 {
		window = 60 * time.Second
	}

	packet, client, err := Decode(payload, func(id string) (Client, bool) {
		c, ok := p.Clients[id]
		return c, ok
	})
	if err != nil {
		p.audit(Event{Time: now(), Accepted: false, Reason: "auth", SourceIP: src.String()})
		return Result{}, err
	}
	event := Event{Time: now(), ClientID: client.ID, Action: packet.Action, SourceIP: src.String(), Note: packet.Note}

	delta := now().Sub(packet.Timestamp)
	if delta < 0 {
		delta = -delta
	}
	if delta > window {
		event.Reason = "timestamp"
		p.audit(event)
		return Result{}, errors.New("timestamp outside window")
	}
	if !AllowedByCIDRs(src, client.AllowCIDRs) {
		event.Reason = "client_cidr"
		p.audit(event)
		return Result{}, errors.New("source not allowed for client")
	}
	if !client.ClientAllowsAction(packet.Action) {
		event.Reason = "action_not_allowed"
		p.audit(event)
		return Result{}, errors.New("action not allowed for client")
	}
	action, ok := p.Actions[packet.Action]
	if !ok {
		event.Reason = "unknown_action"
		p.audit(event)
		return Result{}, errors.New("unknown action")
	}
	if !AllowedByCIDRs(src, action.AllowCIDRs) {
		event.Reason = "action_cidr"
		p.audit(event)
		return Result{}, errors.New("source not allowed for action")
	}
	if p.Replay != nil && !p.Replay.CheckAndAdd(packet.ClientID, packet.Nonce) {
		event.Reason = "replay"
		p.audit(event)
		return Result{}, errors.New("replay detected")
	}

	ttl := time.Duration(action.TTL) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if action.Script != "" {
		if p.ScriptRoot != "" {
			root := filepath.Clean(p.ScriptRoot)
			script := filepath.Clean(action.Script)
			if !strings.HasPrefix(script, root+string(filepath.Separator)) {
				event.Reason = "script_path"
				p.audit(event)
				return Result{}, errors.New("script outside action root")
			}
		}
		timeout := time.Duration(action.Timeout) * time.Second
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		env := []string{
			"WK_CLIENT_IP=" + src.String(),
			"WK_ACTION=" + packet.Action,
			"WK_TTL=" + fmt.Sprint(int(ttl.Seconds())),
			"WK_REQUEST_ID=" + hex.EncodeToString(packet.Nonce[:]),
		}
		run := p.Run
		if run == nil {
			run = execScript
		}
		err := run(ctx, action.Script, env)
		cancel()
		if err != nil {
			event.Reason = "script"
			p.audit(event)
			return Result{}, fmt.Errorf("action script failed: %w", err)
		}
	}
	if p.FW != nil && len(action.OpenPorts) > 0 {
		if err := p.FW.Allow(src, action.OpenPorts, ttl); err != nil {
			event.Reason = "firewall"
			p.audit(event)
			return Result{}, fmt.Errorf("firewall allow failed: %w", err)
		}
	}

	event.Accepted = true
	p.audit(event)
	return Result{
		ClientID: client.ID,
		Action:   packet.Action,
		SourceIP: src,
		TTL:      ttl,
		Ports:    action.OpenPorts,
	}, nil
}

func (p *Processor) audit(e Event) {
	if p.Audit != nil {
		p.Audit(e)
	}
}

func execScript(ctx context.Context, script string, env []string) error {
	cmd := exec.CommandContext(ctx, script)
	cmd.Env = append(cmd.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
