package deploy_test

import (
	"os"
	"strings"
	"testing"
)

func readUnit(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../conf/systemd/" + name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

func TestGatewayUnitStopsFastAndCanManagePrefix(t *testing.T) {
	unit := readUnit(t, "wukong.service")
	for _, want := range []string{
		// SIGQUIT is nginx graceful shutdown and waits for streaming sessions.
		"KillSignal=SIGTERM",
		"KillMode=mixed",
		"TimeoutStopSec=15s",
		// The master runs as root but /opt/apps/wukong belongs to wukong;
		// without DAC_OVERRIDE it cannot create the pid file or cache dirs.
		"CAP_DAC_OVERRIDE",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("wukong.service missing %q", want)
		}
	}
	if strings.Contains(unit, "KillSignal=SIGQUIT") {
		t.Fatal("wukong.service must not use SIGQUIT for stop")
	}
}

func TestGuardUnitCanReadApplicationOwnedLogs(t *testing.T) {
	unit := readUnit(t, "wukong-guard.service")
	if !strings.Contains(unit, "CAP_DAC_OVERRIDE") {
		t.Fatal("wukong-guard.service cannot read logs/access.log owned by wukong")
	}
}
