#!/usr/bin/env bash
# P5 privileged E2E: real AF_PACKET capture + nftables allow set.
# Run as root on a disposable VM/container. It applies the default-deny
# firewall with a 60s auto-rollback window and rolls back on exit.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
command -v nft >/dev/null || { echo "nft required" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PREFIX="${PREFIX:-/opt/apps/wukong}"
OUT="$ROOT/build/out"
WORK="$(mktemp -d)"
CONF="$WORK/p5-config.json"
MARKER="$WORK/knock.marker"
KNOCKD_PID=""

cleanup() {
    [ -n "$KNOCKD_PID" ] && kill "$KNOCKD_PID" 2>/dev/null || true
    "$OUT/wukong-setup" fw rollback -prefix "$PREFIX" >/dev/null 2>&1 || true
    nft delete table inet wukong >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

go build -o "$OUT/wukong-knock" ./cmd/wukong-knock
go build -o "$OUT/wukong-knockd" ./cmd/wukong-knockd
go build -o "$OUT/wukong-setup" ./cmd/wukong-setup

# Test client (random key, loopback only).
key="$(head -c 32 /dev/urandom | base64 -w0)"
mkdir -p "$WORK/clients"
cat > "$WORK/clients/ops.json" <<EOF
{"id":"ops","key":"$key","profile":"sm","allow_actions":["ssh"],"allow_cidrs":["127.0.0.1/32"]}
EOF
cat > "$WORK/client.json" <<EOF
{"server":"127.0.0.1","port":62201,"client_id":"ops","key":"$key","profile":"sm","default_action":"ssh"}
EOF
chmod 600 "$WORK/client.json" "$WORK/clients/ops.json"
cat > "$WORK/actions.json" <<EOF
{"actions":{"ssh":{"description":"test","script":"$WORK/action.sh","ttl":60,"timeout":5,"open_ports":[22],"services":[]}}}
EOF
cat > "$WORK/action.sh" <<EOF
#!/bin/sh
echo "\$WK_CLIENT_IP \$WK_ACTION" > "$MARKER"
EOF
chmod 700 "$WORK/action.sh"

python3 - "$ROOT/test/fixtures/p5-config.json" "$CONF" "$WORK/clients" "$WORK/actions.json" <<'PY'
import json,sys
src,dst,clients,actions=sys.argv[1:5]
c=json.load(open(src))
c['knock']['interfaces']=['lo']
c['knock']['clients_dir']=clients
c['knock']['actions_file']=actions
json.dump(c,open(dst,'w'),indent=2)
PY

echo "== apply firewall (60s auto-rollback) =="
"$OUT/wukong-setup" fw apply -config "$CONF" -prefix "$PREFIX" -safe-seconds 60

echo "== start knockd =="
"$OUT/wukong-knockd" -config "$CONF" -actions "$WORK/actions.json" \
    -clients "$WORK/clients" -audit "$WORK/knock.log" -script-root "$WORK" &
KNOCKD_PID=$!
sleep 1

echo "== send knock =="
"$OUT/wukong-knock" send --config "$WORK/client.json" --action ssh --message privileged-test
for _ in $(seq 1 20); do
    [ -f "$MARKER" ] && break
    sleep 0.2
done
[ -f "$MARKER" ] || { echo "action script did not run"; exit 1; }
grep -q '127.0.0.1 ssh' "$MARKER"
grep -q '"accepted":true' "$WORK/knock.log"
nft list set inet wukong allowed_v4 | grep -q '127.0.0.1'

"$OUT/wukong-setup" fw confirm -prefix "$PREFIX"
echo "PASS  privileged knock + firewall allow"
