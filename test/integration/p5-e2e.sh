#!/usr/bin/env bash
# P5 端到端（无特权路径）：SPA 客户端、knockd 配置校验、防火墙规则生成。
# 真正的 AF_PACKET 抓包与 nft/iptables 应用需要 CAP_NET_RAW/CAP_NET_ADMIN，
# 在 CI/目标机以 root 运行 test/integration/p5-privileged.sh。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/out"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass=0; fail=0
ok()  { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad() { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
need(){ if grep -q -- "$1" <<<"$2"; then ok "$3"; else bad "$3"; fi; }

echo "== build =="
go build -o "$OUT/wukong-knock" ./cmd/wukong-knock
go build -o "$OUT/wukong-knockd" ./cmd/wukong-knockd
go build -o "$OUT/wukong-setup" ./cmd/wukong-setup
go build -o "$OUT/wukong-guard" ./cmd/wukong-guard

echo "== client config =="
c="$WORK/client.json"
init_out="$("$OUT/wukong-knock" init --server 127.0.0.1 --port 62201 \
    --client-id ops-test --profile sm --action ssh --config "$c")"
need 'wrote' "$init_out" "init 写入客户端配置"
need '"id": "ops-test"' "$init_out" "init 输出服务端客户端文件"
list_out="$("$OUT/wukong-knock" list --config "$c")"
need 'client=ops-test' "$list_out" "list 显示客户端"
need 'profile=sm' "$list_out" "默认 SM profile"
send_out="$("$OUT/wukong-knock" send --config "$c" --action ssh --message hello 2>&1 || true)"
need 'sent action=ssh' "$send_out" "send 构造并发送 SPA"

"$OUT/wukong-knock" init --force --server 127.0.0.1 --port 62201 \
    --client-id ops-std --profile standard --config "$c" >/dev/null
list_out="$("$OUT/wukong-knock" list --config "$c")"
need 'profile=standard' "$list_out" "standard profile 配置"

echo "== knockd config check =="
mkdir -p "$WORK/clients"
key="$(head -c 32 /dev/urandom | base64 -w0)"
cat > "$WORK/clients/test.json" <<EOF
{"id":"test","key":"$key","profile":"sm","allow_actions":["ssh"],"allow_cidrs":[]}
EOF
cat > "$WORK/actions.json" <<'EOF'
{"actions":{"ssh":{"description":"test","script":"/bin/true","ttl":60,"timeout":5,"open_ports":[22],"services":[]}}}
EOF
check_out="$("$OUT/wukong-knockd" -check -config "$ROOT/test/fixtures/p5-config.json" \
    -actions "$WORK/actions.json" -clients "$WORK/clients" 2>&1)"
need 'knock config ok' "$check_out" "knockd 配置校验"

echo "== firewall rules (dry-run) =="
rules="$("$OUT/wukong-setup" fw apply -config "$ROOT/test/fixtures/p5-config.json" \
    -prefix "$WORK/prefix" -dry-run)"
need 'policy drop;' "$rules" "默认拒绝"
need 'tcp dport { 80,443,18080 } accept' "$rules" "仅放行 80/443/测试 HTTP"
need 'ip saddr @allowed_v4 tcp dport { 22 } accept' "$rules" "敲门放行集"
need 'ip saddr @banned_v4 drop' "$rules" "动态封禁集"
need 'ip6 saddr fd00::/8' "$rules" "IPv6 允许网段"

echo "== guard dry-run =="
python3 - "$ROOT/test/fixtures/p5-config.json" "$WORK/guard-config.json" <<'PY'
import json,sys
c=json.load(open(sys.argv[1]))
c['guard']={'enabled':True,'ban_ttl':60,'thresholds':[{'window':60,'hits':2,'ttl':60}]}
c['logs']['access_log']=sys.argv[2].replace('guard-config.json','access.log')
json.dump(c,open(sys.argv[2],'w'),indent=2)
PY
printf '%s\n' \
  '{"remote_addr":"10.9.9.9","status":404,"uri":"/a"}' \
  '{"remote_addr":"10.9.9.9","status":403,"uri":"/b"}' > "$WORK/access.log"
guard_out="$("$OUT/wukong-guard" -config "$WORK/guard-config.json" -log "$WORK/access.log" -once -dry-run 2>&1)"
need 'ban ip=10.9.9.9' "$guard_out" "guard 阈值触发封禁（dry-run）"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
