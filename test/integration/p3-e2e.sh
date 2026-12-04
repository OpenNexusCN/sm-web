#!/usr/bin/env bash
# P3 端到端：路径分流、WebSocket/WSS、80 跳转、自定义错误页、指纹清洗。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PREFIX="${PREFIX:-/opt/apps/wukong}"
OUT="$ROOT/build/out"
LOG="$ROOT/build/work/e2e"
mkdir -p "$LOG"

cleanup() {
    /opt/apps/wukong/bin/wukong -s stop -c "$PREFIX/conf/nginx/test-p3.conf" 2>/dev/null || true
    [ -n "${MOCK1_PID:-}" ] && kill "$MOCK1_PID" 2>/dev/null || true
    [ -n "${MOCK2_PID:-}" ] && kill "$MOCK2_PID" 2>/dev/null || true
}
trap cleanup EXIT

pass=0; fail=0
ok()  { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad() { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
need(){ if grep -q -- "$1" <<<"$2"; then ok "$3"; else bad "$3"; fi; }

echo "== build fixtures =="
go build -o "$OUT/mock-backend" ./test/fixtures/mock-backend
go build -o "$OUT/ws-client" ./test/fixtures/ws-client
go build -o "$OUT/wukong-setup" ./cmd/wukong-setup

echo "== start backends =="
"$OUT/mock-backend" -addr 127.0.0.1:19081 -name app1 >"$LOG/mock1.log" 2>&1 & MOCK1_PID=$!
"$OUT/mock-backend" -addr 127.0.0.1:19082 -name app2 >"$LOG/mock2.log" 2>&1 & MOCK2_PID=$!
sleep 0.5

echo "== generate + validate config =="
"$OUT/wukong-setup" config generate \
    -config "$ROOT/test/fixtures/p3-config.json" \
    -out "$PREFIX/conf/nginx/test-p3.conf" \
    -prefix "$PREFIX" >/dev/null
/opt/apps/wukong/bin/wukong -t -c "$PREFIX/conf/nginx/test-p3.conf" >/dev/null

echo "== start nginx =="
/opt/apps/wukong/bin/wukong -c "$PREFIX/conf/nginx/test-p3.conf"
sleep 0.7

a1="$(curl -sk --noproxy '*' 'https://127.0.0.1:18443/app1/foo?x=1')"
need 'backend=app1 path=/foo' "$a1" "path /app1/ 去前缀转发"
a2="$(curl -sk --noproxy '*' 'https://127.0.0.1:18443/app2/bar')"
need 'backend=app2 path=/bar' "$a2" "path /app2/ 去前缀转发"

h="$(curl -skI --noproxy '*' 'https://127.0.0.1:18443/app1/foo')"
need '^server: wukong' "$h" "后端 Server 被替换为 wukong"
if grep -qi '^x-powered-by:' <<<"$h"; then bad "X-Powered-By 泄漏"; else ok "X-Powered-By 已清除"; fi
if grep -qi '^x-application-context:' <<<"$h"; then bad "X-Application-Context 泄漏"; else ok "X-Application-Context 已清除"; fi
spoof="$(curl -sk --noproxy '*' \
    -H 'X-Forwarded-For: 6.6.6.6' \
    -H 'Forwarded: for=6.6.6.6' \
    -H 'X-Original-URL: /admin' \
    -H 'X-HTTP-Method-Override: PUT' \
    'https://127.0.0.1:18443/app1/ctx')"
need 'real=127.0.0.1' "$spoof" "X-Real-IP 透传真实客户端"
need 'xff=127.0.0.1' "$spoof" "X-Forwarded-For 使用直连地址"
if grep -q '6.6.6.6' <<<"$spoof"; then bad "外部伪造代理头进入后端"; else ok "外部伪造代理头被阻断"; fi
need 'proto=https' "$spoof" "X-Forwarded-Proto 透传"
need 'host=127.0.0.1' "$spoof" "X-Forwarded-Host 透传"
need 'port=18443' "$spoof" "X-Forwarded-Port 透传"
need 'fwd=for=127.0.0.1' "$spoof" "Forwarded 由网关重写"
need 'orig= mo=' "$spoof" "X-Original-URL / Method-Override 被清空"

nf="$(curl -sk --noproxy '*' 'https://127.0.0.1:18443/nope')"
need '此路无门' "$nf" "自定义 404 页面"
if grep -qi 'nginx\|tomcat\|spring' <<<"$nf"; then bad "404 页面泄漏框架特征"; else ok "404 页面无框架特征"; fi

r="$(curl -sI --noproxy '*' 'http://127.0.0.1:18080/app1/')"
need '301 Moved Permanently' "$r" "80 -> 443"
need 'Location: https://127.0.0.1:18443/app1/' "$r" "跳转保留路径与测试端口"

ws="$("$OUT/ws-client" -url wss://127.0.0.1:18443/app1/ws/ -ca "$PREFIX/certs/default/trust.crt" -message hello-wukong 2>&1)"
need 'ws echo ok' "$ws" "WSS 握手与消息回显"

echo "== config apply / rollback =="
ap="$("$OUT/wukong-setup" config apply \
    -config "$ROOT/test/fixtures/p3-config.json" \
    -out "$PREFIX/conf/nginx/test-p3.conf" \
    -prefix "$PREFIX" 2>&1)"
need 'applied' "$ap" "config apply 校验+快照+reload"
sleep 0.3
a1b="$(curl -sk --noproxy '*' 'https://127.0.0.1:18443/app1/after-apply')"
need 'backend=app1 path=/after-apply' "$a1b" "reload 后转发仍正常"

rb="$("$OUT/wukong-setup" config rollback \
    -out "$PREFIX/conf/nginx/test-p3.conf" -prefix "$PREFIX" 2>&1)"
need 'rolled back' "$rb" "config rollback 恢复快照并 reload"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
