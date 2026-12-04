#!/usr/bin/env bash
# P4 端到端：njs Shield 请求拦截、响应清洗、Cookie 映射、错误页/栈脱敏。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PREFIX="${PREFIX:-/opt/apps/wukong}"
OUT="$ROOT/build/out"
LOG="$ROOT/build/work/e2e"
CONF="$PREFIX/conf/nginx/test-p4.conf"
mkdir -p "$LOG"

cleanup() {
    "$PREFIX/bin/wukong" -s stop -c "$CONF" 2>/dev/null || true
    [ -n "${MOCK1_PID:-}" ] && kill "$MOCK1_PID" 2>/dev/null || true
    [ -n "${MOCK2_PID:-}" ] && kill "$MOCK2_PID" 2>/dev/null || true
}
trap cleanup EXIT

pass=0; fail=0
ok()  { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad() { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
need(){ if grep -q -- "$1" <<<"$2"; then ok "$3"; else bad "$3"; fi; }
code(){ curl -sk --http1.1 --noproxy '*' -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || true; }
blocked(){ case "$1" in 000|405) return 0;; *) return 1;; esac; }

echo "== build fixtures =="
go build -o "$OUT/mock-backend" ./test/fixtures/mock-backend
go build -o "$OUT/ws-client" ./test/fixtures/ws-client
go build -o "$OUT/wukong-setup" ./cmd/wukong-setup

echo "== start backends =="
"$OUT/mock-backend" -addr 127.0.0.1:19081 -name app1 >"$LOG/mock1.log" 2>&1 & MOCK1_PID=$!
"$OUT/mock-backend" -addr 127.0.0.1:19082 -name app2 >"$LOG/mock2.log" 2>&1 & MOCK2_PID=$!
sleep 0.5

echo "== generate + start =="
"$OUT/wukong-setup" config generate -config "$ROOT/test/fixtures/p3-config.json" -out "$CONF" -prefix "$PREFIX" >/dev/null
"$PREFIX/bin/wukong" -t -c "$CONF" >/dev/null
"$PREFIX/bin/wukong" -c "$CONF"
sleep 0.7

b="https://127.0.0.1:18443"

# --- 请求拦截 ---
c=$(code -A sqlmap "$b/app1/foo");         blocked "$c" && ok "扫描器 UA 被拦截 ($c)" || bad "扫描器 UA 未拦截 ($c)"
c=$(code "$b/app1/test.jsp");             blocked "$c" && ok "JSP 探测被拦截 ($c)" || bad "JSP 探测未拦截 ($c)"
c=$(code "$b/app1/actuator/env");         blocked "$c" && ok "actuator 探测被拦截 ($c)" || bad "actuator 探测未拦截 ($c)"
c=$(code -X TRACE "$b/app1/foo");         blocked "$c" && ok "TRACE 方法被拦截 ($c)" || bad "TRACE 未拦截 ($c)"
c=$(code "$b/app1/foo?q=union+select+1"); blocked "$c" && ok "SQLi 参数被拦截 ($c)" || bad "SQLi 未拦截 ($c)"
c=$(code -A sqlmap "$b/app2/foo");        blocked "$c" && ok "medium profile 扫描器被拦截 ($c)" || bad "medium profile 未拦截 ($c)"

# --- 正常请求与响应头 ---
body="$(curl -sk --noproxy '*' "$b/app1/ok?x=1")"
need 'backend=app1 path=/ok' "$body" "正常请求仍转发"
h="$(curl -skI --noproxy '*' "$b/app1/ok")"
need '^server: wukong' "$h" "Server: wukong"
if grep -qi '^x-powered-by:' <<<"$h"; then bad "X-Powered-By 泄漏"; else ok "X-Powered-By 已清除"; fi
if grep -qi '^x-application-context:' <<<"$h"; then bad "X-Application-Context 泄漏"; else ok "X-Application-Context 已清除"; fi
need '^x-content-type-options: nosniff' "$h" "安全响应头"

# --- Cookie 双向映射 ---
sc="$(curl -skI --noproxy '*' "$b/app1/ok" | grep -i '^set-cookie:')"
need 'wk_sid=' "$sc" "响应 Cookie 重命名 JSESSIONID -> wk_sid"
if grep -q 'JSESSIONID=' <<<"$sc"; then bad "响应 Cookie 仍含 JSESSIONID"; else ok "响应 Cookie 无 JSESSIONID"; fi
cb="$(curl -sk --noproxy '*' -H 'Cookie: wk_sid=abc123' "$b/app1/ok")"
need 'cookie=JSESSIONID=abc123' "$cb" "请求 Cookie 映射回 JSESSIONID"

# --- 错误页 / 栈脱敏 ---
err="$(curl -sk --noproxy '*' -o /tmp/wk_err_body -w '%{http_code}' "$b/app1/boom")"
need '500' "$err" "后端 500 状态保留"
errbody="$(cat /tmp/wk_err_body)"
need '云路暂阻' "$errbody" "后端错误页被替换"
if grep -qi 'Whitelabel\|springframework\|java.lang' <<<"$errbody"; then bad "后端错误正文泄漏"; else ok "后端错误正文已脱敏"; fi

leak="$(curl -sk --noproxy '*' "$b/app1/leak")"
need '\[redacted\]' "$leak" "200 响应栈被替换"
if grep -q 'java.lang\|NullPointerException\|App.java:42' <<<"$leak"; then
    bad "200 响应栈泄漏"
else
    ok "200 响应栈已脱敏"
fi

# --- WebSocket 不受 Shield 影响 ---
ws="$("$OUT/ws-client" -url wss://127.0.0.1:18443/app1/ws/ -ca "$PREFIX/certs/default/trust.crt" -message shield-ok 2>&1)"
need 'ws echo ok' "$ws" "WSS 与 Shield 共存"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
