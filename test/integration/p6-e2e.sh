#!/usr/bin/env bash
# P6 设置助手 E2E：首次令牌、登录、CSRF、状态/配置/站点/证书/敲门/日志 API、静态 UI。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/out"
PREFIX="$(mktemp -d)"
PORT=18444
BASE="http://127.0.0.1:$PORT"
COOKIE="$PREFIX/cookies.txt"
LOG="$PREFIX/server.log"
PID=""

cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    rm -rf "$PREFIX"
}
trap cleanup EXIT

pass=0; fail=0
ok()  { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad() { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
need(){ if grep -q -- "$1" <<<"$2"; then ok "$3"; else bad "$3"; fi; }
jsonval(){ python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }

echo "== build =="
go build -o "$OUT/wukong-setup" ./cmd/wukong-setup

echo "== prepare prefix =="
mkdir -p "$PREFIX/bin" "$PREFIX/tools" "$PREFIX/conf/nginx" "$PREFIX/conf/shield" \
    "$PREFIX/conf/knock/actions" "$PREFIX/conf/knock/clients.d" "$PREFIX/njs" "$PREFIX/share/errors"
ln -s /opt/apps/wukong/bin/wukong "$PREFIX/bin/wukong"
ln -s /opt/apps/wukong/tools/openssl "$PREFIX/tools/openssl"
cp /opt/apps/wukong/conf/openssl.cnf "$PREFIX/conf/openssl.cnf"
cp "$ROOT/conf/nginx/mime.types" "$PREFIX/conf/nginx/mime.types"
cp "$ROOT/conf/nginx/errors/"*.html "$PREFIX/share/errors/"
cp "$ROOT/njs/shield.js" "$PREFIX/njs/shield.js"
cp "$ROOT/conf/shield/rules.json" "$PREFIX/conf/shield/rules.json"
cp "$ROOT/conf/knock/actions.json" "$PREFIX/conf/knock/actions.json"
cp "$ROOT/test/fixtures/p5-config.json" "$PREFIX/conf/wukong.json"

echo "== start server =="
"$OUT/wukong-setup" serve -prefix "$PREFIX" -addr "127.0.0.1:$PORT" >"$LOG" 2>&1 &
PID=$!
for _ in $(seq 1 40); do
    curl -sS --noproxy '*' "$BASE/api/v1/session" >/dev/null 2>&1 && break
    sleep 0.15
done
TOKEN="$(cat "$PREFIX/data/setup-token")"

echo "== static + session =="
index="$(curl -sS --noproxy '*' "$BASE/")"
need 'wukong' "$index" "静态 UI 可访问"
session="$(curl -sS --noproxy '*' "$BASE/api/v1/session")"
need '"setup_required":true' "$session" "首次启动要求初始化"

echo "== setup + login =="
setup="$(curl -sS --noproxy '*' -c "$COOKIE" -H 'Content-Type: application/json' \
    -d "{\"token\":\"$TOKEN\",\"password\":\"correct horse battery\"}" "$BASE/api/v1/setup")"
need '"ok":true' "$setup" "首次初始化成功"
CSRF="$(jsonval "d['data']['csrf']" <<<"$setup")"
[ -n "$CSRF" ] && ok "返回 CSRF" || bad "缺少 CSRF"
status="$(curl -sS --noproxy '*' -b "$COOKIE" "$BASE/api/v1/status")"
need '"configured":true' "$status" "状态 API"
fw_backend="$(jsonval "d['data'].get('firewall_backend','')" <<<"$status")"
[ -n "$fw_backend" ] && ok "防火墙后端: $fw_backend" || bad "缺少防火墙后端"

echo "== config + sites =="
cfg="$(curl -sS --noproxy '*' -b "$COOKIE" "$BASE/api/v1/config")"
need '"sites"' "$cfg" "读取配置"
site='{"id":"api-test","mode":"path","path":"/api-test/","strip_prefix":true,"upstreams":[{"url":"http://127.0.0.1:9999"}]}'
created="$(curl -sS --noproxy '*' -b "$COOKIE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d "$site" "$BASE/api/v1/sites")"
need '"saved":true' "$created" "新增站点并通过 nginx -t"
no_csrf="$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' -b "$COOKIE" -H 'Content-Type: application/json' -d "$site" "$BASE/api/v1/sites")"
[ "$no_csrf" = "403" ] && ok "CSRF 缺失被拒绝" || bad "CSRF 缺失返回 $no_csrf"

echo "== certs =="
gen="$(curl -sS --noproxy '*' -b "$COOKIE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d '{"name":"default","ips":["127.0.0.1"],"days":30,"cn":"api-test"}' "$BASE/api/v1/certs/generate")"
need '"generated":"default"' "$gen" "生成证书包"
certs="$(curl -sS --noproxy '*' -b "$COOKIE" "$BASE/api/v1/certs")"
need '"name":"default"' "$certs" "证书列表"

echo "== knock + logs =="
knock="$(curl -sS --noproxy '*' -b "$COOKIE" "$BASE/api/v1/knock")"
need '"actions"' "$knock" "敲门配置"
knock_create="$(curl -sS --noproxy '*' -b "$COOKIE" -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
    -d '{"id":"ops","profile":"sm","allow_actions":["ssh"]}' "$BASE/api/v1/knock/clients")"
need '"key"' "$knock_create" "创建敲门客户端并返回密钥"
logs="$(curl -sS --noproxy '*' -b "$COOKIE" "$BASE/api/v1/logs?type=audit&lines=10")"
need '"lines"' "$logs" "审计日志"

echo "== logout =="
curl -sS --noproxy '*' -b "$COOKIE" -c "$COOKIE" -X POST -H "X-CSRF-Token: $CSRF" "$BASE/api/v1/logout" >/dev/null
code="$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' -b "$COOKIE" "$BASE/api/v1/status")"
[ "$code" = "401" ] && ok "退出后会话失效" || bad "退出后状态 $code"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
