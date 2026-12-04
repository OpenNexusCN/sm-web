#!/usr/bin/env bash
# 去指纹审计：二进制精确字符串 + HTTP 响应头/错误页。
# 用法：BIN=/opt/apps/wukong/bin/wukong bash test/integration/brand-audit.sh
set -euo pipefail

BIN="${BIN:-/opt/apps/wukong/bin/wukong}"
BASE="${BASE:-https://127.0.0.1:18443}"
HTTP_BASE="${HTTP_BASE:-http://127.0.0.1:18080}"
fail=0

check() { # check <desc> <pattern> <text>
    if grep -qi -- "$2" <<<"$3"; then
        printf 'FAIL  %s: found %s\n' "$1" "$2"; fail=1
    else
        printf 'PASS  %s\n' "$1"
    fi
}

echo "== binary =="
# 精确匹配独立单词 nginx（允许路径/内部变量名，但不得有 Server: nginx / 进程标题）
if strings "$BIN" | grep -qx 'nginx'; then
    echo "FAIL  binary contains exact string 'nginx'"; fail=1
else
    echo "PASS  binary has no exact 'nginx' string"
fi
if strings "$BIN" | grep -q 'nginx: master process\|nginx: worker process'; then
    echo "FAIL  binary contains nginx process title"; fail=1
else
    echo "PASS  no nginx process title"
fi

echo "== HTTP headers =="
h="$(curl -skI --noproxy '*' "$BASE/")"
check "HTTPS Server header" '^server: nginx' "$h"
check "HTTPS X-Powered-By"   '^x-powered-by:' "$h"

echo "== error page =="
e="$(curl -sk --noproxy '*' "$BASE/__wukong_not_found__" || true)"
check "error body" 'nginx' "$e"

echo "== redirect =="
r="$(curl -sI --noproxy '*' "$HTTP_BASE/")"
check "80 Server header" '^server: nginx' "$r"

[ "$fail" -eq 0 ] && echo "brand audit passed" || { echo "brand audit failed"; exit 1; }
