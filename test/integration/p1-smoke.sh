#!/usr/bin/env bash
# P1 冒烟：国密 TLCP + RSA/TLS1.3 双栈 + HTTP/2 + IPv6 + 80 跳转 + 去指纹。
# 依赖一个已启动的测试实例（默认 18443/18080），见 conf/nginx/test-p1.conf。
set -euo pipefail

PREFIX="${PREFIX:-/opt/apps/wukong}"
O="${OPENSSL:-$PREFIX/tools/openssl}"
D="${CERT_DIR:-$PREFIX/certs/default}"
HTTPS_PORT="${HTTPS_PORT:-18443}"
HTTP_PORT="${HTTP_PORT:-18080}"
OPENSSL_CONF="${OPENSSL_CONF:-$PREFIX/conf/openssl.cnf}"
export OPENSSL_CONF

pass=0; fail=0
ok()   { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }
need() { if grep -qi -- "$1" <<<"$2"; then ok "$3"; else bad "$3"; fi; }

rsa_head="$(curl -skI --noproxy '*' "https://127.0.0.1:${HTTPS_PORT}/")"
need '^server: wukong' "$rsa_head" "HTTP/2 Server: wukong"
if grep -qi '^server: nginx' <<<"$rsa_head"; then bad "HTTP/2 仍泄漏 nginx"; fi

tls13="$(echo | "$O" s_client -connect "127.0.0.1:${HTTPS_PORT}" -tls1_3 -brief 2>&1)"
need 'Protocol version: TLSv1.3' "$tls13" "TLS1.3 双栈回退"

tlcp_brief="$(echo | "$O" s_client -connect "127.0.0.1:${HTTPS_PORT}" \
  -ntls -enable_ntls -cipher ECC-SM2-SM4-CBC-SM3 \
  -CAfile "$D/ca.crt" -verify_ip 127.0.0.1 -verify_return_error -brief 2>&1)"
need 'Protocol version: NTLSv1.1' "$tlcp_brief" "TLCP 协议 NTLSv1.1"
need 'Ciphersuite: ECC-SM2-SM4-CBC-SM3' "$tlcp_brief" "国密套件"
need 'Hash used: SM3' "$tlcp_brief" "SM3 摘要"
need 'Signature type: sm2sig_sm3' "$tlcp_brief" "SM2 签名"

tlcp_resp="$({ printf 'HEAD / HTTP/1.0\r\n\r\n'; sleep 1; } | \
  "$O" s_client -connect "127.0.0.1:${HTTPS_PORT}" -ntls -enable_ntls \
    -cipher ECC-SM2-SM4-CBC-SM3 -CAfile "$D/ca.crt" \
    -quiet 2>&1)"
need 'Server: wukong' "$tlcp_resp" "TLCP 响应 Server: wukong"

redir="$(curl -sI --noproxy '*' "http://127.0.0.1:${HTTP_PORT}/some/path")"
need '301 Moved Permanently' "$redir" "80 -> 443 跳转"
need 'Location: https://' "$redir" "跳转目标为 https"

if curl -sk --noproxy '*' "https://[::1]:${HTTPS_PORT}/" | grep -q 'wukong ok'; then
  ok "IPv6 直连"
else
  bad "IPv6 直连"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
