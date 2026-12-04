#!/usr/bin/env bash
# 生成一套「SM2 双证书 + RSA 证书」兼容包。
# - 首次安装默认调用；后续由 wukong-setup cert 工具替换。
# - SAN 自动包含 127.0.0.1、::1 与本机所有 IPv4/IPv6 地址。
# - 私钥 0600，证书 0644；默认有效期：CA 3650 天，站点证书 825 天。
set -euo pipefail

OPENSSL="${OPENSSL:-/opt/apps/wukong/tools/openssl}"
OUT="${OUT:-/opt/apps/wukong/certs/default}"
DAYS_CA="${DAYS_CA:-3650}"
DAYS_LEAF="${DAYS_LEAF:-825}"
CN="${CN:-$(hostname -s 2>/dev/null || echo wukong)}"
ORG="${ORG:-Wukong}"

[ -x "$OPENSSL" ] || { echo "missing openssl: $OPENSSL" >&2; exit 1; }

# Tongsuo 的 openssl 编译期 OPENSSLDIR 指向构建目录；安装后必须显式指定配置。
if [ -z "${OPENSSL_CONF:-}" ] && [ -f /opt/apps/wukong/conf/openssl.cnf ]; then
    export OPENSSL_CONF=/opt/apps/wukong/conf/openssl.cnf
fi

mkdir -p "$OUT"
chmod 700 "$OUT"

# ---- SAN：回环 + 本机地址 ----
SAN="IP:127.0.0.1,IP:::1"
if command -v hostname >/dev/null 2>&1; then
    for ip in $(hostname -I 2>/dev/null || true); do
        case "$SAN" in
            *"IP:$ip"*) ;;
            *) SAN="$SAN,IP:$ip" ;;
        esac
    done
fi

cat > "$OUT/leaf.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF

cat > "$OUT/enc.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF

echo "==> generating SM2 root CA"
"$OPENSSL" ecparam -genkey -name SM2 -out "$OUT/ca.key"
"$OPENSSL" req -new -x509 -sm3 -key "$OUT/ca.key" -out "$OUT/ca.crt" \
    -days "$DAYS_CA" \
    -subj "/C=CN/O=$ORG/CN=$CN SM2 Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "==> generating SM2 sign certificate (digitalSignature)"
"$OPENSSL" ecparam -genkey -name SM2 -out "$OUT/sign.key"
"$OPENSSL" req -new -sm3 -key "$OUT/sign.key" -out "$OUT/sign.csr" \
    -subj "/C=CN/O=$ORG/CN=$CN"
"$OPENSSL" x509 -req -sm3 -in "$OUT/sign.csr" \
    -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -out "$OUT/sign.crt" -days "$DAYS_LEAF" -extfile "$OUT/leaf.ext"

echo "==> generating SM2 enc certificate (keyEncipherment)"
"$OPENSSL" ecparam -genkey -name SM2 -out "$OUT/enc.key"
"$OPENSSL" req -new -sm3 -key "$OUT/enc.key" -out "$OUT/enc.csr" \
    -subj "/C=CN/O=$ORG/CN=$CN"
"$OPENSSL" x509 -req -sm3 -in "$OUT/enc.csr" \
    -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -out "$OUT/enc.crt" -days "$DAYS_LEAF" -extfile "$OUT/enc.ext"

cat > "$OUT/rsa.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF

echo "==> generating RSA CA (dual-stack fallback)"
"$OPENSSL" req -x509 -newkey rsa:3072 -sha256 -nodes \
    -keyout "$OUT/rsa-ca.key" -out "$OUT/rsa-ca.crt" \
    -days "$DAYS_CA" \
    -subj "/C=CN/O=$ORG/CN=$CN RSA Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "==> generating RSA leaf certificate"
"$OPENSSL" req -new -newkey rsa:3072 -sha256 -nodes \
    -keyout "$OUT/rsa.key" -out "$OUT/rsa.csr" \
    -subj "/C=CN/O=$ORG/CN=$CN"
"$OPENSSL" x509 -req -sha256 -in "$OUT/rsa.csr" \
    -CA "$OUT/rsa-ca.crt" -CAkey "$OUT/rsa-ca.key" -CAcreateserial \
    -out "$OUT/rsa.crt" -days "$DAYS_LEAF" -extfile "$OUT/rsa.ext"

# 客户端只需导入一个文件即可同时信任 SM2 与 RSA 两条链
cat "$OUT/ca.crt" "$OUT/rsa-ca.crt" > "$OUT/trust.crt"

chmod 600 "$OUT"/*.key
chmod 644 "$OUT"/*.crt
rm -f "$OUT"/*.csr "$OUT"/*.ext "$OUT"/*.srl

echo "==> verifying"
"$OPENSSL" verify -CAfile "$OUT/ca.crt" "$OUT/sign.crt" "$OUT/enc.crt"
"$OPENSSL" verify -CAfile "$OUT/rsa-ca.crt" "$OUT/rsa.crt"
"$OPENSSL" x509 -in "$OUT/sign.crt" -noout -subject -issuer -dates
"$OPENSSL" x509 -in "$OUT/sign.crt" -noout -text | grep -A1 'Subject Alternative Name' || true
"$OPENSSL" x509 -in "$OUT/rsa.crt" -noout -subject -issuer -dates
echo "trust bundle: $OUT/trust.crt"

echo "==> bundle: $OUT"
