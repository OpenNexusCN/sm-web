#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

ensure_all_sources

NGX_BUILD="$WORK/nginx-build"
rm -rf "$NGX_BUILD"
mkdir -p "$NGX_BUILD"
log "extracting nginx ${NGINX_VERSION}"
tar xzf "$SRC/nginx-${NGINX_VERSION}.tar.gz" -C "$NGX_BUILD" --strip-components=1
cd "$NGX_BUILD"

log "applying wukong patches"
for patch_file in \
    "$ROOT/build/patches/01-ntls-http.patch" \
    "$ROOT/build/patches/02-cert-compression-tongsuo.patch" \
    "$ROOT/build/patches/03-cert-callsites.patch" \
    "$ROOT/build/patches/10-wukong-brand.patch"
do
    echo "  - $(basename "$patch_file")"
    patch -p1 --batch --forward --no-backup-if-mismatch < "$patch_file"
done

log "configuring nginx (Tongsuo + PCRE2 + zlib + njs, static)"
# njs 的 nginx 模块默认探测 OpenSSL/XSLT/zlib/QuickJS；本项目只用其规则引擎，
# 关闭这些可选依赖，避免引入 libxml2/libxslt 等外部库。
NJS_OPENSSL=NO NJS_LIBXSLT=NO NJS_ZLIB=NO NJS_QUICKJS=NO \
./configure \
    --prefix="$PREFIX" \
    --sbin-path="$PREFIX/bin/wukong" \
    --conf-path="$PREFIX/conf/nginx/wukong.conf" \
    --pid-path="$PREFIX/run/wukong.pid" \
    --lock-path="$PREFIX/run/wukong.lock" \
    --error-log-path="$PREFIX/logs/error.log" \
    --http-log-path="$PREFIX/logs/access.log" \
    --http-client-body-temp-path="$PREFIX/cache/client_temp" \
    --http-proxy-temp-path="$PREFIX/cache/proxy_temp" \
    --http-fastcgi-temp-path="$PREFIX/cache/fastcgi_temp" \
    --http-uwsgi-temp-path="$PREFIX/cache/uwsgi_temp" \
    --http-scgi-temp-path="$PREFIX/cache/scgi_temp" \
    --user=wukong --group=wukong \
    --without-http_auth_basic_module \
    --with-http_ssl_module \
    --with-http_v2_module \
    --with-http_realip_module \
    --with-http_stub_status_module \
    --with-http_sub_module \
    --with-http_gzip_static_module \
    --with-stream \
    --with-stream_ssl_module \
    --with-cc-opt="-O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE" \
    --with-ld-opt="-Wl,-z,relro -Wl,-z,now -pie" \
    --with-pcre="$WORK/pcre2-${PCRE2_VERSION}" \
    --with-pcre-opt="-fPIC" \
    --with-zlib="$WORK/zlib-${ZLIB_VERSION}" \
    --with-zlib-opt="-fPIC" \
    --with-openssl="$WORK/Tongsuo-${TONGSUO_VERSION}" \
    --with-openssl-opt="enable-ntls no-shared -fPIC" \
    --with-ntls \
    --add-module="$WORK/njs-${NJS_VERSION}/nginx"

log "building nginx"
make -j"$JOBS"

install -m 0755 objs/nginx "$OUT/wukong"
log "built: $OUT/wukong"
"$OUT/wukong" -V 2>&1 | head -5
ldd "$OUT/wukong" || true
