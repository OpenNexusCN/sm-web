#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

ensure_src "Tongsuo-${TONGSUO_VERSION}" "Tongsuo-${TONGSUO_VERSION}.tar.gz" "$TONGSUO_SHA256"

cd "$WORK/Tongsuo-${TONGSUO_VERSION}"

# 清理可能存在的旧配置（例如误执行 Configure --help 生成的状态）
make clean >/dev/null 2>&1 || true
rm -f configdata.pm Makefile Makefile.in

log "configuring Tongsuo ${TONGSUO_VERSION} (enable-ntls, no-shared)"
perl ./Configure \
    --prefix="$WORK/tongsuo-install" \
    --libdir=lib \
    enable-ntls no-shared no-tests -fPIC

log "building Tongsuo"
make -j"$JOBS"

log "installing Tongsuo (software only)"
make install_sw

"$WORK/tongsuo-install/bin/openssl" version -a | head -2
