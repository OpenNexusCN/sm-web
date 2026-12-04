#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

ensure_src "njs-${NJS_VERSION}" "njs-${NJS_VERSION}.tar.gz" "$NJS_SHA256"

cd "$WORK/njs-${NJS_VERSION}"

# njs 的 RegExp 后端需要 PCRE2；使用项目内构建的静态 PCRE2，避免系统依赖。
export PATH="$WORK/pcre2-install/bin:$PATH"

if [ ! -f build/Makefile ]; then
    log "configuring njs ${NJS_VERSION}"
    ./configure \
        --cc-opt="-O2 -fPIC" \
        --no-openssl \
        --no-zlib \
        --no-libxml2 \
        --no-quickjs
fi

log "building njs"
make -j"$JOBS"
