#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

ensure_src "zlib-${ZLIB_VERSION}" "zlib-${ZLIB_VERSION}.tar.gz" "$ZLIB_SHA256"

cd "$WORK/zlib-${ZLIB_VERSION}"
# zlib tarballs ship a stub Makefile that only prints "use ./configure";
# always configure instead of testing for Makefile presence.
log "configuring zlib ${ZLIB_VERSION}"
CFLAGS="-fPIC -O2" ./configure --prefix="$WORK/zlib-install"
log "building zlib"
make -j"$JOBS"
make install
