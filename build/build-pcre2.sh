#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

ensure_src "pcre2-${PCRE2_VERSION}" "pcre2-${PCRE2_VERSION}.tar.gz" "$PCRE2_SHA256"

cd "$WORK/pcre2-${PCRE2_VERSION}"
if [ ! -f Makefile ]; then
    log "configuring pcre2 ${PCRE2_VERSION}"
    ./configure \
        --prefix="$WORK/pcre2-install" \
        --disable-shared --enable-static \
        --enable-pcre2-8 --disable-pcre2-16 --disable-pcre2-32 \
        --disable-pcre2grep --disable-pcre2test
fi
log "building pcre2"
make -j"$JOBS"
make install
"$WORK/pcre2-install/bin/pcre2-config" --version
