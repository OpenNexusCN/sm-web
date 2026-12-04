#!/usr/bin/env bash
# 公共构建函数：所有第三方源码来自 third_party/src/，先校验 SHA256 再解压。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK:-$ROOT/build/work}"
SRC="${SRC:-$ROOT/third_party/src}"
OUT="${OUT:-$ROOT/build/out}"
PREFIX="${PREFIX:-/opt/apps/wukong}"
JOBS="${JOBS:-$(nproc)}"

# shellcheck disable=SC1091
. "$ROOT/build/deps.lock"

mkdir -p "$WORK" "$OUT"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '\n==> %s\n' "$*"; }

verify_sha256() {
    local file="$1" expected="$2"
    [ -f "$file" ] || die "missing source: $file"
    local actual
    actual="$(sha256sum "$file" | awk '{print $1}')"
    [ "$actual" = "$expected" ] || die "sha256 mismatch for $file: $actual != $expected"
}

ensure_src() {
    # ensure_src <dirname> <tarball> <sha256>
    local dir="$1" tarball="$2" sha="$3"
    [ -d "$WORK/$dir" ] && return 0
    verify_sha256 "$SRC/$tarball" "$sha"
    log "extracting $tarball"
    tar xzf "$SRC/$tarball" -C "$WORK"
    [ -d "$WORK/$dir" ] || die "unexpected tarball layout: $tarball"
}

ensure_all_sources() {
    ensure_src "nginx-${NGINX_VERSION}" "nginx-${NGINX_VERSION}.tar.gz" "$NGINX_SHA256"
    ensure_src "Tongsuo-${TONGSUO_VERSION}" "Tongsuo-${TONGSUO_VERSION}.tar.gz" "$TONGSUO_SHA256"
    ensure_src "pcre2-${PCRE2_VERSION}" "pcre2-${PCRE2_VERSION}.tar.gz" "$PCRE2_SHA256"
    ensure_src "zlib-${ZLIB_VERSION}" "zlib-${ZLIB_VERSION}.tar.gz" "$ZLIB_SHA256"
    ensure_src "njs-${NJS_VERSION}" "njs-${NJS_VERSION}.tar.gz" "$NJS_SHA256"
}
