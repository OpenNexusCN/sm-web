#!/usr/bin/env bash
# wukong uninstaller. By default preserves conf/certs/data/logs.
set -euo pipefail

PREFIX=/opt/apps/wukong
PURGE=0
DRY_RUN=0
WITH_SYSTEMD=1

usage() {
    cat <<'EOF'
Usage: uninstall.sh [options]
  --prefix DIR   installation prefix (default /opt/apps/wukong)
  --purge        remove configuration, certificates, data and the wukong user
  --no-systemd   do not touch systemd
  --dry-run      print actions without changing the system
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2;;
        --purge) PURGE=1; shift;;
        --no-systemd) WITH_SYSTEMD=0; shift;;
        --dry-run) DRY_RUN=1; shift;;
        -h|--help) usage; exit 0;;
        *) echo "unknown option: $1" >&2; usage; exit 2;;
    esac
done

run() {
    if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi
}

if [ "$WITH_SYSTEMD" = 1 ] && [ "$(id -u)" -eq 0 ]; then
    for unit in wukong.service wukong-knockd.service wukong-setup.service wukong-guard.service wukong-fw.service wukong-logs.timer; do
        run systemctl stop "$unit" 2>/dev/null || true
        run systemctl disable "$unit" 2>/dev/null || true
        run rm -f "/etc/systemd/system/$unit"
    done
    run systemctl daemon-reload
fi

if [ "$PURGE" = 1 ]; then
    run rm -rf "$PREFIX"
    if [ "$WITH_SYSTEMD" = 1 ] && [ "$(id -u)" -eq 0 ]; then
        getent passwd wukong >/dev/null && run userdel wukong 2>/dev/null || true
        getent group wukong >/dev/null && run groupdel wukong 2>/dev/null || true
    fi
    echo "purged $PREFIX"
else
    # Program files only; keep configuration, certificates, data and logs.
    run rm -rf "$PREFIX/bin" "$PREFIX/tools" "$PREFIX/njs" "$PREFIX/share"
    echo "removed program files; preserved $PREFIX/{conf,certs,data,logs}"
fi
