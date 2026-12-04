#!/usr/bin/env bash
# wukong installer for tar.gz / source tree. All application files live under
# the prefix (default /opt/apps/wukong); /etc only receives systemd symlinks.
set -euo pipefail
umask 027

PREFIX=/opt/apps/wukong
BASE="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$BASE/bin/wukong" ]; then
    SRC="$BASE"          # generic tar.gz layout
else
    SRC="$(cd "$BASE/.." && pwd)"   # source tree deploy/install.sh
fi
WITH_SYSTEMD=1
ENABLE_FIREWALL=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]
  --prefix DIR        installation prefix (default /opt/apps/wukong)
  --source DIR        source tree (default: script parent)
  --no-systemd        do not create users/units/enable services
  --enable-firewall   create conf/firewall.enabled and enable wukong-fw.service
  --dry-run           print actions without changing the system
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2;;
        --source) SRC="$2"; shift 2;;
        --no-systemd) WITH_SYSTEMD=0; shift;;
        --enable-firewall) ENABLE_FIREWALL=1; shift;;
        --dry-run) DRY_RUN=1; shift;;
        -h|--help) usage; exit 0;;
        *) echo "unknown option: $1" >&2; usage; exit 2;;
    esac
done

run() {
    if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi
}
log() { printf '\n==> %s\n' "$*"; }

PAYLOAD="$SRC/payload"
if [ -d "$PAYLOAD" ]; then
    BIN_SRC="$PAYLOAD/bin"
    CONF_SRC="$PAYLOAD/conf"
    TOOLS_SRC="$PAYLOAD/tools"
    SHARE_SRC="$PAYLOAD/share"
    NJS_SRC="$PAYLOAD/njs"
    CERT_SCRIPT="$TOOLS_SRC/gen-cert-bundle.sh"
elif [ -x "$SRC/bin/wukong" ]; then
    # Generic tar.gz layout: install.sh next to bin/conf/tools.
    BIN_SRC="$SRC/bin"
    CONF_SRC="$SRC/conf"
    TOOLS_SRC="$SRC/tools"
    SHARE_SRC="$SRC/share"
    NJS_SRC="$SRC/njs"
    CERT_SCRIPT="$TOOLS_SRC/gen-cert-bundle.sh"
else
    BIN_SRC="$SRC/build/out"
    CONF_SRC="$SRC/conf"
    TOOLS_SRC="$SRC/build/work/tongsuo-install/bin"
    SHARE_SRC="$SRC"
    NJS_SRC="$SRC/njs"
    CERT_SCRIPT="$SRC/build/gen-cert-bundle.sh"
fi

[ -x "$BIN_SRC/wukong" ] || { echo "missing $BIN_SRC/wukong; run make nginx/go first" >&2; exit 1; }

log "creating directories under $PREFIX"
for d in bin conf/nginx conf/nginx/custom conf/shield conf/knock/actions conf/knock/clients.d conf/firewall conf/systemd \
         certs logs run cache data share/errors share/njs njs tools; do
    run mkdir -p "$PREFIX/$d"
done
run chmod 0750 "$PREFIX"/{logs,run,cache,data,certs}
run chmod 0700 "$PREFIX/certs"

log "installing binaries"
for b in wukong wukong-setup wukong-knockd wukong-guard wukong-knock; do
    [ -f "$BIN_SRC/$b" ] && run install -m 0755 "$BIN_SRC/$b" "$PREFIX/bin/$b"
done
run install -m 0755 "$TOOLS_SRC/openssl" "$PREFIX/tools/openssl"
run install -m 0644 "$CONF_SRC/openssl.cnf" "$PREFIX/conf/openssl.cnf" 2>/dev/null || true
[ -f "$CERT_SCRIPT" ] && run install -m 0750 "$CERT_SCRIPT" "$PREFIX/tools/gen-cert-bundle.sh"

log "installing configuration and assets"
run install -m 0644 "$CONF_SRC/nginx/mime.types" "$PREFIX/conf/nginx/mime.types"
[ -d "$CONF_SRC/nginx/errors" ] && run cp -a "$CONF_SRC/nginx/errors/." "$PREFIX/share/errors/"
run install -m 0644 "$CONF_SRC/shield/rules.json" "$PREFIX/conf/shield/rules.json"
run install -m 0644 "$CONF_SRC/knock/actions.json" "$PREFIX/conf/knock/actions.json"
[ -d "$CONF_SRC/knock/actions" ] && run cp -a "$CONF_SRC/knock/actions/." "$PREFIX/conf/knock/actions/"
[ -f "$CONF_SRC/knock/clients.d/README.md" ] && run install -m 0644 "$CONF_SRC/knock/clients.d/README.md" "$PREFIX/conf/knock/clients.d/README.md"
run install -m 0644 "$NJS_SRC/shield.js" "$PREFIX/njs/shield.js"
run install -m 0644 "$NJS_SRC/shield.js" "$PREFIX/share/njs/shield.js"
[ -d "$CONF_SRC/systemd" ] && run cp -a "$CONF_SRC/systemd/." "$PREFIX/conf/systemd/"

if [ ! -f "$PREFIX/conf/wukong.json" ]; then
    if [ -f "$CONF_SRC/wukong.example.json" ]; then
        if [ "$PREFIX" = "/opt/apps/wukong" ]; then
            run install -m 0640 "$CONF_SRC/wukong.example.json" "$PREFIX/conf/wukong.json"
        else
            if [ "$DRY_RUN" = 1 ]; then
                printf '+ sed s#/opt/apps/wukong#%s#g > %s/conf/wukong.json\n' "$PREFIX" "$PREFIX"
            else
                sed "s#/opt/apps/wukong#$PREFIX#g" "$CONF_SRC/wukong.example.json" > "$PREFIX/conf/wukong.json"
                chmod 0640 "$PREFIX/conf/wukong.json"
            fi
        fi
    fi
fi

if [ ! -f "$PREFIX/certs/default/sign.crt" ] && [ -x "$PREFIX/tools/gen-cert-bundle.sh" ] && [ -x "$PREFIX/tools/openssl" ]; then
    log "generating first-run certificate bundle"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ OPENSSL=$PREFIX/tools/openssl OUT=$PREFIX/certs/default $PREFIX/tools/gen-cert-bundle.sh"
    else
        OPENSSL="$PREFIX/tools/openssl" \
        OUT="$PREFIX/certs/default" \
        OPENSSL_CONF="$PREFIX/conf/openssl.cnf" \
        CN="${WUKONG_CN:-$(hostname -s 2>/dev/null || echo wukong)}" \
            "$PREFIX/tools/gen-cert-bundle.sh"
    fi
fi

# Generate nginx.conf from wukong.json so the service can start on first boot.
if [ -x "$PREFIX/bin/wukong-setup" ] && [ -f "$PREFIX/conf/wukong.json" ] && [ ! -f "$PREFIX/conf/nginx/wukong.conf" ]; then
    log "generating nginx configuration"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $PREFIX/bin/wukong-setup config generate -config $PREFIX/conf/wukong.json -out $PREFIX/conf/nginx/wukong.conf -prefix $PREFIX"
    else
        "$PREFIX/bin/wukong-setup" config generate \
            -config "$PREFIX/conf/wukong.json" \
            -out "$PREFIX/conf/nginx/wukong.conf" \
            -prefix "$PREFIX"
    fi
fi

if [ "$WITH_SYSTEMD" = 1 ]; then
    if [ "$(id -u)" -ne 0 ]; then
        echo "warning: not root; skipping user/systemd setup" >&2
    else
        log "creating wukong user"
        getent group wukong >/dev/null || run groupadd --system wukong
        getent passwd wukong >/dev/null || run useradd --system --no-create-home --shell /usr/sbin/nologin --gid wukong wukong

        log "setting permissions"
        # The application owns its prefix and runtime data. Binaries/tools stay
        # root-owned for integrity, but the service account can read/execute them.
        run chown -R wukong:wukong "$PREFIX"
        run chown -R root:root "$PREFIX/bin" "$PREFIX/tools"
        run chmod 0755 "$PREFIX/bin" "$PREFIX/tools"
        run chmod 0750 "$PREFIX/conf"
        run chmod 0700 "$PREFIX/certs"
        run chmod 0770 "$PREFIX/logs" "$PREFIX/cache" "$PREFIX/run"
        run chmod 0750 "$PREFIX/data"

        log "installing systemd units (symlinks only in /etc)"
        for unit in "$PREFIX"/conf/systemd/*.service "$PREFIX"/conf/systemd/*.timer; do
            [ -e "$unit" ] || continue
            run ln -sfn "$unit" "/etc/systemd/system/$(basename "$unit")"
        done
        run systemctl daemon-reload
        run systemctl enable wukong.service wukong-knockd.service wukong-setup.service wukong-guard.service wukong-logs.timer
        if [ "$ENABLE_FIREWALL" = 1 ]; then
            run touch "$PREFIX/conf/firewall.enabled"
            run systemctl enable wukong-fw.service
        fi
        for svc in wukong.service wukong-knockd.service wukong-setup.service wukong-guard.service wukong-logs.timer; do
            if [ "$DRY_RUN" = 1 ]; then
                printf '+ systemctl start %s
' "$svc"
            else
                systemctl start "$svc" || echo "warning: $svc failed to start; inspect journalctl" >&2
            fi
        done
    fi
fi

log "installed"
echo "prefix: $PREFIX"
echo "setup console: http://127.0.0.1:8443 (SSH tunnel recommended)"
echo "first-run token: $PREFIX/data/setup-token"
echo "firewall: inspect with $PREFIX/bin/wukong-setup fw apply --dry-run, then apply with confirm window"
