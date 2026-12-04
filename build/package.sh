#!/usr/bin/env bash
# Build tar.gz / deb / rpm / Windows packages.
# nginx must already be built for the target architecture (WUKONG_NGINX or
# build/out/wukong); Go components are cross-compiled here.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
ARCH="amd64"
OUT="$ROOT/dist"
SKIP_RPM=0
SKIP_DEB=0
SKIP_WINDOWS=0

usage() {
    cat <<'EOF'
Usage: package.sh [--version X] [--arch amd64|arm64|armv7] [--out DIR]
  env WUKONG_NGINX   path to nginx binary for target arch (default build/out/wukong)
  env WUKONG_OPENSSL path to Tongsuo openssl (default build/work/tongsuo-install/bin/openssl)
EOF
}
while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2;;
        --arch) ARCH="$2"; shift 2;;
        --out) OUT="$2"; shift 2;;
        --skip-rpm) SKIP_RPM=1; shift;;
        --skip-deb) SKIP_DEB=1; shift;;
        --skip-windows) SKIP_WINDOWS=1; shift;;
        -h|--help) usage; exit 0;;
        *) echo "unknown option $1" >&2; usage; exit 2;;
    esac
done

case "$ARCH" in
    amd64) GOARCH=amd64; GOARM=; DEB_ARCH=amd64; RPM_ARCH=x86_64;;
    arm64) GOARCH=arm64; GOARM=; DEB_ARCH=arm64; RPM_ARCH=aarch64;;
    armv7) GOARCH=arm; GOARM=7; DEB_ARCH=armhf; RPM_ARCH=armv7hl;;
    *) echo "unsupported arch $ARCH" >&2; exit 2;;
esac

NGINX="${WUKONG_NGINX:-$ROOT/build/out/wukong}"
OPENSSL="${WUKONG_OPENSSL:-$ROOT/build/work/tongsuo-install/bin/openssl}"
[ -x "$NGINX" ] || { echo "missing nginx binary: $NGINX" >&2; exit 1; }
[ -x "$OPENSSL" ] || { echo "missing openssl binary: $OPENSSL" >&2; exit 1; }

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$OUT/work-$ARCH"
STAGE="$WORK/stage"
rm -rf "$WORK" "$STAGE"
mkdir -p "$STAGE"/{bin,conf/nginx/errors,conf/nginx/custom,conf/shield,conf/knock/actions,conf/knock/clients.d,conf/firewall,conf/systemd,tools,share/errors,share/njs,njs,certs,logs,run,cache,data}

build_go() {
    local pkg="$1" name="$2"
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" GOARM="$GOARM" \
        go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$STAGE/bin/$name" "$pkg"
}
build_go ./cmd/wukong-setup wukong-setup
build_go ./cmd/wukong-knockd wukong-knockd
build_go ./cmd/wukong-guard wukong-guard
build_go ./cmd/wukong-knock wukong-knock
install -m 0755 "$NGINX" "$STAGE/bin/wukong"
install -m 0755 "$OPENSSL" "$STAGE/tools/openssl"
install -m 0750 "$ROOT/build/gen-cert-bundle.sh" "$STAGE/tools/gen-cert-bundle.sh"

cp -a "$ROOT/conf/openssl.cnf" "$STAGE/conf/"
cp -a "$ROOT/conf/nginx/mime.types" "$STAGE/conf/nginx/"
cp -a "$ROOT/conf/nginx/errors/." "$STAGE/share/errors/"
cp -a "$ROOT/conf/nginx/errors/." "$STAGE/conf/nginx/errors/"
cp -a "$ROOT/conf/shield/rules.json" "$STAGE/conf/shield/"
cp -a "$ROOT/conf/knock/actions.json" "$STAGE/conf/knock/"
cp -a "$ROOT/conf/knock/actions/." "$STAGE/conf/knock/actions/"
cp -a "$ROOT/conf/knock/clients.d/README.md" "$STAGE/conf/knock/clients.d/"
cp -a "$ROOT/conf/systemd/." "$STAGE/conf/systemd/"
cp -a "$ROOT/conf/wukong.example.json" "$STAGE/conf/"
cp -a "$ROOT/njs/shield.js" "$STAGE/njs/shield.js"
cp -a "$ROOT/njs/shield.js" "$STAGE/share/njs/shield.js"
cp -a "$ROOT/deploy/install.sh" "$STAGE/install.sh"
cp -a "$ROOT/deploy/uninstall.sh" "$STAGE/uninstall.sh"
chmod 0755 "$STAGE/install.sh" "$STAGE/uninstall.sh"
find "$STAGE" -type d -exec chmod 0750 {} +
find "$STAGE" -type f -name '*.sh' -exec chmod 0750 {} +
find "$STAGE/tools" -type f -exec chmod 0750 {} +
find "$STAGE/bin" -type f -exec chmod 0755 {} +

TARBALL="$OUT/wukong-${VERSION}-linux-${ARCH}.tar.gz"
tar -C "$STAGE" -czf "$TARBALL" .
echo "built $TARBALL"

# ---- deb ----
if [ "$SKIP_DEB" = 0 ]; then
DEBDIR="$WORK/deb"
mkdir -p "$DEBDIR/DEBIAN" "$DEBDIR/opt/apps/wukong"
cp -a "$STAGE"/. "$DEBDIR/opt/apps/wukong/"
rm -f "$DEBDIR/opt/apps/wukong/install.sh" "$DEBDIR/opt/apps/wukong/uninstall.sh"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCH@/$DEB_ARCH/g" \
    "$ROOT/packaging/deb/control.tmpl" > "$DEBDIR/DEBIAN/control"
cp "$ROOT/packaging/deb/postinst" "$DEBDIR/DEBIAN/postinst"
cp "$ROOT/packaging/deb/prerm" "$DEBDIR/DEBIAN/prerm"
chmod 0755 "$DEBDIR/DEBIAN/postinst" "$DEBDIR/DEBIAN/prerm"
find "$DEBDIR/opt" -type d -exec chmod 0750 {} +
find "$DEBDIR/opt" -type f -name '*.sh' -exec chmod 0750 {} +
find "$DEBDIR/opt/apps/wukong/bin" -type f -exec chmod 0755 {} +
DEB="$OUT/wukong_${VERSION}_${DEB_ARCH}.deb"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --build "$DEBDIR" "$DEB" >/dev/null
    echo "built $DEB"
else
    echo "dpkg-deb not found; skipped deb" >&2
fi
fi

# ---- rpm ----
if [ "$SKIP_RPM" = 0 ] && command -v rpmbuild >/dev/null 2>&1; then
    RPMTOP="$WORK/rpm"
    mkdir -p "$RPMTOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
    tar -C "$STAGE" -czf "$RPMTOP/SOURCES/payload.tar.gz" .
    sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCH@/$RPM_ARCH/g" \
        "$ROOT/packaging/rpm/wukong.spec.tmpl" > "$RPMTOP/SPECS/wukong.spec"
    rpmbuild -bb --define "_topdir $RPMTOP" "$RPMTOP/SPECS/wukong.spec" >/dev/null
    cp "$RPMTOP"/RPMS/*/*.rpm "$OUT/"
    echo "built rpm in $OUT"
else
    echo "rpmbuild not found; rpm spec is provided for CI" >&2
fi

# ---- Windows client x86 ----
if [ "$SKIP_WINDOWS" = 1 ]; then
    sha256sum "$OUT"/wukong-* > "$OUT/sha256sums-${ARCH}.txt" 2>/dev/null || true
    echo "windows package skipped"
    exit 0
fi
CGO_ENABLED=0 GOOS=windows GOARCH=386 \
    go build -buildvcs=false -trimpath -ldflags='-s -w' -o "$WORK/wukong-knock-windows-x86.exe" ./cmd/wukong-knock
cat > "$WORK/knock.example.json" <<'EOF'
{
  "server": "10.0.0.5",
  "port": 62201,
  "client_id": "ops-01",
  "key": "REPLACE_WITH_SERVER_PROVIDED_KEY",
  "profile": "sm",
  "default_action": "ssh"
}
EOF
cat > "$WORK/README.txt" <<'EOF'
wukong-knock (Windows x86)
1. 将 knock.example.json 复制为 %AppData%\wukong\knock.json 并填入服务器提供的 key。
2. 运行: wukong-knock.exe send --action ssh
3. 敲门无响应；随后在有效期内连接 SSH。
EOF
(cd "$WORK" && zip -q "$OUT/wukong-${VERSION}-windows-x86.zip" \
    wukong-knock-windows-x86.exe knock.example.json README.txt)
cp "$WORK/wukong-knock-windows-x86.exe" "$OUT/"
echo "built $OUT/wukong-${VERSION}-windows-x86.zip"

(cd "$OUT" && sha256sum wukong-* > "sha256sums-${ARCH}.txt")
echo "artifacts in $OUT"
