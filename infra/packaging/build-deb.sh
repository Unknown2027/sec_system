#!/usr/bin/env bash
# Gera .deb do fcf-agent (Prompt 6, Req. 4).
# Uso: ./build-deb.sh [versão]   (ex.: ./build-deb.sh 0.1.0)
# Requer: cargo, dpkg-deb (Debian/Ubuntu) ou fakeroot.
set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || echo amd64)}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

echo "== build release =="
cargo build --release --manifest-path "$ROOT/agent/Cargo.toml"

PKG="$STAGE/fcf-agent_${VERSION}_${ARCH}"
mkdir -p "$PKG/usr/bin" "$PKG/usr/lib/fcf-agent" "$PKG/etc/fcf" \
         "$PKG/lib/systemd/system" "$PKG/var/lib/fcf/spool" "$PKG/var/lib/fcf/quarantine" \
         "$PKG/DEBIAN"

install -m 0755 "$ROOT/agent/target/release/fcf-agent" "$PKG/usr/bin/fcf-agent"
install -m 0644 "$ROOT/agent/config/agent.yaml" "$PKG/etc/fcf/agent.yaml"
install -m 0644 "$ROOT/infra/packaging/fcf-agent.service" "$PKG/lib/systemd/system/fcf-agent.service"

# Checksum do binário para verificação de integridade (ExecStartPre).
( cd "$PKG/usr/bin" && sha256sum fcf-agent > "$PKG/usr/lib/fcf-agent/SHA256SUMS" )

cat > "$PKG/DEBIAN/control" <<EOF
Package: fcf-agent
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: FCF Security <security@fcf.example>
Description: FCF Endpoint Agent (sensor + atuador endurecido)
 O agente recolhe telemetria de endpoint (processos, rede, ficheiros
 em tempo real) e executa ações de contenção assinadas pelo Core.
Homepage: https://github.com/fcf/sec_system
EOF

cat > "$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if ! getent group fcf-agent >/dev/null; then groupadd --system fcf-agent; fi
if ! id -u fcf-agent >/dev/null 2>&1; then
  useradd --system --gid fcf-agent --home-dir /var/lib/fcf \
    --shell /usr/sbin/nologin fcf-agent
fi
mkdir -p /var/lib/fcf/spool /var/lib/fcf/quarantine
chown -R fcf-agent:fcf-agent /var/lib/fcf
chmod 750 /var/lib/fcf/spool /var/lib/fcf/quarantine
systemctl daemon-reload || true
systemctl enable fcf-agent.service || true
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

cat > "$PKG/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
systemctl stop fcf-agent.service 2>/dev/null || true
systemctl disable fcf-agent.service 2>/dev/null || true
EOF
chmod 0755 "$PKG/DEBIAN/prerm"

OUT="$ROOT/infra/packaging/fcf-agent_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG" "$OUT"
echo "== gerado: $OUT =="
ls -lh "$OUT"
