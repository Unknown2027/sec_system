#!/usr/bin/env bash
# Gera .rpm do fcf-agent (Prompt 6, Req. 4).
# Uso: ./build-rpm.sh [versão]
# Requer: cargo, rpmbuild (Fedora/RHEL).
set -euo pipefail

VERSION="${1:-0.1.0}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ARCH="$(uname -m)"

echo "== build release =="
cargo build --release --manifest-path "$ROOT/agent/Cargo.toml"

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

cp "$ROOT/agent/target/release/fcf-agent" "$TOP/SOURCES/"
cp "$ROOT/agent/config/agent.yaml" "$TOP/SOURCES/agent.yaml"
cp "$ROOT/infra/packaging/fcf-agent.service" "$TOP/SOURCES/fcf-agent.service"
# Checksum para verificação de integridade.
( cd "$TOP/SOURCES" && sha256sum fcf-agent > SHA256SUMS )

cat > "$TOP/SPECS/fcf-agent.spec" <<EOF
Name:           fcf-agent
Version:        $VERSION
Release:        1%{?dist}
Summary:        FCF Endpoint Agent
License:        Proprietary
BuildArch:      $ARCH
Source0:        fcf-agent
Source1:        agent.yaml
Source2:        fcf-agent.service
Requires(pre):  shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
FCF Endpoint Agent: sensor de telemetria (processos, rede, ficheiros
em tempo real) e atuador de contenção assinado pelo Core.

%prep
%setup -q -c -T

%install
install -d %{buildroot}%{_bindir}
install -d %{buildroot}%{_sysconfdir}/fcf
install -d %{buildroot}%{_unitdir}
install -d %{buildroot}%{_localstatedir}/lib/fcf/spool
install -d %{buildroot}%{_localstatedir}/lib/fcf/quarantine
install -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/fcf-agent
install -m 0644 %{SOURCE1} %{buildroot}%{_sysconfdir}/fcf/agent.yaml
install -m 0644 %{SOURCE2} %{buildroot}%{_unitdir}/fcf-agent.service

%pre
getent group fcf-agent >/dev/null || groupadd --system fcf-agent
id -u fcf-agent >/dev/null 2>&1 || \\
  useradd --system --gid fcf-agent --home-dir %{_localstatedir}/lib/fcf \\
    --shell /sbin/nologin fcf-agent

%post
%systemd_post fcf-agent.service

%preun
%systemd_preun fcf-agent.service

%postun
%systemd_postun_with_restart fcf-agent.service

%files
%{_bindir}/fcf-agent
%config(noreplace) %{_sysconfdir}/fcf/agent.yaml
%{_unitdir}/fcf-agent.service
%dir %{_localstatedir}/lib/fcf/spool
%dir %{_localstatedir}/lib/fcf/quarantine

%changelog
* $(date '+%a %b %d %Y') FCF Security - $VERSION-1
- Pacote inicial (Prompt 6).
EOF

rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/fcf-agent.spec"
OUT="$ROOT/infra/packaging/fcf-agent-${VERSION}-1.${ARCH}.rpm"
cp "$TOP/RPMS/${ARCH}/fcf-agent-${VERSION}-1.${ARCH}.rpm" "$OUT"
echo "== gerado: $OUT =="
ls -lh "$OUT"
