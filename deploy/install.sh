#!/bin/sh
# Installs an OctoHorse node as a systemd service on Linux.
#
# From a source checkout:      sudo deploy/install.sh
# From a published binary:     sudo OCTOHORSE_URL=https://.../octohorse-linux-amd64 \
#                                   OCTOHORSE_SHA256=<digest> sh install.sh
# Join a control plane by also setting OCTOHORSE_CONTROL and OCTOHORSE_JOIN_TOKEN.
set -eu

fail() { echo "install: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || fail "only Linux is supported"
[ "$(id -u)" = 0 ] || fail "run as root"
command -v systemctl >/dev/null || fail "systemd is required"
envoy=$(command -v envoy || true)
[ -n "$envoy" ] || fail "install Envoy 1.39 first: https://www.envoyproxy.io/docs/envoy/latest/start/install"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${OCTOHORSE_URL:-}" ]; then
	[ -n "${OCTOHORSE_SHA256:-}" ] || fail "OCTOHORSE_SHA256 is required for downloads"
	case $OCTOHORSE_URL in https://*) ;; *) fail "the download must use https" ;; esac
	curl -fsSL --proto '=https' -o "$tmp/octohorse" "$OCTOHORSE_URL"
	echo "$OCTOHORSE_SHA256  $tmp/octohorse" | sha256sum -c - >/dev/null || fail "checksum mismatch"
else
	source=$(cd "$(dirname "$0")/.." && pwd)
	[ -f "$source/go.mod" ] || fail "set OCTOHORSE_URL or run from a source checkout"
	command -v go >/dev/null || fail "Go is required to build from source"
	(cd "$source" && CGO_ENABLED=0 go build -trimpath -o "$tmp/octohorse" ./cmd/octohorse)
fi

id octohorse >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin octohorse
install -m 0755 "$tmp/octohorse" /usr/local/bin/octohorse
install -d -m 0750 -o root -g octohorse /etc/octohorse
if [ ! -f /etc/octohorse/agent.env ]; then
	(
		umask 027
		for name in OCTOHORSE_CONTROL OCTOHORSE_JOIN_TOKEN OCTOHORSE_NODE_NAME OCTOHORSE_REGION OCTOHORSE_PROVIDER OCTOHORSE_LOCATION; do
			eval "value=\${$name:-}"
			[ -z "$value" ] || printf '%s=%s\n' "$name" "$value"
		done >/etc/octohorse/agent.env
	)
	chgrp octohorse /etc/octohorse/agent.env
fi
sed "s|--envoy /usr/local/bin/envoy|--envoy $envoy|" >/etc/systemd/system/octohorse.service <<'UNIT'
[Unit]
Description=OctoHorse load balancer node
After=network-online.target
Wants=network-online.target

[Service]
User=octohorse
ExecStart=/usr/local/bin/octohorse agent --envoy /usr/local/bin/envoy
EnvironmentFile=-/etc/octohorse/agent.env
Environment=OCTOHORSE_STATE=/var/lib/octohorse OCTOHORSE_RUN=/run/octohorse
StateDirectory=octohorse
StateDirectoryMode=0700
RuntimeDirectory=octohorse
RuntimeDirectoryMode=0700
Restart=always
RestartSec=2
TimeoutStopSec=30
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now octohorse
echo "OctoHorse is running. Check it with: sudo -u octohorse octohorse status"
