#!/usr/bin/env bash
# Install the owner's OWN TURN server beside this relay: coturn, signed by the relay itself, so calls
# between people on different networks connect with no Cloudflare account (src/turn_own.rs).
#
#   sudo bash /opt/sezi-server/deploy/install-turn.sh turn.example.com            install
#   sudo bash /opt/sezi-server/deploy/install-turn.sh turn.example.com --print    install, write
#        nothing into the relay, print the two values to paste in the app instead (coturn on a box
#        other than the relay's, or a Cloudflare-hosted relay)
#   options: --cert /path/fullchain.pem --key /path/privkey.pem   also TURN over TLS on 5349
#            --external-ip 203.0.113.7                            the public address, behind 1:1 NAT
#   sudo bash /opt/sezi-server/deploy/install-turn.sh --remove    take TURN out of the relay's
#        settings and stop coturn (the package and /etc/turnserver.conf stay)
#
# What it does:
#   1. Installs coturn from the distribution (apt, dnf, zypper or pacman).
#   2. A shared secret, 32 random bytes as hex, kept in /etc/sezi/turn-secret (root only) and kept
#      on a second run, so credentials the relay already signed stay good.
#   3. /etc/turnserver.conf, the old one kept once as /etc/turnserver.conf.sezi-bak:
#      - use-auth-secret: only credentials signed with the secret (the TURN REST API scheme), each
#        valid for the hours the relay gives it; no static users, no anonymous use;
#      - no relaying to private, loopback, link-local, carrier-NAT or documentation addresses
#        (denied-peer-ip), so this server cannot be used to reach the box's LAN, the relay on
#        127.0.0.1 or a cloud provider's metadata address;
#      - per-user and total allocation quotas, and a bandwidth ceiling per session, so one member
#        cannot take the box's whole uplink;
#      - no CLI, no multicast peers, fingerprints on, old TLS off.
#   4. Enables and (re)starts coturn.
#   5. Unless --print: TURN_MODE=own, TURN_OWN_URLS and TURN_OWN_SECRET into the relay's .dev.vars
#      (its user's file, written as that user, the secret on stdin) and restarts the relay once.
#
# The provider's firewall must let in UDP+TCP 3478, TCP 5349 with --cert, and UDP 49160-49999 (the
# relay ports). Nothing here opens a firewall: that is the provider's panel, or ufw/firewalld.
#
# Environment (optional), as install-updater.sh: SEZI_DIR (/opt/sezi-server), SEZI_UNIT (sezi-relay),
# SEZI_USER (sezi).
set -euo pipefail

SRV="${SEZI_DIR:-/opt/sezi-server}"
UNIT="${SEZI_UNIT:-sezi-relay}"
RUN_AS="${SEZI_USER:-sezi}"
VARS="$SRV/.dev.vars"
CONF=/etc/turnserver.conf
SECRET_FILE=/etc/sezi/turn-secret
MIN_PORT=49160
MAX_PORT=49999

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
for v in "$SRV" "$UNIT" "$RUN_AS"; do
  case "$v" in *[!A-Za-z0-9._/@-]*) echo "refused: '$v' is not a plain path or name" >&2; exit 2 ;; esac
done

# write_vars KEY [VALUE]: .dev.vars without KEY's line, plus KEY=VALUE when a value is given. As
# install-updater.sh: read and written as $RUN_AS, the value on stdin, never on a command line.
write_vars() {
  printf '%s\n' "${2:-}" | sudo -u "$RUN_AS" -H sh -c '
    umask 077; v=$1; key=$2; read -r val
    { grep -v "^[[:space:]]*\(export[[:space:]]\+\)\?$key[[:space:]]*=" "$v" 2>/dev/null
      [ -z "$val" ] || echo "$key=$val"; } > "$v.new" && mv "$v.new" "$v"' sh "$VARS" "$1"
}

if [ "${1:-}" = --remove ]; then
  if [ -f "$VARS" ]; then
    write_vars TURN_MODE
    write_vars TURN_OWN_URLS
    write_vars TURN_OWN_SECRET
    systemctl try-restart "$UNIT" || true
  fi
  systemctl disable --now coturn 2>/dev/null || true
  echo "TURN is out of the relay's settings and coturn is stopped; $CONF and $SECRET_FILE stay."
  echo "(If the app set an own TURN server, choose Cloudflare or off there too.)"
  exit 0
fi

HOST="${1:-}"
[ -n "$HOST" ] && [ "${HOST#-}" = "$HOST" ] || usage
shift
PRINT=0 CERT="" KEY="" EXT_IP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --print) PRINT=1 ;;
    --cert) CERT="${2:-}"; shift ;;
    --key) KEY="${2:-}"; shift ;;
    --external-ip) EXT_IP="${2:-}"; shift ;;
    *) usage ;;
  esac
  shift
done
# A name or an IPv4 address: it lands in a config file and in the addresses every app is handed.
case "$HOST" in *[!A-Za-z0-9.-]*|.*|*..*) echo "refused: '$HOST' is not a host name or IPv4 address" >&2; exit 2 ;; esac
case "$EXT_IP" in ''|*[!0-9.]*) [ -z "$EXT_IP" ] || { echo "refused: --external-ip takes an IPv4 address" >&2; exit 2; } ;; esac
if [ -n "$CERT$KEY" ]; then
  [ -r "$CERT" ] && [ -r "$KEY" ] || { echo "--cert and --key must both name readable files" >&2; exit 2; }
  for f in "$CERT" "$KEY"; do
    case "$f" in /*) ;; *) echo "refused: '$f' is not an absolute path" >&2; exit 2 ;; esac
    case "$f" in *[!A-Za-z0-9._/@-]*) echo "refused: '$f' is not a plain path" >&2; exit 2 ;; esac
  done
fi
[ "$PRINT" = 1 ] || [ -f "$SRV/.dev.vars" ] || [ -d "$SRV/.git" ] ||
  { echo "$SRV is not a sezi-server install (SEZI_DIR)? Use --print to only set up coturn." >&2; exit 1; }

# 1. coturn.
if ! command -v turnserver >/dev/null; then
  if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y coturn
  elif command -v dnf >/dev/null; then
    dnf install -y coturn
  elif command -v zypper >/dev/null; then
    zypper --non-interactive install coturn
  elif command -v pacman >/dev/null; then
    pacman -S --noconfirm --needed coturn
  else
    echo "no apt, dnf, zypper or pacman: install coturn by hand and run this again" >&2; exit 1
  fi
fi
command -v openssl >/dev/null || { echo "needs openssl" >&2; exit 1; }

# 2. The secret: kept when there is one.
SECRET=$(tr -d '[:space:]' < "$SECRET_FILE" 2>/dev/null || true)
if [ "${#SECRET}" -lt 32 ]; then
  SECRET=$(openssl rand -hex 32)
  install -d -m 700 "$(dirname "$SECRET_FILE")"
  ( umask 077; printf '%s\n' "$SECRET" > "$SECRET_FILE" )
fi

# 3. The configuration.
[ ! -f "$CONF" ] || [ -f "$CONF.sezi-bak" ] || cp -p "$CONF" "$CONF.sezi-bak"
TLS_LINES="no-tls
no-dtls"
if [ -n "$CERT" ]; then
  TLS_LINES="tls-listening-port=5349
cert=$CERT
pkey=$KEY
no-tlsv1
no-tlsv1_1
no-dtls"
fi
EXT_LINE=""
[ -z "$EXT_IP" ] || EXT_LINE="external-ip=$EXT_IP"
( umask 027; cat > "$CONF.new" <<EOF
# Written by Sezi's deploy/install-turn.sh. Edit freely; running the script again rewrites it.
listening-port=3478
$TLS_LINES
$EXT_LINE
min-port=$MIN_PORT
max-port=$MAX_PORT
realm=$HOST
server-name=$HOST

# Only credentials the Sezi relay signed with this secret (TURN REST API): "<expiry>:<user>".
use-auth-secret
static-auth-secret=$SECRET
fingerprint
stale-nonce=600

# Quotas: allocations one member may hold at once, and in all; bytes per second one session may
# move each way (about 4 Mbit/s: a video call's worth).
user-quota=12
total-quota=1200
max-bps=500000

no-cli
no-multicast-peers
no-rfc5780
no-stun-backward-compatibility
response-origin-only-with-rfc5780

# Never relay to an address that is not on the public internet: the box's LAN, the relay on
# loopback, a cloud provider's metadata address, carrier NAT, documentation and reserved ranges.
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.0.0.0-192.0.0.255
denied-peer-ip=192.0.2.0-192.0.2.255
denied-peer-ip=192.88.99.0-192.88.99.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=198.18.0.0-198.19.255.255
denied-peer-ip=198.51.100.0-198.51.100.255
denied-peer-ip=203.0.113.0-203.0.113.255
denied-peer-ip=224.0.0.0-255.255.255.255
denied-peer-ip=::1
denied-peer-ip=::ffff:0.0.0.0-::ffff:255.255.255.255
denied-peer-ip=64:ff9b::-64:ff9b::ffff:ffff
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
denied-peer-ip=fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff

syslog
no-stdout-log
EOF
)
# coturn reads its configuration as its own user on most distributions.
TURN_GROUP=$(getent group turnserver >/dev/null && echo turnserver || { getent group coturn >/dev/null && echo coturn || echo root; })
chgrp "$TURN_GROUP" "$CONF.new"
mv -f "$CONF.new" "$CONF"
# An older Debian package starts nothing until this says so.
[ ! -f /etc/default/coturn ] || sed -i 's/^#\?[[:space:]]*TURNSERVER_ENABLED=.*/TURNSERVER_ENABLED=1/' /etc/default/coturn

# 4. The service.
systemctl enable coturn >/dev/null 2>&1 || true
systemctl restart coturn

URLS="turn:$HOST:3478?transport=udp,turn:$HOST:3478?transport=tcp"
[ -z "$CERT" ] || URLS="$URLS,turns:$HOST:5349?transport=tcp"

# 5. The relay's settings, or the values to paste.
if [ "$PRINT" = 1 ]; then
  echo "coturn runs. In the app: Server › Calls › My own TURN server, and paste:"
  echo "  addresses:     ${URLS//,/ }"
  echo "  shared secret: $SECRET"
  exit 0
fi
write_vars TURN_MODE own
write_vars TURN_OWN_URLS "$URLS"
write_vars TURN_OWN_SECRET "$SECRET"
systemctl try-restart "$UNIT" || true
echo "coturn runs on $HOST, and the relay signs each member's TURN credential with its secret."
echo "Open UDP+TCP 3478${CERT:+, TCP 5349} and UDP $MIN_PORT-$MAX_PORT in the provider's firewall."
if ! grep -qs TURN_OWN_SECRET "$SRV/current/workerd/config.capnp"; then
  echo "note: the build running here does not read TURN_OWN_SECRET yet; update the relay from the"
  echo "      app, or paste the values there instead (run again with --print to see them)."
fi
