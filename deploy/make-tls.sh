#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Private TLS for a hub reached by IP address on an internal network (no DNS, no Let's Encrypt).
#
#   sudo ./deploy/make-tls.sh --ip 192.0.2.10                 first time: private CA + hub certificate
#   sudo ./deploy/make-tls.sh --ip 192.0.2.10 --renew         new hub certificate, SAME CA (clients unchanged)
#   sudo ./deploy/make-tls.sh --show                          print what the current certificate covers
#
# Options: --ip ADDR (repeatable)  --name DNSNAME (repeatable)  --days N (hub cert, default 1825)
#          --dir DIR (default /etc/vigicortex-hub/tls)  --group GROUP (default vc-hub)
#
# Files (DIR is root:GROUP 0750):
#   ca.key   root 0600      private CA key: signs the hub certificate, never leaves this machine
#   ca.pem   0644           what clients pin (vc-deploy sends it; VC_CA on your side)
#   hub.key  root:GROUP 0640, hub.pem 0644   used by the hub (VC_TLS_KEY / VC_TLS_CERT)
# 127.0.0.1 and localhost are always included, so the admin portal works through an SSH tunnel.
# Clients trust this CA only for the hub connection (pinned per connection, not added system-wide).
set -euo pipefail

DIR=/etc/vigicortex-hub/tls
GROUP=vc-hub
DAYS=1825
RENEW=0
SHOW=0
IPS=()
NAMES=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip) IPS+=("${2:?--ip needs an address}"); shift ;;
    --name) NAMES+=("${2:?--name needs a DNS name}"); shift ;;
    --days) DAYS="${2:?}"; shift ;;
    --dir) DIR="${2:?}"; shift ;;
    --group) GROUP="${2:?}"; shift ;;
    --renew) RENEW=1 ;;
    --show) SHOW=1 ;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

command -v openssl >/dev/null || { echo "openssl is required (apt install openssl)" >&2; exit 1; }

if (( SHOW )); then
  [[ -f "$DIR/hub.pem" ]] || { echo "no certificate in $DIR" >&2; exit 1; }
  openssl x509 -in "$DIR/hub.pem" -noout -subject -enddate -ext subjectAltName
  exit 0
fi

[[ "$DAYS" =~ ^[0-9]+$ ]] && (( DAYS >= 1 && DAYS <= 3650 )) || { echo "--days must be 1..3650" >&2; exit 2; }
if (( ${#IPS[@]} == 0 && ${#NAMES[@]} == 0 )); then
  guess="$( (ip -o -4 route get 192.0.2.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
  echo "give the address clients use to reach the hub: --ip ADDR${guess:+ (this machine: $guess)}" >&2
  exit 2
fi
for a in "${IPS[@]}"; do
  python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$a" 2>/dev/null \
    || { echo "not an IP address: $a" >&2; exit 2; }
done
for n in "${NAMES[@]}"; do
  [[ "$n" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || { echo "not a DNS name: $n" >&2; exit 2; }
done
if [[ -z "${VC_TLS_TEST:-}" ]]; then
  [[ $EUID -eq 0 ]] || { echo "run as root (sudo)" >&2; exit 1; }
  getent group "$GROUP" >/dev/null || { echo "group $GROUP does not exist (install the hub first)" >&2; exit 1; }
fi

umask 077
mkdir -p "$DIR"
if [[ -f "$DIR/ca.key" && $RENEW -eq 0 ]]; then
  echo "a CA already exists in $DIR: use --renew for a new hub certificate signed by the SAME CA" >&2
  echo "(a new CA would force you to redeploy ca.pem on every client)" >&2
  exit 1
fi
if (( RENEW )) && [[ ! -f "$DIR/ca.key" ]]; then
  echo "--renew needs the existing CA ($DIR/ca.key); run without --renew to create one" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if (( ! RENEW )); then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
    -keyout "$TMP/ca.key" -out "$TMP/ca.pem" -days 3650 \
    -subj "/CN=VigiCortex private CA ($(hostname -s 2>/dev/null || echo hub))" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  mv "$TMP/ca.key" "$DIR/ca.key"
  mv "$TMP/ca.pem" "$DIR/ca.pem"
fi

san="IP:127.0.0.1,IP:::1,DNS:localhost"
for a in "${IPS[@]}"; do san="$san,IP:$a"; done
for n in "${NAMES[@]}"; do san="$san,DNS:$n"; done
cat > "$TMP/ext.cnf" <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$san
EXT
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
  -keyout "$TMP/hub.key" -out "$TMP/hub.csr" -subj "/CN=vigicortex-hub" 2>/dev/null
openssl x509 -req -sha256 -in "$TMP/hub.csr" -CA "$DIR/ca.pem" -CAkey "$DIR/ca.key" \
  -set_serial "0x$(openssl rand -hex 16)" -days "$DAYS" -extfile "$TMP/ext.cnf" -out "$TMP/hub.pem" 2>/dev/null
openssl verify -CAfile "$DIR/ca.pem" "$TMP/hub.pem" >/dev/null

mv "$TMP/hub.key" "$DIR/hub.key"
mv "$TMP/hub.pem" "$DIR/hub.pem"
if [[ -z "${VC_TLS_TEST:-}" ]]; then
  chown root:"$GROUP" "$DIR" "$DIR/hub.key"
  chown root:root "$DIR/ca.key"
fi
chmod 0750 "$DIR"
chmod 0600 "$DIR/ca.key"
chmod 0640 "$DIR/hub.key"
chmod 0644 "$DIR/ca.pem" "$DIR/hub.pem"

echo "hub certificate valid until $(openssl x509 -in "$DIR/hub.pem" -noout -enddate | cut -d= -f2)"
echo "covers: $san"
echo "  VC_TLS_CERT=$DIR/hub.pem"
echo "  VC_TLS_KEY=$DIR/hub.key"
echo "  clients pin: $DIR/ca.pem"
if (( RENEW )); then echo "restart the hub to use it: sudo systemctl restart vigicortex-hub"; fi
