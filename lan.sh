#!/bin/bash
set -eu
umask 077
dir="$HOME/.snaprelay"
mkdir -p "$dir"
# Prefer an active Wi-Fi address. Never expose a wildcard listener.
iface=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
for dev in en0 "$iface"; do
  [[ "$dev" =~ ^en[0-9]+$ ]] || continue
  addr=$(ipconfig getifaddr "$dev" 2>/dev/null || true)
  [[ "$addr" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]] && break
  addr=
done
[[ -n "${addr:-}" || ${1:-} == --certificate-only ]] || exit 0
if [[ ! -s "$dir/lan.p12" ]]; then
  tmp=$(mktemp -d "$dir/create.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  # Generate a per-install random passphrase for newly created TLS key archives.
  # Existing legacy lan.p12 files remain untouched and are handled compatibly by the Mac app.
  /usr/bin/openssl rand -hex 32 > lan.pass
  chmod 0600 lan.pass
  /usr/bin/openssl req -newkey rsa:2048 -nodes -x509 -days 1825 -sha256 -keyout key -out cert -subj /CN=SnapRelay 2>build.log
  /usr/bin/openssl pkcs12 -export -in cert -inkey key -out lan.p12 -passout file:lan.pass -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES
  /usr/bin/openssl x509 -in cert -outform DER -out lan.der
  mv lan.pass "$dir/"
  mv lan.der "$dir/"
  mv lan.p12 "$dir/"
fi
echo "${addr:-}"
