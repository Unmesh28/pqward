#!/bin/sh
# Writes one throwaway self-signed certificate for the interop peers.
set -eu
dir="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$dir"
if [ ! -f "$dir/cert.pem" ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
fi
# The peers run as different users inside their containers. This key protects nothing.
chmod 644 "$dir/key.pem" "$dir/cert.pem"
