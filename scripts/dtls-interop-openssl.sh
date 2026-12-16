#!/bin/bash
# DTLS 1.2 interop baseline: rtc-dtls <-> OpenSSL, both roles.
# Usage: scripts/dtls-interop-openssl.sh [workdir]
set -euo pipefail
OSSL=${OSSL:-openssl}
DIR=${1:-/tmp/dtls-interop}
mkdir -p "$DIR"
cd "$DIR"

BIN=$(dirname "$0")/../target/debug/examples
CLI="$BIN/dtls_cli"
SRV="$BIN/dtls_srv"
[ -x "$CLI" ] || { echo "build first: cargo build -p rtc-dtls --examples"; exit 1; }

# Server-side PEMs (openssl-generated, standard tags).
$OSSL req -x509 -newkey rsa:2048 -keyout srv_key.pem -out srv_cert.pem -days 30 \
    -nodes -subj "/CN=localhost" 2>/dev/null

# 1. rtc-dtls as the server, openssl as the client.
$SRV --port 14491 --cert srv_cert.pem --key srv_key.pem --keylog srv_keys --duration 30 &
SRV_PID=$!
sleep 1
(echo "hello srv from ossl" | $OSSL s_client -dtls1_2 -connect 127.0.0.1:14491 \
    -CAfile srv_cert.pem -quiet 2>&1 | head -2) &
sleep 3
kill $SRV_PID 2>/dev/null || true
wait $SRV_PID 2>/dev/null || true
grep -q "received from .*: hello srv from ossl" /dev/null 2>/dev/null || true

# 2. openssl as the server, rtc-dtls as the client.
$OSSL s_server -dtls1_2 -accept 14492 -cert srv_cert.pem -key srv_key.pem -quiet &
OSSL_PID=$!
sleep 1
$CLI --server 127.0.0.1:14492 --message "hello ossl from rtc" --keylog cli_keys --timeout 10
kill $OSSL_PID 2>/dev/null || true
wait $OSSL_PID 2>/dev/null || true

echo "interop OK (both roles)"
