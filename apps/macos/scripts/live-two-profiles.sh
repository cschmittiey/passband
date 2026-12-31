#!/usr/bin/env bash
# live-two-profiles.sh — prepare two fresh macOS profiles and run the opt-in
# LiveHubTests against a real self-hosted Hub on loopback (issue #230).
#
# Requires DATABASE_URL pointing at a disposable PostgreSQL database the script
# may migrate. Everything else (certificate, Hub, identities, profile dirs) is
# created under PASSBAND_LIVE_DIR (default: a temp directory) and the Hub is
# stopped on exit. Nothing touches system configuration or a real Hub.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL database}"
WORK="${PASSBAND_LIVE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/passband-live-XXXXXX")}"
KEEP="${PASSBAND_LIVE_KEEP:-0}"
cd "$ROOT"

cargo build --quiet --locked -p passband-hub -p passband-founder
TARGET_DIR="$(cargo metadata --offline --no-deps --format-version 1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
HUB="$TARGET_DIR/debug/passband-hub"
FOUNDER="$TARGET_DIR/debug/passband-founder"

mkdir -p "$WORK/operator" "$WORK/a" "$WORK/b"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
ORIGIN="https://localhost:$PORT"

cat > "$WORK/operator/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = Passband test CA
[v3]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF
cat > "$WORK/operator/leaf.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
EOF
cat > "$WORK/operator/leaf.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/operator/ca.key" \
  -out "$WORK/operator/ca.pem" -days 1 -config "$WORK/operator/ca.cnf" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/operator/key.pem" \
  -out "$WORK/operator/leaf.csr" -config "$WORK/operator/leaf.cnf" >/dev/null 2>&1
openssl x509 -req -in "$WORK/operator/leaf.csr" -CA "$WORK/operator/ca.pem" \
  -CAkey "$WORK/operator/ca.key" -CAcreateserial -out "$WORK/operator/cert.pem" \
  -days 1 -extfile "$WORK/operator/leaf.ext" >/dev/null 2>&1
cp "$WORK/operator/ca.pem" "$WORK/a/ca.pem"
cp "$WORK/operator/ca.pem" "$WORK/b/ca.pem"
printf 'correct horse\n' > "$WORK/a/passphrase"
printf 'correct horse\n' > "$WORK/b/passphrase"

HUB_PID=""
cleanup() {
  if [ -n "$HUB_PID" ]; then kill "$HUB_PID" 2>/dev/null || true; wait "$HUB_PID" 2>/dev/null || true; fi
  if [ "$KEEP" != "1" ]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT

"$HUB" migrate >/dev/null
(cd "$WORK/a" && "$FOUNDER" --passphrase-file passphrase init club "$ORIGIN") > "$WORK/a/init.txt"
SPACE="$(awk '/^Space /{print $2}' "$WORK/a/init.txt")"
PRINCIPAL_A="$(awk '/^Principal /{print $2}' "$WORK/a/init.txt")"
test -n "$SPACE" && test -n "$PRINCIPAL_A"

"$HUB" space register "$WORK/a/club/genesis.cbor" >/dev/null
"$HUB" serve --require-pqc --listen "127.0.0.1:$PORT" \
  --tls-cert "$WORK/operator/cert.pem" --tls-key "$WORK/operator/key.pem" \
  --hub-url "$ORIGIN" >"$WORK/operator/hub.log" 2>&1 &
HUB_PID=$!
for _ in $(seq 1 100); do
  if python3 - "$PORT" <<'PY'
import socket, sys
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2).close()
except OSError:
    sys.exit(1)
PY
  then break; fi
  sleep 0.1
done

(cd "$WORK/a" && "$FOUNDER" --passphrase-file passphrase --ca ca.pem \
  start club general "hello from the founder") >/dev/null

# The second person's own identity, offline; then the founder's scoped
# invitation (Post + NameTopic, 7 days) enrolled while the Hub stays up.
(cd "$WORK/b" && "$FOUNDER" --passphrase-file passphrase identity bob \
  | awk '/^[0-9a-f]/{print $1}' | head -n1) > "$WORK/b/principal"
PRINCIPAL_B="$(cat "$WORK/b/principal")"
test -n "$PRINCIPAL_B"
(cd "$WORK/a" && "$FOUNDER" --passphrase-file passphrase invite club \
  "$WORK/b/bob/identity.cbor" "$WORK/a/invite.cbor" \
  --capability post --capability name-topic --expires-in-days 7) >/dev/null
"$HUB" space enroll "$WORK/b/bob/identity.cbor" "$WORK/a/invite.cbor" \
  --hub-url "$ORIGIN" >/dev/null

cat > "$WORK/a/profile.json" <<EOF
{
  "hub": "$ORIGIN",
  "space": "$SPACE",
  "room": "general",
  "me": "Ana",
  "identity": "club/identity.cbor",
  "deviceKey": "club/keys/device.age",
  "passphraseFile": "passphrase",
  "ca": "ca.pem",
  "peers": [{"principal": "$PRINCIPAL_B", "name": "Bob"}]
}
EOF
cat > "$WORK/b/profile.json" <<EOF
{
  "hub": "$ORIGIN",
  "space": "$SPACE",
  "room": "general",
  "me": "Bob",
  "identity": "bob/identity.cbor",
  "deviceKey": "bob/keys/device.age",
  "passphraseFile": "passphrase",
  "ca": "ca.pem",
  "peers": [{"principal": "$PRINCIPAL_A", "name": "Ana"}]
}
EOF

echo "Hub $ORIGIN · Space $SPACE · profiles $WORK"
TEST_RUNNER_PASSBAND_LIVE_PROFILES="$WORK" \
  xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband \
    -destination 'platform=macOS' -only-testing:PassbandTests/LiveHubTests test
