#!/usr/bin/env bash
# Harmless actions that should each set off a rule. Run while Anton Watch is running.
set -u

scanner=anton-linux-scanner-watch-test
dashboard=anton-linux-dashboard-watch-test

echo "--- test 1: shell opened inside a running Anton scanner container"
# The containers remove themselves when their sleep ends.
podman run -d --rm --name "$scanner" --network=none \
  --entrypoint /bin/sleep localhost/anton-linux-scanner:local 20 >/dev/null
# Falco needs a moment to learn a new container's name from Podman.
sleep 4
podman exec "$scanner" /bin/sh -c 'id' >/dev/null
sleep 2

echo "--- test 2: shell with a terminal, as an intruder would open it"
# `script` provides the terminal.
script -qec "podman exec -it $scanner /bin/sh -c true" /dev/null >/dev/null
sleep 2

echo "--- test 3: program launched from /dev/shm"
cp /bin/true /dev/shm/anton-watch-test && /dev/shm/anton-watch-test
rm -f /dev/shm/anton-watch-test
sleep 2

echo "--- test 4: command that looks like a crypto miner (it does nothing)"
/bin/true stratum+tcp://example.invalid:3333
sleep 2

echo "--- test 5: searching for private keys (in an empty file)"
grep -r "BEGIN RSA PRIVATE" /dev/null || true
sleep 2

# A stand-in for the dashboard's credentials; it holds no real key.
fake=$(mktemp -d)
echo "not a real key" > "$fake/privkey.pem"
chmod 755 "$fake"
chmod 644 "$fake/privkey.pem"
podman run -d --rm --name "$dashboard" --network=none -v "$fake:/run/anton-tls:ro" \
  --entrypoint /bin/sleep localhost/anton-linux-dashboard:local 15 >/dev/null
sleep 4

echo "--- test 6: unexpected program reading the dashboard's private key"
podman exec "$dashboard" cat /run/anton-tls/privkey.pem >/dev/null
sleep 2

echo "--- test 7: dashboard trying to connect out (the container has no network)"
# 192.0.2.1 is an address reserved for examples.
podman exec "$dashboard" curl -s --max-time 2 http://192.0.2.1/ >/dev/null || true
sleep 2

rm -rf "$fake"
