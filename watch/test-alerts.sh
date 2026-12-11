#!/usr/bin/env bash
# Harmless actions that should each set off a rule. Run while Anton Watch is running.
set -u

echo "--- test 1: shell opened inside a running Anton scanner container"
# The container removes itself when its 10 second sleep ends.
podman run -d --rm --name anton-linux-scanner-watch-test --network=none \
  --entrypoint /bin/sleep localhost/anton-linux-scanner:local 10 >/dev/null
# Falco needs a moment to learn a new container's name from Podman.
sleep 4
podman exec anton-linux-scanner-watch-test /bin/sh -c 'id' >/dev/null
sleep 2

echo "--- test 2: program launched from /dev/shm"
cp /bin/true /dev/shm/anton-watch-test && /dev/shm/anton-watch-test
rm -f /dev/shm/anton-watch-test
sleep 2

echo "--- test 3: command that looks like a crypto miner (it does nothing)"
/bin/true stratum+tcp://example.invalid:3333
sleep 2

echo "--- test 4: searching for private keys (in an empty file)"
grep -r "BEGIN RSA PRIVATE" /dev/null || true
