#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
source "$here/compose-images.sh"

if (( $# == 0 )); then
  exec bash "$here/run-local.sh" --test
fi

run=$1
stream=$2
report=$3
log=$4
base=alpine:3
scanner_image=${ANTON_SCANNER_REPOSITORY:?}:fixture
dashboard_image=${ANTON_DASHBOARD_REPOSITORY:?}:fixture
scanner=$run-scanner
dashboard=$run-dashboard
quiet_scanner=$run-quiet-scanner
quiet_dashboard=$run-quiet-dashboard
source=$run-source
containers=("$source" "$scanner" "$dashboard" "$quiet_scanner" "$quiet_dashboard")
images=()
fake=
failures=0

cleanup() {
  trap - EXIT INT TERM
  local image
  docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
  for image in "${images[@]}"; do
    docker rmi "$image" >/dev/null 2>&1 || true
  done
  if [[ -n $fake ]]; then
    rm -rf "$fake"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stop() {
  echo "Cannot run the test: $1"
  exit 1
}

for tool in docker jq script; do
  command -v "$tool" >/dev/null || stop "$tool is not installed."
done
docker info >/dev/null 2>&1 || stop "Docker is not reachable by this user."
compose=$(compose_config)
health_command() {
  jq -er --arg service "$1" '.services[$service].healthcheck.test[1] | gsub("\\$\\$"; "$")' <<<"$compose"
}
scanner_health=$(health_command scanner)
dashboard_health=$(health_command dashboard)

if ! docker image inspect "$base" >/dev/null 2>&1; then
  docker pull --quiet "$base" >/dev/null
fi
docker create --name "$source" "$base" true >/dev/null
for image in "$scanner_image" "$dashboard_image"; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    stop "fixture image $image already exists."
  fi
  docker commit "$source" "$image" >/dev/null
  images+=("$image")
done

for attempt in {1..20}; do
  if grep -q "Opening 'syscall' source" "$log"; then break; fi
  sleep 1
done
grep -q "Opening 'syscall' source" "$log" || stop "Falco did not open the syscall source."

start() {
  docker run -d --pull=never --network=none --name "$@" sleep 600 >/dev/null
}
start "$scanner" "$scanner_image"
fake=$(mktemp -d)
echo "not a real key" >"$fake/privkey.pem"
chmod 755 "$fake"
chmod 644 "$fake/privkey.pem"
start "$dashboard" -v "$fake:/run/anton-tls:ro" "$dashboard_image"
start "$quiet_scanner" --health-cmd "$scanner_health" --health-interval 2s "$scanner_image"
start "$quiet_dashboard" --health-cmd "$dashboard_health" --health-interval 2s "$dashboard_image"
sleep 6

inside() {
  docker exec "$scanner" "$@" >/dev/null 2>&1 || true
}

inside /bin/sh -c 'id; : anton-test-shell'
inside /bin/echo anton-test-program
inside nc 127.0.0.1 4001
inside timeout 2 nc -l -p 4002
inside /bin/sh -c ': > /usr/local/bin/anton-test-open'
inside /bin/sh -c 'mkdir -p /var/lib/anton; : > /var/lib/anton/test-open'
inside /bin/true stratum+tcp://example.invalid:3333
inside /bin/sh -c 'mkdir -p /etc/falco; : > /etc/falco/anton-test-open'

inside /bin/sh -c ': > /tmp/a; mv /tmp/a /usr/local/bin/anton-test-renamed'
inside rm /usr/local/bin/anton-test-renamed
inside /bin/sh -c ': > /tmp/b; mv /tmp/b /var/lib/anton/test-renamed'
inside rm /var/lib/anton/test-renamed
inside /bin/sh -c ': > /tmp/c; mv /tmp/c /etc/falco/anton-test-renamed'
inside rm /etc/falco/anton-test-renamed

inside /bin/sh -c 'cp /bin/busybox /tmp/true; /tmp/true stratum+tcp://example.invalid:4444'

docker exec "$dashboard" /bin/sh -c 'id # /etc/anton/dashboard-entrypoint.sh' >/dev/null 2>&1 || true
script -qec "docker exec -it $scanner /bin/sh -c ': anton-test-tty'" /dev/null >/dev/null 2>&1 || true
docker exec "$dashboard" cat /run/anton-tls/privkey.pem >/dev/null 2>&1 || true
docker exec "$dashboard" timeout 3 nc 192.0.2.1 4005 >/dev/null 2>&1 || true
docker exec -d "$dashboard" timeout 5 nc -l -p 8443 -s 127.0.0.1
sleep 1
docker exec "$dashboard" nc -z -w 1 127.0.0.1 8443 >/dev/null 2>&1 || true
docker exec "$quiet_dashboard" /bin/sh /etc/anton/dashboard-entrypoint.sh >/dev/null 2>&1 || true
for quiet in "$quiet_scanner" "$quiet_dashboard"; do
  docker exec "$quiet" /bin/sh -c ': anton-test-control' >/dev/null 2>&1 || true
done
sleep 6

alerts() {
  cat "$stream"
}

count() {
  alerts | jq -c --arg rule "$1" --arg container "$2" --arg events "$3" --arg text "$4" '
    select(.rule == $rule
      and .output_fields["container.name"] == $container
      and (.output_fields["evt.type"] | test("^(" + $events + ")$"))
      and any(.output_fields[]; tostring | contains($text)))' | wc -l
}

expect() {
  local label=$1 attempt
  shift
  for attempt in {1..2}; do
    if (($(count "$@") > 0)); then
      echo "PASS  $label"
      return
    fi
    sleep 1
  done
  echo "FAIL  $label"
  failures=$((failures + 1))
}

shell="Anton - Shell in Anton container"
program="Anton - Unexpected program in scanner"
network="Anton - Network connection from scanner"
files="Anton - Program file modified"
history="Anton - Scan history modified by another program"
miner="Anton - Crypto miner started"
config="Anton - Monitoring config changed"
secret="Anton - Dashboard secret read by another program"
dashboard_program="Anton - Unexpected program in dashboard"
dashboard_network="Anton - Network connection from dashboard"
open="open|openat|openat2"
exec="execve|execveat"
rename="rename|renameat|renameat2"
unlink="unlink|unlinkat"

echo "Each Anton rule:"
expect "$shell" "$shell" "$scanner" "$exec" anton-test-shell
expect "$program" "$program" "$scanner" "$exec" anton-test-program
expect "$network" "$network" "$scanner" "connect" 4001
expect "$files" "$files" "$scanner" "$open" /usr/local/bin/anton-test-open
expect "$history" "$history" "$scanner" "$open" /var/lib/anton/test-open
expect "$miner" "$miner" "$scanner" "$exec" example.invalid:3333
expect "$config" "$config" "$scanner" "$open" /etc/falco/anton-test-open

echo "Extra coverage:"
expect "network: bind or listen" "$network" "$scanner" "bind|listen" 4002
expect "program file: rename" "$files" "$scanner" "$rename" anton-test-renamed
expect "program file: unlink" "$files" "$scanner" "$unlink" anton-test-renamed
expect "scan history: rename" "$history" "$scanner" "$rename" test-renamed
expect "scan history: unlink" "$history" "$scanner" "$unlink" test-renamed
expect "Falco config: rename" "$config" "$scanner" "$rename" anton-test-renamed
expect "Falco config: unlink" "$config" "$scanner" "$unlink" anton-test-renamed
expect "all matching rules fire: miner" "$miner" "$scanner" "$exec" example.invalid:4444
expect "all matching rules fire: upstream drop-and-execute" \
  "Drop and execute new binary in container" "$scanner" "$exec" example.invalid:4444
expect "$secret" "$secret" "$dashboard" "$open" /run/anton-tls/privkey.pem
expect "$dashboard_program" "$dashboard_program" "$dashboard" "$exec" privkey.pem
expect "$dashboard_network" "$dashboard_network" "$dashboard" "connect" 192.0.2.1
expect "dashboard loopback listener" "$dashboard_network" "$dashboard" "bind|listen" 127.0.0.1:8443
expect "dashboard loopback client outside the health check" "$dashboard_network" "$dashboard" "connect" '->127.0.0.1:8443'
expect "shell with a terminal" "$shell" "$scanner" "$exec" anton-test-tty
expect "shell that only mentions the entrypoint" "$shell" "$dashboard" "$exec" dashboard-entrypoint.sh

for quiet in "$quiet_scanner" "$quiet_dashboard"; do
  checks=$(docker inspect --format '{{len .State.Health.Log}}' "$quiet")
  control=$(count "$shell" "$quiet" "$exec" anton-test-control)
  noise=$(alerts | jq -r --arg container "$quiet" --arg shell "$shell" '
    select(.output_fields["container.name"] == $container and .rule == $shell)
    | .output_fields["proc.cmdline"]
    | select(contains("anton-test-control") | not)')
  if ((checks > 0 && control > 0)) && [[ -z $noise ]]; then
    echo "PASS  expected shells stay quiet: ${quiet#"$run"-}"
  else
    echo "FAIL  expected shells stay quiet: ${quiet#"$run"-} ($checks health checks, $control control alerts)"
    printf '%s\n' "$noise"
    failures=$((failures + 1))
  fi
done

runtime=$(alerts | jq -r --arg a "$program" --arg b "$dashboard_program" '
  select(.rule == $a or .rule == $b)
  | .output_fields["proc.exepath"]
  | select(. != "/bin/busybox" and . != "/tmp/true")' | sort -u)
silent=0
for rule in "$program" "$dashboard_program"; do
  if (($(alerts | jq -c --arg rule "$rule" 'select(.rule == $rule)' | wc -l) == 0)); then
    echo "FAIL  no alerts from the container runtime: $rule never fired"
    silent=1
  fi
done
if ((silent)); then
  failures=$((failures + 1))
elif [[ -z $runtime ]]; then
  echo "PASS  no alerts from the container runtime"
else
  echo "FAIL  unexpected program alerts for:"
  printf '%s\n' "$runtime"
  failures=$((failures + 1))
fi

if awk -F ' [|] ' \
  -v program="$program" -v scanner_repo="$ANTON_SCANNER_REPOSITORY" \
  -v secret="$secret" -v dashboard_repo="$ANTON_DASHBOARD_REPOSITORY" '
    /^## / { high = ($0 ~ /^## HIGH /) }
    high && $2 == program && $3 == "`" scanner_repo "`" && $5 ~ /anton-test-program/ { scanner_seen = 1 }
    high && $2 == secret && $3 == "`" dashboard_repo "`" && $4 == "`/run/anton-tls/privkey.pem`" { secret_seen = 1 }
    END { exit !(scanner_seen && secret_seen) }
  ' "$report"; then
  echo "PASS  foreground report contains promoted scanner and dashboard credential alerts"
else
  echo "FAIL  foreground report is missing the promoted scanner or dashboard credential alert"
  failures=$((failures + 1))
fi

echo
echo "$failures failed"
((failures == 0))
