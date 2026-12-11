#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
service=falco-modern-bpf.service
base=alpine:3
scanner_image=anton-linux-scanner:local
dashboard_image=anton-linux-dashboard:local
run=anton-watch-test-$$
scanner=$run-scanner
dashboard=$run-dashboard
quiet_scanner=$run-quiet-scanner
quiet_dashboard=$run-quiet-dashboard
source=$run-source
containers=("$source" "$scanner" "$dashboard" "$quiet_scanner" "$quiet_dashboard")
built=()
tagged=()
backed_up=()
pulled=false
fake=
failures=0

cleanup() {
  trap - EXIT INT TERM
  local job image
  for job in $(jobs -pr); do kill "$job" 2>/dev/null || true; done
  docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
  for image in "${tagged[@]}"; do
    docker rmi "$image" >/dev/null 2>&1 || true
  done
  for image in "${backed_up[@]}"; do
    docker tag "${image%:*}:watch-backup-$$" "$image" &&
      docker rmi "${image%:*}:watch-backup-$$" >/dev/null
  done
  for image in "${built[@]}"; do
    docker rmi "$image" >/dev/null 2>&1 || true
  done
  if [[ -n $fake ]]; then
    rm -rf "$fake"
  fi
  if [[ $pulled == true ]]; then
    docker rmi "$base" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stop() {
  echo "Cannot run the test: $1"
  exit 1
}

for tool in docker jq journalctl script; do
  command -v "$tool" >/dev/null || stop "$tool is not installed."
done
docker info >/dev/null 2>&1 || stop "Docker is not reachable by this user."
systemctl is-active --quiet "$service" || stop "$service is not running."
cmp -s "$here/rules/anton_rules.yaml" /etc/falco/rules.d/anton_rules.yaml ||
  stop "the installed rules differ from this checkout. Run: sudo bash $here/install-falco-rules.sh"
cmp -s "$here/falco/anton-watch.yaml" /etc/falco/config.d/anton-watch.yaml ||
  stop "the installed config differs from this checkout. Run: sudo bash $here/install-falco-rules.sh"

compose=$(ANTON_DASHBOARD_ORIGIN=https://anton.invalid ANTON_DASHBOARD_CREDENTIALS=/nonexistent \
  docker compose --project-directory "$here/.." -f "$here/../compose.yaml" config --format json)
health_command() {
  jq -er --arg service "$1" '.services[$service].healthcheck.test[1] | gsub("\\$\\$"; "$")' <<<"$compose"
}
scanner_health=$(health_command scanner)
dashboard_health=$(health_command dashboard)

if ! docker image inspect "$base" >/dev/null 2>&1; then
  docker pull --quiet "$base" >/dev/null
  pulled=true
fi
docker create --name "$source" "$base" true >/dev/null
for image in "$scanner_image" "$dashboard_image"; do
  if docker image inspect "$image" >/dev/null 2>&1; then
    docker tag "$image" "${image%:*}:watch-backup-$$"
    backed_up+=("$image")
  else
    tagged+=("$image")
  fi
  built+=("$(docker commit "$source" "$image")")
done

cursor=$(journalctl -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
[[ -n $cursor ]] || stop "cannot read the journal."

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
docker exec "$quiet_dashboard" /bin/sh /etc/anton/dashboard-entrypoint.sh >/dev/null 2>&1 || true
for quiet in "$quiet_scanner" "$quiet_dashboard"; do
  docker exec "$quiet" /bin/sh -c ': anton-test-control' >/dev/null 2>&1 || true
done
sleep 6

alerts() {
  journalctl -u "$service" --after-cursor="$cursor" -o cat --no-pager |
    jq -Rc --arg run "$run" 'fromjson? | select((.output_fields["container.name"] // "") | startswith($run))'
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
  for attempt in {1..10}; do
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

echo
echo "$failures failed"
((failures == 0))
