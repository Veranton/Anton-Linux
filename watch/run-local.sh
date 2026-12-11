#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
job=

stop_jobs() {
  [[ -n $job ]] || return 0
  kill -- "-$job" 2>/dev/null || true
  wait "$job" 2>/dev/null || true
}
trap stop_jobs EXIT

command -v falco >/dev/null || { echo "Falco is not installed."; exit 1; }
cargo build --release --locked --quiet --manifest-path "$here/Cargo.toml"

sudo -v

duration=()
if [[ ${1:-} == --test ]]; then
  duration=(-M 120)
  set -m
  (sleep 12 && exec bash "$here/test-alerts.sh") &
  job=$!
  set +m
fi

if ! sudo falco "${duration[@]}" -U \
  -r /etc/falco/falco_rules.yaml \
  -r "$here/rules/anton_rules.yaml" \
  -o rule_matching=all \
  -o json_output=true \
  -o stdout_output.enabled=true \
  -o syslog_output.enabled=false \
  -o file_output.enabled=false \
  -o webserver.enabled=false \
  2>"$here/falco.log" \
  | "$here/target/release/anton-watch" --report "$here/report.md"; then
  echo "Falco stopped with an error:"
  tail -n 15 "$here/falco.log"
  exit 1
fi

if [[ -n $job ]]; then
  wait "$job"
fi
echo "=== DONE ==="
