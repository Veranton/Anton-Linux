#!/usr/bin/env bash
# Run Anton Watch on this machine: Falco's engine with Anton's rules, piped into the alert rater.
#   bash run-local.sh          run until Ctrl+C
#   bash run-local.sh --test   run for 45 seconds and set off harmless test alerts
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

command -v falco >/dev/null || { echo "Falco is not installed."; exit 1; }
cargo build --release --locked --quiet --manifest-path "$here/Cargo.toml"

# Falco needs root. Ask for the password before anything starts.
sudo -v

duration=()
if [[ ${1:-} == --test ]]; then
  duration=(-M 60)
  (sleep 12 && bash "$here/test-alerts.sh") &
fi

# Lets Falco look up the names of rootless Podman containers.
systemctl --user start podman.socket 2>/dev/null || true

# These options apply to this run only; the installed Falco service is not changed.
# Falco's own startup messages go to falco.log so only rated alerts are shown.
# File output is off so this run does not add a second copy of each alert to a file
# the installed service writes, such as the one Wazuh reads.
if ! sudo falco "${duration[@]}" -U \
  -r "$here/rules/falco_base_rules.yaml" \
  -r "$here/rules/anton_rules.yaml" \
  -o json_output=true \
  -o stdout_output.enabled=true \
  -o file_output.enabled=false \
  -o syslog_output.enabled=false \
  -o webserver.enabled=false \
  2>"$here/falco.log" \
  | "$here/target/release/anton-watch" --report "$here/report.md"; then
  echo "Falco stopped with an error:"
  tail -n 15 "$here/falco.log"
  exit 1
fi
wait
echo "=== DONE ==="
