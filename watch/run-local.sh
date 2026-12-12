#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
source "$here/compose-images.sh"
if (( $# > 1 )) || [[ ${1:-} != "" && $1 != --test ]]; then
  echo "Usage: bash run-local.sh [--test]" >&2
  exit 2
fi

for tool in falco docker jq; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed." >&2; exit 1; }
done
falco_bin=$(command -v falco)
rater=$(cargo build --release --locked --manifest-path "$here/Cargo.toml" \
  --bin anton-watch --message-format=json-render-diagnostics |
  jq -er 'select(.reason == "compiler-artifact" and .target.name == "anton-watch" and .executable != null) | .executable')
[[ -x $rater ]] || { echo "Cargo did not build an executable rater." >&2; exit 1; }

scratch=$(mktemp -d)
job=
cleanup() {
  if [[ -n $job ]]; then
    kill -TERM "$job" 2>/dev/null || true
    wait "$job" 2>/dev/null || true
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT

duration=()
run=
report=$here/report.md
log=$here/falco.log
if [[ ${1:-} == --test ]]; then
  run=anton-watch-test-${scratch##*.}
  # Docker repository names must be lowercase.
  run=${run,,}
  export ANTON_SCANNER_REPOSITORY="registry.invalid:5000/$run/scanner"
  export ANTON_DASHBOARD_REPOSITORY="registry.invalid:5000/$run/dashboard"
  duration=(-M 120)
  report=$here/report-test.md
  log=$here/falco-test.log
else
  compose_repositories
fi
render_anton_rules >"$scratch/anton_rules.yaml"

sudo -n true 2>/dev/null || sudo -v
umask 077
if [[ -n ${run:-} ]]; then
  : >"$scratch/alerts.jsonl"
  : >"$log"
  bash "$here/test-alerts.sh" "$run" "$scratch/alerts.jsonl" "$report" "$log" &
  job=$!
fi

capture() {
  if [[ -z ${run:-} ]]; then
    cat
  else
    jq --unbuffered -Rc --arg run "$run-" \
      'fromjson? | select((.output_fields["container.name"] // "") | startswith($run))' |
      tee "$scratch/alerts.jsonl"
  fi
}

if ! sudo "$falco_bin" "${duration[@]}" -U \
  -r /etc/falco/falco_rules.yaml \
  -r "$scratch/anton_rules.yaml" \
  -o 'append_output[]={"match":{"source":"syscall"},"extra_fields":["container.name","container.image.repository"]}' \
  -o rule_matching=all \
  -o json_output=true \
  -o stdout_output.enabled=true \
  -o syslog_output.enabled=false \
  -o file_output.enabled=false \
  -o webserver.enabled=false \
  2>"$log" | capture | "$rater" --report "$report"; then
  echo "Falco stopped with an error:"
  tail -n 15 "$log"
  exit 1
fi

if [[ -n $job ]]; then
  result=0
  wait "$job" || result=$?
  job=
  exit "$result"
fi
