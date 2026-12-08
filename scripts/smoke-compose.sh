#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

scratch=$(mktemp -d "${TMPDIR:-/tmp}/anton-compose.XXXXXXXX")
export COMPOSE_PROJECT_NAME="anton-smoke-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
export ANTON_DASHBOARD_CREDENTIALS="$scratch/credentials"
export ANTON_SCAN_DIR="$scratch/fixtures"
export ANTON_BIND_ADDRESS=127.0.0.1
export ANTON_HTTPS_PORT=${ANTON_SMOKE_PORT:-18443}
export ANTON_DASHBOARD_ORIGIN="https://127.0.0.1:$ANTON_HTTPS_PORT"
export ANTON_SMOKE_USER=anton-smoke
export ANTON_SMOKE_PASSWORD="$(openssl rand -hex 16)"
compose=(docker compose --env-file /dev/null)

cleanup() {
    result=$?
    if [ "$result" -ne 0 ]; then
        "${compose[@]}" logs --tail 100 || true
    fi
    "${compose[@]}" down --volumes --remove-orphans || true
    rm -rf -- "$scratch"
}
trap cleanup EXIT

mkdir -m 0755 "$ANTON_DASHBOARD_CREDENTIALS" "$ANTON_SCAN_DIR"
cp bench/fixtures/*.txt "$ANTON_SCAN_DIR/"
printf 'PK\003\004inert archive header\n' > "$ANTON_SCAN_DIR/partial.zip"
chmod 0644 "$ANTON_SCAN_DIR/"*
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj /CN=127.0.0.1 \
    -addext subjectAltName=IP:127.0.0.1 -keyout "$ANTON_DASHBOARD_CREDENTIALS/privkey.pem" \
    -out "$ANTON_DASHBOARD_CREDENTIALS/fullchain.pem" >/dev/null 2>&1
printf '%s\n' "$ANTON_SMOKE_PASSWORD" | htpasswd -ciB "$ANTON_DASHBOARD_CREDENTIALS/htpasswd" "$ANTON_SMOKE_USER"
# The enclosing temporary directory is private on the host.
chmod 0644 "$ANTON_DASHBOARD_CREDENTIALS/"*

"${compose[@]}" up --wait --wait-timeout 60 "$@"
scanner=$("${compose[@]}" ps -q scanner)
dashboard=$("${compose[@]}" ps -q dashboard)
docker inspect "$scanner" | jq -e '.[0] | .HostConfig.NetworkMode == "none"
    and .HostConfig.ReadonlyRootfs
    and (.NetworkSettings.Ports | length == 0)
    and any(.Mounts[]; .Destination == "/scan" and .RW == false)' >/dev/null
docker inspect "$dashboard" | jq -e '.[0] | .HostConfig.ReadonlyRootfs
    and any(.Mounts[]; .Destination == "/run/anton" and .RW == false)
    and all(.Mounts[]; .Destination != "/var/lib/anton" and .Destination != "/scan")' >/dev/null
if [ -n "${ANTON_EXPECT_ARCH:-}" ]; then
    for container in "$scanner" "$dashboard"; do
        image=$(docker inspect --format '{{.Image}}' "$container")
        [ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$ANTON_EXPECT_ARCH" ]
    done
fi

client=(curl -sS --max-time 15 --cacert "$ANTON_DASHBOARD_CREDENTIALS/fullchain.pem")
credentials="$ANTON_SMOKE_USER:$ANTON_SMOKE_PASSWORD"
auth=("${client[@]}" -u "$credentials")
origin_header="Origin: $ANTON_DASHBOARD_ORIGIN"
status_url="$ANTON_DASHBOARD_ORIGIN/api/status"
"${client[@]}" --retry 10 --retry-delay 1 --retry-connrefused -o /dev/null "$status_url"
[ "$("${client[@]}" -o /dev/null -w '%{http_code}' "$status_url")" = 401 ]
[ "$("${client[@]}" -o /dev/null -w '%{http_code}' "$ANTON_DASHBOARD_ORIGIN/")" = 401 ]
[ "$("${auth[@]}" -H 'Host: other.example' -o /dev/null -w '%{http_code}' "$status_url")" = 421 ]
"${auth[@]}" -f "$status_url" | jq -e '.mode == "report_only" and .root_status == "ready"' >/dev/null

scan_url="$ANTON_DASHBOARD_ORIGIN/api/scan/file"
for origin in '' 'https://other.example'; do
    [ "$("${auth[@]}" -X POST -H "Origin: $origin" -o /dev/null -w '%{http_code}' "$scan_url")" = 403 ]
done
[ "$("${auth[@]}" -X DELETE -H "$origin_header" -o /dev/null -w '%{http_code}' "$ANTON_DASHBOARD_ORIGIN/api/scans")" = 404 ]

job_id=$("${auth[@]}" -f -X POST -H "$origin_header" "$ANTON_DASHBOARD_ORIGIN/api/scan/full" | jq -er .job_id)
job_url="$ANTON_DASHBOARD_ORIGIN/api/scan/jobs/$job_id"
for attempt in {1..30}; do
    progress=$("${auth[@]}" -f "$job_url")
    if jq -e '.progress.state != "running"' >/dev/null <<< "$progress"; then
        break
    fi
    sleep 0.2
done
jq -e '.progress.state == "partial" and .progress.matches >= 1 and .progress.incomplete >= 1' >/dev/null <<< "$progress"
[ "$("${auth[@]}" -X DELETE -H 'Origin: https://other.example' -o /dev/null -w '%{http_code}' "$job_url")" = 403 ]
"${auth[@]}" -f -X DELETE -H "$origin_header" "$job_url" | jq -e --arg id "$job_id" '.job_id == $id' >/dev/null

finding=$("${compose[@]}" exec -T scanner anton scan diagnostic.txt)
scan_id=$(jq -er 'select(.verdict == "match" and .complete) | .scan_id' <<< "$finding")
"${auth[@]}" -f -H "$origin_header" -H 'Content-Type: application/json' \
    -d '{"path":"diagnostic.txt"}' "$scan_url" | jq -e '.verdict == "match" and .complete' >/dev/null

if [ "${ANTON_SMOKE_BROWSER:-0}" = 1 ]; then
    npm --prefix web run test:ui
fi

"${compose[@]}" stop scanner
[ "$(docker inspect --format '{{.State.ExitCode}}' "$scanner")" = 0 ]
"${compose[@]}" exec -T dashboard test ! -S /run/anton/anton.sock
"${compose[@]}" up --wait --wait-timeout 60 --force-recreate --no-build scanner
"${auth[@]}" -f "$ANTON_DASHBOARD_ORIGIN/api/scans" | jq -e --argjson id "$scan_id" \
    'any(.scans[]; .id == $id and .verdict == "match")' >/dev/null
echo "Anton Linux Compose smoke checks passed."
