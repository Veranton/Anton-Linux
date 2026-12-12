# Shared by the installer, foreground launcher, and test fixtures.

compose_config() {
  # Image and health-check resolution does not need dashboard credentials.
  ANTON_DASHBOARD_ORIGIN=https://anton.invalid ANTON_DASHBOARD_CREDENTIALS=/nonexistent \
    docker compose --project-directory "$here/.." -f "$here/../compose.yaml" config --format json
}

image_repository() {
  local ref=${1%%@*}
  if [[ ${ref##*/} == *:* ]]; then
    ref=${ref%:*}
  fi
  # Keep registry ports and IPv6 literals. Reject characters unsafe in the rule template.
  if [[ ! $ref =~ ^[][a-z0-9._:/-]+$ ]]; then
    echo "Invalid image repository: $ref" >&2
    return 1
  fi
  printf '%s\n' "$ref"
}

compose_repositories() {
  local config scanner dashboard
  config=$(compose_config) || return
  scanner=$(jq -er '.services.scanner.image' <<<"$config") || return
  dashboard=$(jq -er '.services.dashboard.image' <<<"$config") || return
  ANTON_SCANNER_REPOSITORY=$(image_repository "$scanner") || return
  ANTON_DASHBOARD_REPOSITORY=$(image_repository "$dashboard") || return
  export ANTON_SCANNER_REPOSITORY ANTON_DASHBOARD_REPOSITORY
}

render_anton_rules() {
  sed -e "s|^  items: \[\"anton-linux-scanner\"\]$|  items: [\"$ANTON_SCANNER_REPOSITORY\"]|" \
    -e "s|^  items: \[\"anton-linux-dashboard\"\]$|  items: [\"$ANTON_DASHBOARD_REPOSITORY\"]|" \
    "$here/rules/anton_rules.yaml"
}
