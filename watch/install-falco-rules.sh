#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
source "$here/compose-images.sh"
etc=${FALCO_DIR:-/etc/falco}
upstream=$etc/falco_rules.yaml
config=$etc/config.d/anton-watch.yaml
rules=$etc/rules.d/anton_rules.yaml

for tool in falco docker jq; do
  command -v "$tool" >/dev/null || { echo "$tool is not installed." >&2; exit 1; }
done

if [[ ! -w $etc/config.d || ! -w $etc/rules.d ]]; then
  echo "Installing into $etc needs root. Run:"
  echo "  sudo bash $here/install-falco-rules.sh"
  exit 1
fi

compose_repositories

backup=$(mktemp -d)
changed=false

finish() {
  if [[ $changed == true ]]; then
    echo "Install failed. Restoring the previous files."
    if [[ -f $backup/config ]]; then cp -p "$backup/config" "$config"; else rm -f "$config"; fi
    if [[ -f $backup/rules ]]; then cp -p "$backup/rules" "$rules"; else rm -f "$rules"; fi
  fi
  rm -rf "$backup"
}
trap finish EXIT

render_anton_rules >"$backup/rendered.yaml"
falco -V "$upstream" -V "$backup/rendered.yaml"
[[ -f $config ]] && cp -p "$config" "$backup/config"
[[ -f $rules ]] && cp -p "$rules" "$backup/rules"
changed=true
install -m 0644 "$here/falco/anton-watch.yaml" "$config"
install -m 0644 "$backup/rendered.yaml" "$rules"
falco -V "$upstream" -V "$rules"
changed=false

echo
echo "Installed $config and $rules. Now run:"
echo "  sudo systemctl restart falco-modern-bpf.service"
