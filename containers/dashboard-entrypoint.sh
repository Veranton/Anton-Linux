#!/bin/sh
set -eu

origin=${ANTON_DASHBOARD_ORIGIN:?Set ANTON_DASHBOARD_ORIGIN to the public HTTPS origin}
if ! printf '%s\n' "$origin" | grep -Exq 'https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?' ||
   [ "$(printf '%s' "$origin" | wc -l)" -ne 0 ]; then
    echo 'ANTON_DASHBOARD_ORIGIN must be https://hostname[:port] without a path' >&2
    exit 1
fi

for file in fullchain.pem privkey.pem htpasswd; do
    if [ ! -f "/run/anton-tls/$file" ] || [ ! -r "/run/anton-tls/$file" ] || [ ! -s "/run/anton-tls/$file" ]; then
        echo "Missing, empty, or unreadable dashboard credential: $file" >&2
        exit 1
    fi
done

ANTON_DASHBOARD_AUTHORITY=${origin#https://}
export ANTON_DASHBOARD_AUTHORITY
envsubst '${ANTON_DASHBOARD_ORIGIN} ${ANTON_DASHBOARD_AUTHORITY}' \
    < /etc/anton/dashboard.conf.template > /tmp/anton-nginx.conf
exec nginx -c /tmp/anton-nginx.conf -g 'daemon off;'
