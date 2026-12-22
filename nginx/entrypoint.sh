#!/usr/bin/env bash
# nginx won't start without its certificates, so wait for make pki to create them
set -euo pipefail
CONF=/lab/nginx/nginx.conf
PROFILE=
source /lab/ca/lib.sh

/lab/ca/renew-loop.sh &

ready() {
  for p in $PROFILES; do
    [ -f "/pki/$p/fullchain.pem" ] && [ -f "/keys/$p/server.key" ] || return 1
  done
}
until ready; do
  [ -n "${waited:-}" ] || { log "waiting for a certificate for every profile (run make pki)"; waited=1; }
  sleep 1
done

/lab/nginx/reload-loop.sh &
log "starting nginx"
exec nginx -c "$CONF" -g 'daemon off;'
