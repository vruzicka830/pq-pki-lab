#!/usr/bin/env bash
# Reloads nginx when a certificate or key changes
set -uo pipefail
CONF=/lab/nginx/nginx.conf

sum() { cat /pki/*/fullchain.pem /keys/*/server.key 2>/dev/null | sha256sum; }

loaded=$(sum)
while true; do
  sleep 2
  now=$(sum)
  [ "$now" = "$loaded" ] && continue
  if nginx -t -q -c "$CONF" 2>/dev/null; then
    nginx -s reload -c "$CONF" && loaded=$now && echo "[reload-loop.sh] certificates changed, nginx reloaded" >&2
  fi
done
