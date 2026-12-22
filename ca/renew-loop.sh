#!/usr/bin/env bash
set -uo pipefail
RENEW_INTERVAL=${RENEW_INTERVAL:-60}
PROFILE=
source /lab/ca/lib.sh
log "checking certificates every ${RENEW_INTERVAL}s"

while true; do
  for p in $PROFILES; do
    [ -f "/pki/$p/issuing.crt" ] || continue
    /lab/ca/renew.sh "$p" || log "renew.sh $p failed"
  done
  sleep "$RENEW_INTERVAL"
done
