#!/usr/bin/env bash
# issuing-ca service: signs pending CSRs and refreshes CRLs that are about to expire
set -uo pipefail
SIGN_INTERVAL=${SIGN_INTERVAL:-2}
CRL_REFRESH=${CRL_REFRESH:-86400}
PROFILE=
source /lab/ca/lib.sh
log "signing requests every ${SIGN_INTERVAL}s"

while true; do
  for p in $PROFILES; do
    [ -f "/ca/$p/issuing.crt" ] || continue
    /lab/ca/sign-requests.sh "$p" || log "sign-requests.sh $p failed"
    crl=/pki/$p/issuing.crl
    if [ ! -f "$crl" ] || ! openssl crl -in "$crl" -noout -nextupdate >/dev/null 2>&1 \
       || [ $(( $(date -d "$(openssl crl -in "$crl" -noout -nextupdate | cut -d= -f2)" +%s) - $(date +%s) )) -lt "$CRL_REFRESH" ]; then
      /lab/ca/gen-crl.sh "$p" || log "gen-crl.sh $p failed"
    fi
  done
  sleep "$SIGN_INTERVAL"
done
