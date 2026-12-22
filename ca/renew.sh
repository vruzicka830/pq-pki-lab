#!/usr/bin/env bash
# Runs in nginx. Renews when the certificate has less than RENEW_BEFORE seconds left.
set -euo pipefail
PROFILE=${1:?usage: renew.sh PROFILE [--force]}
FORCE=${2:-}
source /lab/ca/lib.sh
RENEW_BEFORE=${RENEW_BEFORE:-172800}

keys=/keys/$PROFILE
cert=/pki/$PROFILE/server.crt
mkdir -p "$keys"
exec 9>"$keys/.lock"
flock -w 120 9 || die "another issue.sh or renew.sh is still running"

if [ "$FORCE" = --force ]; then
  log "renewing because of --force"
elif [ ! -f "$cert" ] || [ ! -f "$keys/server.key" ]; then
  log "no certificate yet"
elif ! openssl x509 -in "$cert" -noout -checkend "$RENEW_BEFORE" >/dev/null; then
  log "renewing: the certificate expires within ${RENEW_BEFORE}s ($(openssl x509 -in "$cert" -noout -enddate))"
else
  exit 0
fi
SUBSCRIBER_LOCK_HELD=1 /lab/ca/issue.sh "$PROFILE"
