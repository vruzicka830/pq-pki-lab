#!/usr/bin/env bash
# Runs in issuing-ca. Run gen-crl.sh afterward to publish the revocation.
set -euo pipefail
PROFILE=${1:?usage: revoke.sh PROFILE SERIAL [REASON]}
SERIAL=${2:?usage: revoke.sh PROFILE SERIAL [REASON]}
REASON=${3:-superseded}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ISSUING_MD
SERIAL=${SERIAL#serial=}
SERIAL=${SERIAL^^}
cert=$CA_DIR/newcerts/$SERIAL.pem
[ -f "$cert" ] || cert=$CA_DIR/newcerts/0$SERIAL.pem
[ -f "$cert" ] || die "the issuing CA has no certificate with serial $SERIAL"

exec 9>"$CA_DIR/.lock"
flock 9
openssl ca -config /lab/ca/issuing.cnf -revoke "$cert" -crl_reason "$REASON" 2>&1 | grep -v '^Using configuration' >&2
log "revoked serial $SERIAL ($REASON); run gen-crl.sh $PROFILE to publish the revocation"
