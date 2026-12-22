#!/usr/bin/env bash
# Runs in root-ca
set -euo pipefail
PROFILE=${1:?usage: sign-issuing.sh PROFILE}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ROOT_MD
csr=/transfer/$PROFILE/issuing.csr
crt=/transfer/$PROFILE/issuing.crt

[ -f "$CA_DIR/root.crt" ] || die "no root CA yet: run init-root.sh $PROFILE"
if [ -f "$crt" ] && openssl verify -CAfile "$CA_DIR/root.crt" "$crt" >/dev/null 2>&1; then
  log "issuing CA certificate already signed"
  exit 0
fi
if [ ! -f "$csr" ]; then
  log "no CSR in /transfer/$PROFILE, so there is nothing to sign"
  exit 0
fi

# The CSR's own signature proves the requester holds the private key.
openssl req -in "$csr" -noout -verify >/dev/null 2>&1 || die "the CSR's signature doesn't verify"
log "signing the issuing CA certificate (5 years, pathlen:0)"
openssl ca -batch -config /lab/ca/root.cnf -extensions v3_issuing -notext \
  -in "$csr" -out "$crt.tmp" 2>/dev/null
mv -f "$crt.tmp" "$crt"
host_own "$crt"
