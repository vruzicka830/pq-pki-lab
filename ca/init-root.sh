#!/usr/bin/env bash
# Runs in root-ca
set -euo pipefail
PROFILE=${1:?usage: init-root.sh PROFILE}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ROOT_MD
init_ca_db "$CA_DIR"

if [ -f "$CA_DIR/root.crt" ]; then
  log "root CA already exists"
else
  log "creating the root key ($ROOT_ALG) and a self-signed certificate valid for 20 years"
  genkey "$ROOT_ALG" "$CA_DIR/private/root.key"
  # shellcheck disable=SC2046
  openssl req -new -x509 -config /lab/ca/root.cnf -extensions v3_root \
    -key "$CA_DIR/private/root.key" $(md_flag "$ROOT_MD") -days 7305 \
    -subj "/O=$ORG/CN=Root CA $PROFILE" -out "$CA_DIR/root.crt"
fi

if [ ! -f "$CA_DIR/root.crl" ]; then
  log "signing the root CRL"
  openssl ca -batch -config /lab/ca/root.cnf -gencrl -out "$CA_DIR/root.crl" 2>/dev/null
fi

mkdir -p "/transfer/$PROFILE"
publish "$CA_DIR/root.crt" "/transfer/$PROFILE/root.crt"
publish "$CA_DIR/root.crl" "/transfer/$PROFILE/root.crl"
host_own "/transfer/$PROFILE"
