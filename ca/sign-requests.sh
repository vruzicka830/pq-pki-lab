#!/usr/bin/env bash
# Runs in issuing-ca. Answers each NAME.csr with NAME.crt or NAME.rejected.
set -euo pipefail
PROFILE=${1:?usage: sign-requests.sh PROFILE}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ISSUING_MD
[ -f "$CA_DIR/issuing.crt" ] || exit 0
dir=/pki/requests/$PROFILE
[ -d "$dir" ] || exit 0

exec 9>"$CA_DIR/.lock"
flock 9
shopt -s nullglob
for csr in "$dir"/*.csr; do
  name=${csr%.csr}
  [ -e "$name.crt" ] || [ -e "$name.rejected" ] && continue
  if ! openssl req -in "$csr" -noout -verify >/dev/null 2>&1; then
    echo "the CSR's signature doesn't verify" > "$name.rejected"
  elif [ "$(openssl req -in "$csr" -noout -subject -nameopt multiline | awk -F' = ' '/commonName/ {print $2}')" != "$LEAF_CN" ]; then
    echo "the CSR's common name isn't $LEAF_CN" > "$name.rejected"
  elif openssl ca -batch -config /lab/ca/issuing.cnf -extensions v3_leaf -notext \
         -in "$csr" -out "$name.crt.tmp" 2>/dev/null; then
    mv -f "$name.crt.tmp" "$name.crt"
    log "signed $(basename "$csr"): $(openssl x509 -in "$name.crt" -noout -serial)"
  else
    echo "openssl ca failed" > "$name.rejected"
  fi
  [ -e "$name.rejected" ] && log "rejected $(basename "$csr"): $(cat "$name.rejected")"
  host_own "$dir"
done
