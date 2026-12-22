#!/usr/bin/env bash
# Runs in issuing-ca. RFC 5280 wants DER at the distribution point, so publish both forms.
set -euo pipefail
PROFILE=${1:?usage: gen-crl.sh PROFILE}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ISSUING_MD
[ -f "$CA_DIR/issuing.crt" ] || die "no issuing CA yet"
out=/pki/$PROFILE
mkdir -p "$out"

exec 9>"$CA_DIR/.lock"
flock 9
openssl ca -batch -config /lab/ca/issuing.cnf -gencrl -out "$CA_DIR/crl.pem" 2>/dev/null
publish "$CA_DIR/crl.pem" "$out/issuing.crl"
openssl crl -in "$CA_DIR/crl.pem" -outform DER -out "$out/issuing.crl.der.tmp"
mv -f "$out/issuing.crl.der.tmp" "$out/issuing.crl.der"
host_own "$out/issuing.crl" "$out/issuing.crl.der"
n=$(openssl crl -in "$CA_DIR/crl.pem" -noout -text | grep -c 'Serial Number:' || true)
[ "$n" = 1 ] && word=certificate || word=certificates
log "published a CRL that lists $n revoked $word, $(openssl crl -in "$CA_DIR/crl.pem" -noout -nextupdate)"
