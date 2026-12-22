#!/usr/bin/env bash
# Runs in nginx, so the private key never leaves the container
set -euo pipefail
PROFILE=${1:?usage: issue.sh PROFILE}
source /lab/ca/lib.sh
REQUEST_TIMEOUT=${REQUEST_TIMEOUT:-60}

out=/pki/$PROFILE
keys=/keys/$PROFILE
req=/pki/requests/$PROFILE
[ -f "$out/issuing.crt" ] || die "the issuing CA for $PROFILE hasn't published its certificate yet"
mkdir -p "$keys" "$req"

# renew.sh holds the lock already when it calls this script.
if [ -z "${SUBSCRIBER_LOCK_HELD:-}" ]; then
  exec 9>"$keys/.lock"
  flock -w 120 9 || die "another issue.sh or renew.sh is still running"
fi

name=$(date +%s)-$$
log "requesting a certificate for a new $LEAF_ALG key ($name.csr)"
genkey "$LEAF_ALG" "$keys/server.key.new"
openssl req -new -key "$keys/server.key.new" -subj "/CN=$LEAF_CN" -out "$req/$name.csr.tmp"
mv -f "$req/$name.csr.tmp" "$req/$name.csr"
host_own "$req"

for _ in $(seq "$REQUEST_TIMEOUT"); do
  [ -e "$req/$name.crt" ] || [ -e "$req/$name.rejected" ] && break
  sleep 1
done
if [ -e "$req/$name.rejected" ]; then
  reason=$(cat "$req/$name.rejected")
  rm -f "$req/$name".* "$keys/server.key.new"
  die "the CA rejected the request: $reason"
fi
[ -e "$req/$name.crt" ] || { rm -f "$req/$name.csr" "$keys/server.key.new"; die "no answer from the CA after ${REQUEST_TIMEOUT}s"; }

openssl verify -CAfile "$out/root.crt" -untrusted "$out/issuing.crt" "$req/$name.crt" >/dev/null \
  || die "the new certificate doesn't chain to the root"
same_key "$req/$name.crt" "$keys/server.key.new" || die "the new certificate doesn't match the new key"

# Key first, then certificate: the reload loop reloads nginx only when the
# key and the certificate files match.
mv -f "$keys/server.key.new" "$keys/server.key"
publish "$req/$name.crt" "$out/server.crt"
cat "$out/server.crt" "$out/issuing.crt" > "$out/fullchain.pem.tmp"
mv -f "$out/fullchain.pem.tmp" "$out/fullchain.pem"
rm -f "$req/$name".*
host_own "$out"
log "installed $(openssl x509 -in "$out/server.crt" -noout -serial), $(openssl x509 -in "$out/server.crt" -noout -enddate)"
