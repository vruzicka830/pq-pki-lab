#!/usr/bin/env bash
# Builds every hierarchy from the host. Safe to rerun.
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=
source ca/profiles.sh
dc() { docker compose exec -T "$@"; }

for p in $PROFILES; do
  echo "== $p: root and issuing CA"
  dc root-ca    /lab/ca/init-root.sh "$p"
  dc issuing-ca /lab/ca/init-issuing.sh "$p" request
  dc root-ca    /lab/ca/sign-issuing.sh "$p"
  dc issuing-ca /lab/ca/init-issuing.sh "$p" install
done

for p in $PROFILES; do
  echo "== $p: server certificate"
  dc nginx /lab/ca/renew.sh "$p"
done

echo "== waiting for nginx"
dc client sh -c 'for i in $(seq 60); do
  curl -sf --cacert /pki/mldsa-a/root.crt https://nginx:8443/ >/dev/null && exit 0; sleep 1
done; echo "nginx did not answer on port 8443" >&2; exit 1'

echo "== checking every chain"
for p in $PROFILES; do
  printf '%-8s ' "$p"
  dc client openssl verify -CAfile "/pki/$p/root.crt" -untrusted "/pki/$p/issuing.crt" "/pki/$p/server.crt"
done
