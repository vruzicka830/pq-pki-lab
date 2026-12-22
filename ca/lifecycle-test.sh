#!/usr/bin/env bash
# Renew, revoke, check that the client rejects the certificate, then replace it
set -euo pipefail
cd "$(dirname "$0")/.."
PROFILE=${1:-mldsa-a}
source ca/profiles.sh
dc() { docker compose exec -T "$@"; }

served_serial() {
  dc client sh -c "echo | openssl s_client -connect nginx:$PORT -servername nginx 2>/dev/null \
    | openssl x509 -noout -serial" | cut -d= -f2
}

wait_for_new_serial() {
  local old=$1 now
  for _ in $(seq 30); do
    now=$(served_serial)
    if [ -n "$now" ] && [ "$now" != "$old" ]; then echo "$now"; return; fi
    sleep 1
  done
  echo "FAIL: nginx still serves serial $old after 30s" >&2; exit 1
}

crl_check() {
  dc client sh -c "echo | openssl s_client -connect nginx:$PORT -servername nginx \
    -CAfile /pki/$PROFILE/root.crt -crl_check -crl_download -verify_return_error 2>&1"
}

echo "== 1. renewal ($PROFILE, port $PORT)"
old=$(served_serial)
echo "serial served now:      $old"
dc -e RENEW_BEFORE=700000 nginx /lab/ca/renew.sh "$PROFILE"
new=$(wait_for_new_serial "$old")
echo "serial served after:    $new"
echo "PASS: renewal with RENEW_BEFORE=700000s (more than the 604800s lifetime) replaced the certificate"

echo "== 2. revocation"
dc issuing-ca /lab/ca/revoke.sh "$PROFILE" "$new" keyCompromise
dc issuing-ca /lab/ca/gen-crl.sh "$PROFILE"
out=$(crl_check || true)
echo "$out" | grep -E "verify error|Verify return code" | sort -u
echo "$out" | grep -q "certificate revoked" || { echo "FAIL: the client accepted the revoked certificate" >&2; exit 1; }
dc client openssl verify -crl_check -CRLfile "/pki/$PROFILE/issuing.crl" \
  -CAfile "/pki/$PROFILE/root.crt" -untrusted "/pki/$PROFILE/issuing.crt" "/pki/$PROFILE/server.crt" 2>&1 \
  | grep -E "error|OK" || true
echo "PASS: with the new CRL, the client rejects serial $new"

echo "== 3. replacing the revoked certificate"
dc nginx /lab/ca/renew.sh "$PROFILE" --force
fresh=$(wait_for_new_serial "$new")
echo "serial served now:      $fresh"
crl_check | grep "Verify return code"
echo "PASS: the new certificate passes the CRL check"
