#!/usr/bin/env bash
# The chain row is what the server sends: leaf + issuing CA
set -euo pipefail
. "$(dirname "$0")/lib.sh"

out="$RESULTS_DIR/cert-sizes.csv"
mkdir -p "$RESULTS_DIR"
trap 'give_back "$out"' EXIT

der_size() { openssl x509 -in "$1" -outform DER | wc -c; }

spki_size() { openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | wc -c; }

key_algorithm() {
  local text alg
  text=$(openssl x509 -in "$1" -noout -text)
  alg=$(sed -n 's/^ *Public Key Algorithm: //p' <<<"$text" | head -1)
  case "$alg" in
    rsaEncryption) echo "RSA-$(grep -o 'Public-Key: ([0-9]*' <<<"$text" | grep -o '[0-9]*$')" ;;
    id-ecPublicKey) echo "ECDSA-$(sed -n 's/^ *NIST CURVE: //p' <<<"$text" | head -1)" ;;
    *) echo "$alg" ;;
  esac
}

signed_by() { openssl x509 -in "$1" -noout -text | sed -n 's/^ *Signature Algorithm: //p' | head -1; }

# The signature is the last BIT STRING at depth 1; its length counts one byte for the unused-bits count.
signature_size() {
  openssl x509 -in "$1" -outform DER | openssl asn1parse -inform DER \
    | awk '/d=1/ && /BIT STRING/ { match($0, / l= *[0-9]+/); n = substr($0, RSTART + 3, RLENGTH - 3) } END { print n - 1 }'
}

{
  echo "profile,tier,key_algorithm,cert_der_bytes,spki_der_bytes,signed_by,signature_bytes"
  for p in "${PROFILES[@]}"; do
    d="$PKI_DIR/$p"
    for tier in server issuing root; do
      f="$d/$tier.crt"
      name=$tier
      [ "$tier" = server ] && name=leaf
      echo "$p,$name,$(key_algorithm "$f"),$(der_size "$f"),$(spki_size "$f"),$(signed_by "$f"),$(signature_size "$f")"
    done
    echo "$p,chain,,$(( $(der_size "$d/server.crt") + $(der_size "$d/issuing.crt") )),,,"
  done
} > "$out"
log "wrote $out"
