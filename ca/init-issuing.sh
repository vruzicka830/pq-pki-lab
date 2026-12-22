#!/usr/bin/env bash
# Runs in issuing-ca: "request" writes a CSR, "install" takes the signed certificate
set -euo pipefail
PROFILE=${1:?usage: init-issuing.sh PROFILE request|install}
STEP=${2:?usage: init-issuing.sh PROFILE request|install}
source /lab/ca/lib.sh

export PROFILE CA_DIR=/ca/$PROFILE CA_MD=$ISSUING_MD
init_ca_db "$CA_DIR"
xfer=/transfer/$PROFILE
mkdir -p "$xfer"

case $STEP in
  request)
    if [ -f "$CA_DIR/issuing.crt" ]; then
      log "issuing CA already installed"
      exit 0
    fi
    if [ ! -f "$CA_DIR/private/issuing.key" ]; then
      log "creating the issuing CA key ($ISSUING_ALG)"
      genkey "$ISSUING_ALG" "$CA_DIR/private/issuing.key"
    fi
    # shellcheck disable=SC2046
    openssl req -new -config /lab/ca/issuing.cnf -key "$CA_DIR/private/issuing.key" \
      $(md_flag "$ISSUING_MD") -subj "/O=$ORG/CN=Issuing CA $PROFILE" -out "$xfer/issuing.csr"
    host_own "$xfer/issuing.csr"
    log "CSR written to $xfer/issuing.csr for the root to sign"
    ;;
  install)
    if [ ! -f "$CA_DIR/issuing.crt" ]; then
      [ -f "$xfer/issuing.crt" ] || die "no signed certificate in $xfer yet: run sign-issuing.sh in root-ca"
      openssl verify -CAfile "$xfer/root.crt" "$xfer/issuing.crt" >/dev/null \
        || die "the certificate in $xfer doesn't chain to the root"
      same_key "$xfer/issuing.crt" "$CA_DIR/private/issuing.key" \
        || die "the certificate in $xfer doesn't match the issuing CA key"
      cp "$xfer/root.crt" "$CA_DIR/root.crt"
      cp "$xfer/issuing.crt" "$CA_DIR/issuing.crt"
      log "issuing CA installed"
    fi
    out=/pki/$PROFILE
    mkdir -p "$out" "/pki/requests/$PROFILE"
    publish "$CA_DIR/root.crt" "$out/root.crt"
    publish "$CA_DIR/issuing.crt" "$out/issuing.crt"
    if [ -f "$xfer/root.crl" ]; then
      publish "$xfer/root.crl" "$out/root.crl"
      openssl crl -in "$out/root.crl" -outform DER -out "$out/root.crl.der"
    fi
    host_own "$out" "/pki/requests"
    [ -f "$out/issuing.crl" ] || /lab/ca/gen-crl.sh "$PROFILE"
    ;;
  *) die "unknown step '$STEP': use request or install" ;;
esac
