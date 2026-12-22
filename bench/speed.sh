#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
. "$here/lib.sh"

SPEED_SECONDS=${SPEED_SECONDS:-3}
out="$RESULTS_DIR/speed.csv"
mkdir -p "$RESULTS_DIR"
trap 'give_back "$out"' EXIT

# `openssl speed -mr` prints one +F line per result. The fields used here:
#   +F2:i:bits:sign/s:verify/s:...           RSA
#   +F4:i:bits:sign/s:verify/s               ECDSA
#   +F5:i:bits:ops/s:seconds per op          ECDH
#   +F9:i:keygen/s:encaps/s:decaps/s         KEM
#   +F10:i:keygen/s:sign/s:verify/s          signature algorithms such as ML-DSA
speed() { openssl speed -mr -seconds "$SPEED_SECONDS" "$1" 2>/dev/null | grep '^+F'; }

{
  echo "algorithm,operation,ops_per_sec"
  for a in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
    speed "$a" | awk -F: -v a="$a" '$1 == "+F10" { print a ",sign," $4; print a ",verify," $5 }'
  done
  for c in 256 384; do
    speed "ecdsap$c" | awk -F: -v a="ECDSA-P-$c" '$1 == "+F4" { print a ",sign," $4; print a ",verify," $5 }'
  done
  for b in 2048 4096; do
    speed "rsa$b" | awk -F: -v a="RSA-$b" '$1 == "+F2" { print a ",sign," $4; print a ",verify," $5 }'
  done
  speed ML-KEM-768 | awk -F: '$1 == "+F9" { print "ML-KEM-768,keygen," $3; print "ML-KEM-768,encaps," $4; print "ML-KEM-768,decaps," $5 }'
  speed ecdhx25519 | awk -F: '$1 == "+F5" { print "X25519,derive," $4 }'
} > "$out"
log "wrote $out"
