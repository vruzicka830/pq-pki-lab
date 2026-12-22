#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# probe PORT CAFILE [s_client options]
probe() {
  local port=$1 ca=$2; shift 2
  docker compose exec -T client sh -c \
    "echo | openssl s_client -connect nginx:$port -servername nginx -CAfile $ca $* 2>&1" \
  | awk -v port="$port" -v opts="$*" '
      # Hybrid groups print a "Negotiated TLS1.3 group" line; classical groups
      # print only a "Peer Temp Key" line.
      /Negotiated TLS1.3 group:/ { group = $NF }
      /Peer Temp Key:/           { if (group == "") { sub(/.*Temp Key: /, ""); sub(/,.*/, ""); group = $0 } }
      /Peer signature type:/     { sig = $NF }
      /^ *0 s:/                  { leaf = 1 }
      leaf && /a:PKEY:/          { sub(/.*a:PKEY: /, ""); key = $0; leaf = 0 }
      /Verify return code:/      { sub(/.*Verify return code: /, ""); verify = $0 }
      /alert/                    { alert = $0 }
      END {
        printf "port %s  %-44s ", port, opts
        if (group == "" || group == "<NULL>") { print "FAILED: " alert; exit 1 }
        printf "group=%s  signature=%s  leaf key=%s  verify=%s\n", group, sig, key, verify
      }'
}

PROFILE=
source ca/profiles.sh
echo "== each profile with the server's preferred group"
for p in $PROFILES; do
  PROFILE=$p
  source ca/profiles.sh
  probe "$PORT" "/pki/$p/root.crt"
done

echo "== a client that offers only X25519"
probe 8443 /pki/mldsa-a/root.crt -groups X25519

echo "== port 8445: ML-DSA and ECDSA certificates side by side"
probe 8445 /pki/mldsa-a/root.crt -sigalgs mldsa65
probe 8445 /pki/ecdsa/root.crt -sigalgs ecdsa_secp256r1_sha256
probe 8445 /pki/mldsa-a/root.crt -sigalgs mldsa65:ecdsa_secp256r1_sha256
probe 8445 /pki/ecdsa/root.crt -sigalgs ecdsa_secp256r1_sha256:mldsa65

echo "== port 8445 with a client that offers only RSA signatures (expected to fail)"
if probe 8445 /pki/rsa/root.crt -sigalgs rsa_pss_rsae_sha256; then
  echo "unexpected: the handshake succeeded" >&2; exit 1
fi
