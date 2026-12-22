# source after setting PROFILE
LAB_CA=/lab/ca
# shellcheck source=profiles.sh
source "$LAB_CA/profiles.sh"

ORG="Post-Quantum PKI Lab"
LEAF_CN=nginx

log() { echo "[$(basename "$0") $PROFILE] $*" >&2; }
die() { log "error: $*"; exit 1; }

# genkey ALG FILE
genkey() {
  local alg=$1 out=$2
  ( umask 077
    case $alg in
      RSA-*)    openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${alg#RSA-}" -out "$out" ;;
      P-*)      openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$alg" \
                  -pkeyopt ec_param_enc:named_curve -out "$out" ;;
      ML-DSA-*) openssl genpkey -algorithm "$alg" -out "$out" ;;
      *)        die "no key generation rule for $alg" ;;
    esac ) 2>/dev/null
}

md_flag() { [ "$1" = default ] || echo "-$1"; }

# same_key CERT KEY
same_key() {
  [ "$(openssl x509 -in "$1" -noout -pubkey)" = "$(openssl pkey -in "$2" -pubout)" ]
}

host_own() { chown -R "${HOST_UID:-1000}:${HOST_GID:-1000}" "$@"; }

# copy then rename, so nobody reads half a file
publish() { cp "$1" "$2.tmp" && mv -f "$2.tmp" "$2"; }

init_ca_db() {
  mkdir -p "$1/private" "$1/newcerts"
  chmod 700 "$1/private"
  [ -f "$1/index.txt" ] || touch "$1/index.txt"
  [ -f "$1/crlnumber" ] || echo 01 > "$1/crlnumber"
}
