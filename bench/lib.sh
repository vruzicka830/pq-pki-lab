HOST=${HOST:-nginx}
PKI_DIR=${PKI_DIR:-/pki}
RESULTS_DIR=${RESULTS_DIR:-/lab/results}
CAPTURES_DIR=${CAPTURES_DIR:-/lab/captures}
IFACE=${IFACE:-eth0}

PROFILES=(${PROFILES:-rsa ecdsa mldsa-a mldsa-b})
TLS_GROUPS=(${TLS_GROUPS:-X25519 X25519MLKEM768})

port_of() {
  case "$1" in
    rsa) echo 8441 ;;
    ecdsa) echo 8442 ;;
    mldsa-a) echo 8443 ;;
    mldsa-b) echo 8444 ;;
    *) echo "unknown profile: $1" >&2; return 1 ;;
  esac
}

# chown output back to the host user
give_back() {
  chown -R "${HOST_UID:-1000}:${HOST_GID:-1000}" "$@" 2>/dev/null || true
}

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
