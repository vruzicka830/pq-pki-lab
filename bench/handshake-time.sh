#!/usr/bin/env bash
# Runs are interleaved so that drift in machine load hits every configuration equally
set -euo pipefail
here=$(dirname "$0")
. "$here/lib.sh"

N=${N:-500}
RTTS=(${RTTS:-0 20 100})
WARMUP=${WARMUP:-5}
out="$RESULTS_DIR/handshake-time.csv"
mkdir -p "$RESULTS_DIR"
cleanup() {
  "$here/netem.sh" clear
  give_back "$out"
}
trap cleanup EXIT

one() { # profile group -> "time_connect,time_appconnect"
  curl -so /dev/null --fail --no-sessionid --tlsv1.3 --curves "$2" \
    --cacert "$PKI_DIR/$1/root.crt" -w '%{time_connect},%{time_appconnect}' \
    "https://$HOST:$(port_of "$1")/"
}

echo "profile,group,rtt_ms,run,time_connect,time_appconnect" > "$out"
for rtt in "${RTTS[@]}"; do
  "$here/netem.sh" set "$rtt"
  log "added round-trip time ${rtt} ms: $N handshakes per configuration"
  for p in "${PROFILES[@]}"; do
    for g in "${TLS_GROUPS[@]}"; do
      for _ in $(seq "$WARMUP"); do one "$p" "$g" >/dev/null; done
    done
  done
  for i in $(seq "$N"); do
    for p in "${PROFILES[@]}"; do
      for g in "${TLS_GROUPS[@]}"; do
        echo "$p,$g,$rtt,$i,$(one "$p" "$g")" >> "$out"
      done
    done
    if [ $((i % 50)) -eq 0 ]; then log "  run $i of $N"; fi
  done
done
"$here/netem.sh" clear
log "wrote $out"
