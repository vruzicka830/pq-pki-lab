#!/usr/bin/env bash
# The added delay spreads the server's bursts far enough apart to count
set -euo pipefail
here=$(dirname "$0")
. "$here/lib.sh"

BYTES_DELAY_MS=${BYTES_DELAY_MS:-50}
out="$RESULTS_DIR/handshake-bytes.csv"
mkdir -p "$RESULTS_DIR" "$CAPTURES_DIR"
work=$(mktemp -d)
dump=
cleanup() {
  [ -n "$dump" ] && kill -INT "$dump" 2>/dev/null || true
  "$here/netem.sh" clear
  rm -rf "$work"
  give_back "$out" "$CAPTURES_DIR"
}
trap cleanup EXIT

header() { python3 -c "import sys; sys.path.insert(0, '$here'); import $1; print($1.HEADER)"; }
echo "profile,group,$(header tlsmsg),$(header flights)" > "$out"

"$here/netem.sh" set "$BYTES_DELAY_MS"
for p in "${PROFILES[@]}"; do
  port=$(port_of "$p")
  for g in "${TLS_GROUPS[@]}"; do
    cap="$CAPTURES_DIR/handshake-$p-$g.pcap"
    rm -f "$cap"
    # --immediate-mode hands each packet to tcpdump at once, so none are lost when it stops.
    tcpdump -i "$IFACE" --immediate-mode -U -s 128 -w "$cap" "tcp port $port" 2>"$work/tcpdump.err" &
    dump=$!
    for _ in $(seq 50); do grep -q listening "$work/tcpdump.err" && break; sleep 0.1; done
    openssl s_client -connect "$HOST:$port" -servername "$HOST" -groups "$g" \
      -CAfile "$PKI_DIR/$p/root.crt" -msg </dev/null >"$work/msg" 2>&1 || true
    sleep 0.3
    kill -INT "$dump"; wait "$dump" || true
    dump=
    if ! grep -q 'Verify return code: 0 (ok)' "$work/msg"; then
      log "handshake failed for $p $g:"
      grep -iE 'error|alert|verify' "$work/msg" >&2 || true
      exit 1
    fi
    tls=$(python3 "$here/tlsmsg.py" "$work/msg")
    tcp=$(python3 "$here/flights.py" "$cap" "$BYTES_DELAY_MS")
    echo "$p,$g,$tls,$tcp" >> "$out"
    log "$p $g: $tls,$tcp"
  done
done
log "wrote $out"
