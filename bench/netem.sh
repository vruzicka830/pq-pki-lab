#!/usr/bin/env bash
# Delays the client's outgoing packets
set -euo pipefail
. "$(dirname "$0")/lib.sh"

clear_delay() { tc qdisc del dev "$IFACE" root 2>/dev/null || true; }

case "${1:-}" in
  set)
    ms=${2:?usage: netem.sh set <ms>}
    if [ "$ms" -eq 0 ]; then
      clear_delay
    else
      tc qdisc replace dev "$IFACE" root netem delay "${ms}ms"
    fi
    ;;
  clear)
    clear_delay
    ;;
  show)
    tc qdisc show dev "$IFACE"
    ;;
  info)
    port=$(port_of "${PROFILES[0]}")
    mtu=$(cat "/sys/class/net/$IFACE/mtu")
    # The MSS the kernel uses after the TCP handshake, with the timestamp option counted.
    mss=$(python3 -c "import socket; s = socket.create_connection(('$HOST', $port)); print(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))")
    # Traffic to the server uses the lab subnet's route, not the default route.
    # A route without an initcwnd setting uses the kernel default of 10 segments.
    initcwnd=$(ip route show dev "$IFACE" scope link | awk '{ for (i = 1; i < NF; i++) if ($i == "initcwnd") print $(i + 1) }')
    echo "key,value"
    echo "client_mtu,$mtu"
    echo "mss,$mss"
    echo "client_initcwnd,${initcwnd:-10}"
    ;;
  *)
    echo "usage: netem.sh set <ms> | clear | show | info" >&2
    exit 2
    ;;
esac
