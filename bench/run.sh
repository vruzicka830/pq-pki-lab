#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
. "$here/lib.sh"

mkdir -p "$RESULTS_DIR" "$CAPTURES_DIR"
trap '"$here/netem.sh" clear; give_back "$RESULTS_DIR" "$CAPTURES_DIR"' EXIT

"$here/netem.sh" clear
"$here/netem.sh" info > "$RESULTS_DIR/network.csv"
"$here/sizes.sh"
"$here/speed.sh"
"$here/handshake-bytes.sh"
"$here/handshake-time.sh"
