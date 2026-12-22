CLIENTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# Endpoint name, port, and the profiles whose roots a client must trust.
ENDPOINTS=("ecdsa 8442 ecdsa" "mldsa-a 8443 mldsa-a" "dual 8445 mldsa-a ecdsa")

HELLO_PORT=${HELLO_PORT:-9443}

TMP=$(mktemp -d)
cleanup() {
    case "$TMP" in /tmp/*) rm -rf -- "$TMP" ;; esac
}
trap cleanup EXIT

: >"$OUT"
: >"$OFFERS"

make_bundles() {
    local entry name profile
    for entry in "${ENDPOINTS[@]}"; do
        read -r name _ profiles <<<"$entry"
        : >"$TMP/$name-roots.pem"
        for profile in $profiles; do
            cat "$PKI/$profile/root.crt" >>"$TMP/$name-roots.pem"
        done
    done
}

request_id() { # client-slug endpoint
    echo "$RUN-$LOCATION-$1-$2"
}

# Appends one matrix row. The certificate argument can be PEM text or base64 DER.
row() { # client version library endpoint port result group certificate error request-id notes
    local cert=""
    if [ -n "$8" ]; then
        cert=$(printf '%s' "$8" | python3 "$CLIENTS_DIR/tlsnames.py")
    fi
    python3 "$CLIENTS_DIR/csvrow.py" "$OUT" "$LOCATION" "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$cert" "$9" "${10}" "${11}"
}

# Turns a probe's tab-separated line (version, group, base64 leaf, error, notes)
# into a row.
row_from_probe() { # client version library endpoint port request-id notes probe-line
    local version group leaf error probe_notes result notes
    # Tabs count as whitespace for read, so two tabs in a row would merge and
    # shift the fields. A unit separator keeps empty fields in place.
    IFS=$'\x1f' read -r version group leaf error probe_notes <<<"${8//$'\t'/$'\x1f'}"
    result=failed
    if [ -n "$version" ] && [ -z "$error" ]; then
        result=connected
    fi
    notes=$7
    if [ -n "$probe_notes" ]; then
        notes="${notes:+$notes. }$probe_notes"
    fi
    row "$1" "$2" "$3" "$4" "$5" "$result" "$group" "$leaf" "$error" "$6" "$notes"
}

# Records what a client offers: starts hello.py, runs the client command (which
# fails, because hello.py hangs up after the ClientHello), and waits for hello.py.
capture_offers() { # label command...
    local label=$1 ready="$TMP/hello-ready"
    shift
    rm -f -- "$ready"
    python3 "$CLIENTS_DIR/hello.py" --port "$HELLO_PORT" --bind 127.0.0.1 --label "$label" \
        --location "$LOCATION" --out "$OFFERS" --ready "$ready" --timeout 60 &
    local hello=$!
    for _ in $(seq 50); do
        [ -e "$ready" ] && break
        sleep 0.1
    done
    "$@" >/dev/null 2>&1 || true
    wait "$hello" || echo "no ClientHello recorded for $label" >&2
}

# The s_client and curl probes print the same five fields as probe.py.
probe_openssl() { # host port roots
    local out version group error
    out=$(echo | timeout 20 openssl s_client -connect "$1:$2" -servername "$1" \
        -CAfile "$3" -verify_return_error 2>&1 || true)
    version=$(sed -n 's/^New, \(TLSv[0-9.]*\), Cipher is .*/\1/p' <<<"$out" | head -1)
    group=$(sed -n 's/^Negotiated TLS1.3 group: //p' <<<"$out" | head -1)
    error=$(grep -m1 ':error:' <<<"$out" | awk -F: '{print $6 ($NF ~ /alert number/ ? " (" $NF ")" : "")}' || true)
    if grep -q '^Verify return code: [1-9]' <<<"$out"; then
        error="${error:+$error; }$(sed -n 's/^Verify return code: //p' <<<"$out" | head -1)"
    fi
    local leaf
    leaf=$(python3 -c 'import sys,base64; sys.path.insert(0,sys.argv[1]); from tlsnames import first_pem_der; d=first_pem_der(sys.stdin.read()); print(base64.b64encode(d).decode() if d else "")' "$CLIENTS_DIR" <<<"$out")
    printf '%s\t%s\t%s\t%s\t\n' "$version" "$group" "$leaf" "$error"
}

probe_curl() { # curl-binary host port roots request-id
    local certs log version group error leaf
    certs=$("$1" -sS -v --max-time 20 --cacert "$4" -o /dev/null -w '%{certs}' \
        "https://$2:$3/?id=$5" 2>"$TMP/curl.log" || true)
    log=$(cat "$TMP/curl.log")
    version=$(sed -n 's/^\* SSL connection using \([^ ]*\) .*/\1/p' <<<"$log" | head -1)
    group=$(sed -n 's/^\* SSL connection using [^/]*\/ [^/]*\/ \([^ ]*\) .*/\1/p' <<<"$log" | head -1)
    error=$(sed -n 's/^curl: //p' <<<"$log" | head -1)
    leaf=$(python3 -c 'import sys,base64; sys.path.insert(0,sys.argv[1]); from tlsnames import first_pem_der; d=first_pem_der(sys.stdin.read()); print(base64.b64encode(d).decode() if d else "")' "$CLIENTS_DIR" <<<"$certs")
    printf '%s\t%s\t%s\t%s\t\n' "$version" "$group" "$leaf" "$error"
}

finish() {
    if [ -n "${HOST_UID:-}" ] && [ "$(id -u)" = 0 ]; then
        chown "$HOST_UID:${HOST_GID:-$HOST_UID}" "$OUT" "$OFFERS"
    fi
}
