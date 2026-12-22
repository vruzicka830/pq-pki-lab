#!/usr/bin/env bash
set -euo pipefail

LOCATION=container
TARGET=${TARGET:-nginx}
PKI=${PKI:-/pki}
RUN=${RUN:-$(date +%Y%m%d%H%M%S)}
OUT=${OUT:-/lab/captures/clients/container.csv}
OFFERS=${OFFERS:-/lab/captures/clients/container-offers.csv}
mkdir -p "$(dirname "$OUT")"
# shellcheck source=clients/common.sh
source "$(dirname "$0")/common.sh"
make_bundles

openssl_version=$(openssl version | awk '{print $1 " " $2}')
curl_line=$(curl --version | head -1)
curl_version=$(awk '{print $1 " " $2}' <<<"$curl_line")
curl_library=$(grep -o 'OpenSSL/[0-9.]*' <<<"$curl_line" | sed 's|/| |')
python_version=$(python3 --version)
python_library=$(python3 -c 'import ssl; print(" ".join(ssl.OPENSSL_VERSION.split()[:2]))')
go_version=$(go version | awk '{print $3}')
java_version=$(java -version 2>&1 | head -1 | sed -E 's/.*version "([^"]*)".*/Java \1/')

# Go builds once into the temporary folder; the source folder is read-only.
export GOCACHE="$TMP/go-cache" GOPATH="$TMP/go"
go build -o "$TMP/tlsprobe" "$CLIENTS_DIR/go/tlsprobe.go"
java_probe() { java "$CLIENTS_DIR/java/TlsProbe.java" "$@" 2>&1 | tail -1; }

echo "Recording what each client offers"
capture_offers "openssl s_client ($openssl_version)" \
    sh -c "echo | timeout 10 openssl s_client -connect 127.0.0.1:$HELLO_PORT"
capture_offers "curl ($curl_version, $curl_library)" \
    curl -sS --max-time 10 -k "https://127.0.0.1:$HELLO_PORT/"
capture_offers "Python ($python_version, $python_library)" \
    python3 "$CLIENTS_DIR/probe.py" --host 127.0.0.1 --port "$HELLO_PORT" --ca "$TMP/ecdsa-roots.pem"
capture_offers "Go crypto/tls ($go_version)" \
    "$TMP/tlsprobe" -addr "127.0.0.1:$HELLO_PORT" -ca "$TMP/ecdsa-roots.pem"
capture_offers "Java JSSE ($java_version)" \
    java "$CLIENTS_DIR/java/TlsProbe.java" 127.0.0.1 "$HELLO_PORT" "$TMP/ecdsa-roots.pem" offers

for entry in "${ENDPOINTS[@]}"; do
    read -r endpoint port _ <<<"$entry"
    roots="$TMP/$endpoint-roots.pem"
    echo "Testing the $endpoint endpoint on port $port"

    row_from_probe "openssl s_client" "$openssl_version" "$openssl_version" "$endpoint" "$port" \
        "" "" "$(probe_openssl "$TARGET" "$port" "$roots")"

    rid=$(request_id curl "$endpoint")
    row_from_probe "curl" "$curl_version" "$curl_library" "$endpoint" "$port" "$rid" "" \
        "$(probe_curl curl "$TARGET" "$port" "$roots" "$rid")"

    rid=$(request_id python "$endpoint")
    row_from_probe "Python ssl" "$python_version" "$python_library" "$endpoint" "$port" "$rid" "" \
        "$(python3 "$CLIENTS_DIR/probe.py" --host "$TARGET" --port "$port" --ca "$roots" --id "$rid")"

    rid=$(request_id go "$endpoint")
    row_from_probe "Go crypto/tls" "$go_version" "Go crypto/tls" "$endpoint" "$port" "$rid" "" \
        "$("$TMP/tlsprobe" -addr "$TARGET:$port" -ca "$roots" -id "$rid")"

    rid=$(request_id java "$endpoint")
    row_from_probe "Java JSSE" "$java_version" "JSSE" "$endpoint" "$port" "$rid" \
        "" "$(java_probe "$TARGET" "$port" "$roots" "$rid")"
done

finish
echo "Wrote $OUT and $OFFERS"
