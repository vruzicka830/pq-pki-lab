#!/usr/bin/env bash
# Chrome 159 didn't trust the lab roots from a user NSS database, so it runs with
# --ignore-certificate-errors-spki-list, which skips chain validation. Firefox
# does validate, with a temporary profile that trusts the roots.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
LOCATION=host
TARGET=${TARGET:-localhost}
PKI=${PKI:-$REPO/pki}
RUN=${RUN:-$(date +%Y%m%d%H%M%S)}
OUT=${OUT:-$REPO/captures/clients/host.csv}
OFFERS=${OFFERS:-$REPO/captures/clients/host-offers.csv}
LOGS=${LOGS:-$REPO/captures/clients/host-logs}
CHROME=${CHROME:-google-chrome}
BROWSER_WAIT=${BROWSER_WAIT:-20}
mkdir -p "$(dirname "$OUT")" "$LOGS"
# shellcheck source=clients/common.sh
source "$(dirname "$0")/common.sh"
make_bundles

# --- Firefox setup ---------------------------------------------------------
# A snap Firefox can open profiles only under ~/snap/firefox/common, so the
# throwaway profile goes there. /usr/bin/firefox on Ubuntu is a wrapper that
# also changes desktop settings, so the snap binary is called directly.
FIREFOX=${FIREFOX:-}
if [ -z "$FIREFOX" ]; then
    if [ -x /snap/bin/firefox ]; then
        FIREFOX=/snap/bin/firefox
    elif command -v firefox >/dev/null; then
        FIREFOX=$(command -v firefox)
    fi
fi
FF_PROFILE=""
if [ -n "$FIREFOX" ]; then
    case "$FIREFOX" in
        /snap/*) ff_base="$HOME/snap/firefox/common" ;;
        *) ff_base="$TMP" ;;
    esac
    mkdir -p "$ff_base"
    FF_PROFILE=$(mktemp -d "$ff_base/pq-pki-lab-firefox.XXXXXX")
fi
remove_firefox_profile() {
    case "$FF_PROFILE" in
        "$HOME"/snap/firefox/common/pq-pki-lab-firefox.* | /tmp/*) rm -rf -- "$FF_PROFILE" ;;
    esac
}
trap 'cleanup; remove_firefox_profile' EXIT

# Uses certutil from the lab image if the host has none.
firefox_prepare_profile() {
    cat >"$FF_PROFILE/user.js" <<'EOF'
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("app.update.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
EOF
    # $DB and $ROOTS are expanded by the inner shell, not this one.
    # shellcheck disable=SC2016
    local add='certutil -N -d sql:"$DB" --empty-password
        for root in "$ROOTS"/*/root.crt; do
            certutil -A -d sql:"$DB" -n "lab $(basename "$(dirname "$root")") root" -t "CT,C,C" -i "$root"
        done'
    if command -v certutil >/dev/null; then
        DB="$FF_PROFILE" ROOTS="$PKI" bash -c "set -e; $add" >/dev/null
    else
        docker run --rm -e DB=/db -e ROOTS=/pki -v "$FF_PROFILE":/db -v "$PKI":/pki:ro \
            pq-pki-lab:latest bash -c "
            set -e
            $add
            chown -R $(id -u):$(id -g) /db" >/dev/null
    fi
}

# Loads one URL in headless Firefox with HTTP logging, then copies the log.
firefox_load() { # url log-name
    MOZ_LOG="timestamp,nsHttp:5" MOZ_LOG_FILE="$FF_PROFILE/$2" \
        setsid -w timeout -k 5 "$BROWSER_WAIT" "$FIREFOX" --headless --no-remote \
        --profile "$FF_PROFILE" "$1" >/dev/null 2>&1 || true
    pkill -f -- "$FF_PROFILE" 2>/dev/null || true
    cp "$FF_PROFILE/$2.moz_log" "$LOGS/$2.moz_log" 2>/dev/null || true
}

# --- Chrome ----------------------------------------------------------------
# Each load gets its own profile and its own HOME, so Chrome touches none of
# the user's Chrome files.
chrome_load() { # url netlog [extra flags]
    local url=$1 netlog=$2 dir
    shift 2
    dir=$(mktemp -d "$TMP/chrome.XXXXXX")
    mkdir -p "$dir/home"
    HOME="$dir/home" setsid -w timeout -k 5 "$BROWSER_WAIT" "$CHROME" --headless=new --disable-gpu \
        --no-first-run --no-default-browser-check --disable-background-networking \
        --disable-component-update --disable-sync --no-pings --disable-default-apps \
        --metrics-recording-only --user-data-dir="$dir/profile" \
        --host-resolver-rules="MAP localhost 127.0.0.1" \
        --log-net-log="$netlog" --net-log-capture-mode=Everything "$@" \
        --dump-dom "$url" >/dev/null 2>"$dir/stderr.txt" || true
    pkill -f -- "$dir/profile" 2>/dev/null || true
}

# --- Versions --------------------------------------------------------------
curl_line=$(curl --version | head -1)
curl_version=$(awk '{print $1 " " $2}' <<<"$curl_line")
curl_library=$(grep -o 'OpenSSL/[0-9.]*' <<<"$curl_line" | sed 's|/| |')
python_version=$(python3 --version)
python_library=$(python3 -c 'import ssl; print(" ".join(ssl.OPENSSL_VERSION.split()[:2]))')
java_version=""
if java -version >/dev/null 2>&1; then
    java_version=$(java -version 2>&1 | head -1 | sed -E 's/.*version "([^"]*)".*/Java \1/')
fi
chrome_version=""
if command -v "$CHROME" >/dev/null; then
    chrome_version=$("$CHROME" --version | sed -E 's/^Google Chrome ([0-9.]+).*/Chrome \1/')
fi
firefox_version=""
if [ -n "$FIREFOX" ]; then
    firefox_version=$("$FIREFOX" --version 2>/dev/null | sed -E 's/^Mozilla Firefox ([0-9.]+).*/Firefox \1/')
    firefox_prepare_profile
fi

# --- What each client offers -----------------------------------------------
echo "Recording what each client offers"
capture_offers "curl ($curl_version, $curl_library)" \
    curl -sS --max-time 10 -k "https://127.0.0.1:$HELLO_PORT/"
capture_offers "Python ($python_version, $python_library)" \
    python3 "$CLIENTS_DIR/probe.py" --host 127.0.0.1 --port "$HELLO_PORT" --ca "$TMP/ecdsa-roots.pem"
if [ -n "$java_version" ]; then
    capture_offers "Java JSSE ($java_version)" \
        java "$CLIENTS_DIR/java/TlsProbe.java" 127.0.0.1 "$HELLO_PORT" "$TMP/ecdsa-roots.pem" offers
fi
if [ -n "$chrome_version" ]; then
    capture_offers "$chrome_version" chrome_load "https://localhost:$HELLO_PORT/" "$LOGS/chrome-offers.json"
fi
if [ -n "$firefox_version" ]; then
    capture_offers "$firefox_version" firefox_load "https://localhost:$HELLO_PORT/" firefox-offers
fi
firefox_offers_mldsa=no
if grep -q "^host,$firefox_version,.*mldsa" "$OFFERS" 2>/dev/null; then
    firefox_offers_mldsa=yes
fi

# Chrome trusts the current lab leaf keys through the SPKI list.
spki_list=$(cat "$PKI/ecdsa/server.crt" "$PKI/mldsa-a/server.crt" | python3 "$CLIENTS_DIR/tlsnames.py" --spki | paste -sd, -)
chrome_note="trust came from --ignore-certificate-errors-spki-list, so Chrome skipped chain validation"

for entry in "${ENDPOINTS[@]}"; do
    read -r endpoint port profiles <<<"$entry"
    roots="$TMP/$endpoint-roots.pem"
    echo "Testing the $endpoint endpoint on port $port"

    rid=$(request_id curl "$endpoint")
    row_from_probe "curl" "$curl_version" "$curl_library" "$endpoint" "$port" "$rid" "" \
        "$(probe_curl curl "$TARGET" "$port" "$roots" "$rid")"

    rid=$(request_id python "$endpoint")
    row_from_probe "Python ssl" "$python_version" "$python_library" "$endpoint" "$port" "$rid" "" \
        "$(python3 "$CLIENTS_DIR/probe.py" --host "$TARGET" --port "$port" --ca "$roots" --id "$rid")"

    if [ -n "$java_version" ]; then
        rid=$(request_id java "$endpoint")
        row_from_probe "Java JSSE" "$java_version" "JSSE" "$endpoint" "$port" "$rid" "" \
            "$(java "$CLIENTS_DIR/java/TlsProbe.java" "$TARGET" "$port" "$roots" "$rid" 2>&1 | tail -1)"
    fi

    if [ -n "$chrome_version" ]; then
        rid=$(request_id chrome "$endpoint")
        chrome_load "https://localhost:$port/?id=$rid" "$LOGS/chrome-$endpoint.json" \
            --ignore-certificate-errors-spki-list="$spki_list"
        row_from_probe "Chrome" "$chrome_version" "BoringSSL" "$endpoint" "$port" "$rid" "$chrome_note" \
            "$(python3 "$CLIENTS_DIR/chrome_netlog.py" --netlog "$LOGS/chrome-$endpoint.json" --address "127.0.0.1:$port")"
    else
        row "Chrome" "" "BoringSSL" "$endpoint" "$port" manual "" "" "Chrome not found" "" "see clients/README.md"
    fi

    if [ -n "$firefox_version" ]; then
        rid=$(request_id firefox "$endpoint")
        firefox_load "https://localhost:$port/?id=$rid" "firefox-$endpoint"
        IFS=$'\t' read -r result error < <(python3 "$CLIENTS_DIR/firefox_log.py" \
            --log "$LOGS/firefox-$endpoint.moz_log" --id "$rid" || printf 'failed\tno Firefox log\n')
        cert="" notes=""
        if [ "$result" = connected ]; then
            # Firefox's log doesn't name the server certificate. A single-profile
            # endpoint has only one certificate. On the dual endpoint, nginx
            # serves ML-DSA only to a client that offers an ML-DSA signature algorithm.
            set -- $profiles
            if [ $# -gt 1 ]; then
                if [ "$firefox_offers_mldsa" = yes ]; then set -- mldsa-a; else set -- ecdsa; fi
                notes="certificate inferred from the signature algorithms Firefox offers"
            fi
            cert=$(cat "$PKI/$1/server.crt")
        fi
        row "Firefox" "$firefox_version" "NSS" "$endpoint" "$port" "$result" "" "$cert" "${error:-}" "$rid" "$notes"
    else
        row "Firefox" "" "NSS" "$endpoint" "$port" manual "" "" "Firefox not found" "" "see clients/README.md"
    fi
done

echo "Wrote $OUT and $OFFERS"
