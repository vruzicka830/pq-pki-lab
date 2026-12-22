"""Get the result of one page load from a MOZ_LOG=nsHttp:5 log."""

import argparse
import re
import sys

# NSS and mozilla::pkix error codes that the client matrix can run into.
PR_ERRORS = {
    -12286: "SSL_ERROR_NO_CYPHER_OVERLAP",
    -12227: "SSL_ERROR_HANDSHAKE_FAILURE_ALERT",
    -12276: "SSL_ERROR_BAD_CERT_DOMAIN",
    -8179: "SEC_ERROR_UNKNOWN_ISSUER",
    -8172: "SEC_ERROR_UNTRUSTED_ISSUER",
    -8182: "SEC_ERROR_BAD_SIGNATURE",
    -8181: "SEC_ERROR_EXPIRED_CERTIFICATE",
    -8180: "SEC_ERROR_REVOKED_CERTIFICATE",
}
NS_ERRORS = {
    0x804B000D: "NS_ERROR_CONNECTION_REFUSED",
    0x804B0014: "NS_ERROR_NET_RESET",
    0x804B0047: "NS_ERROR_NET_INTERRUPT",
    0x804B000E: "NS_ERROR_NET_TIMEOUT",
}


def describe_status(status):
    if status >> 16 == 0x805A:  # NS_ERROR_MODULE_SECURITY: the low 16 bits are -PRErrorCode
        code = -(status & 0xFFFF)
        return f"{PR_ERRORS.get(code, 'PRErrorCode')} ({code})"
    return NS_ERRORS.get(status, f"0x{status:08x}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--id", required=True)
    args = parser.parse_args()

    # Firefox reuses channel addresses, so a status counts only if it comes
    # after the channel was set up for this request id.
    channels = set()
    active = set()
    last_init = None
    results = []
    with open(args.log, errors="replace") as handle:
        for line in handle:
            match = re.search(r"HttpBaseChannel::Init \[this=([0-9a-f]+)\]", line)
            if match:
                last_init = match.group(1)
                active.discard(last_init)
                continue
            if last_init and " uri=" in line:
                # Only the uri line right after Init names the channel's URL;
                # later uri lines (BeginConnect, for one) follow other events.
                if f"id={args.id}" in line:
                    channels.add(last_init)
                    active.add(last_init)
                last_init = None
                continue
            match = re.search(r"nsHttpChannel::OnStopRequest \[this=([0-9a-f]+) .*status=([0-9a-f]+)\]", line)
            if match and match.group(1) in active:
                results.append(int(match.group(2), 16))
                active.discard(match.group(1))

    if not channels:
        print("failed\tFirefox didn't request the URL; see the MOZ_LOG file")
        return 0
    if not results:
        print("failed\tno result for the request in the log; Firefox may not have finished in time")
    elif 0 in results:
        print("connected\t")
    else:
        print("failed\t" + describe_status(results[-1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
