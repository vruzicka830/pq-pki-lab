"""Python's ssl module as a client.

Prints version, group, leaf (base64 DER), error and notes, separated by tabs.
"""

import argparse
import base64
import re
import socket
import ssl
import sys


def readable_roots(path):
    """Returns the roots this OpenSSL can read, and how many it can't."""
    text = open(path).read()
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S)
    good = []
    for block in blocks:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=block)
            good.append(block)
        except ssl.SSLError:
            pass
    return good, len(blocks) - len(good)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--sni")
    parser.add_argument("--ca", required=True)
    parser.add_argument("--id", default="")
    args = parser.parse_args()
    sni = args.sni or args.host

    # The default context, as most Python programs use it. Given cadata, the
    # context trusts only the lab roots and not the system's roots.
    roots, skipped = readable_roots(args.ca)
    if not roots:
        print("\t".join(["", "", "", f"none of the roots in {args.ca} could be read", ""]))
        return 0
    context = ssl.create_default_context(cadata="\n".join(roots))

    version = group = leaf = error = ""
    try:
        with socket.create_connection((args.host, args.port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                version = tls.version() or ""
                group_method = getattr(tls, "group", None)
                if group_method:
                    group = group_method() or ""
                der = tls.getpeercert(binary_form=True)
                leaf = base64.b64encode(der).decode() if der else ""
                request = f"GET /?id={args.id} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n"
                tls.sendall(request.encode())
                status = tls.recv(64).split(b"\r\n")[0].decode(errors="replace")
                if not status.startswith("HTTP/1.1 200"):
                    error = f"unexpected response: {status}"
    except (ssl.SSLError, OSError) as exc:
        error = re.sub(r"\s*\(_ssl\.c:\d+\)", "", str(exc))
    notes = f"{skipped} root(s) unreadable by this OpenSSL" if skipped else ""
    print("\t".join([version, group, leaf, error, notes]))


if __name__ == "__main__":
    sys.exit(main())
