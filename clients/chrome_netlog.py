"""Get the result of one page load from a Chrome net log.

Prints the same fields as probe.py.
"""

import argparse
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tlsnames import first_pem_der, group_name, sigalg_name  # noqa: E402


def server_hello_group(body):
    """Returns the key_share group in a ServerHello, or None."""
    pos = 4 + 2 + 32  # handshake header, legacy_version, random
    pos += 1 + body[pos]  # legacy_session_id_echo
    pos += 2 + 1  # cipher suite, compression method
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    while pos + 4 <= end:
        ext = int.from_bytes(body[pos:pos + 2], "big")
        length = int.from_bytes(body[pos + 2:pos + 4], "big")
        if ext == 51:
            return int.from_bytes(body[pos + 4:pos + 6], "big")
        pos += 4 + length
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--netlog", required=True)
    parser.add_argument("--address", required=True, help="remote address, as host:port")
    args = parser.parse_args()

    with open(args.netlog) as handle:
        log = json.load(handle)
    constants = log["constants"]
    names = {v: k for k, v in constants["logEventTypes"].items()}
    errors = {v: k for k, v in constants["netError"].items()}
    events = log["events"]

    # The first socket that connected to the address.
    socket_id = None
    for event in events:
        params = event.get("params") or {}
        if names.get(event["type"]) == "TCP_CONNECT" and params.get("remote_address") == args.address:
            socket_id = event["source"]["id"]
            break
    if socket_id is None:
        print("\t".join(["", "", "", f"no connection to {args.address} in the net log", ""]))
        return 0

    version = group = leaf = error = ""
    sigalg = None
    job_ids = set()
    for event in events:
        if event["source"]["id"] != socket_id:
            continue
        name = names.get(event["type"])
        params = event.get("params") or {}
        if name == "SSL_HANDSHAKE_MESSAGE_RECEIVED" and "bytes" in params:
            body = base64.b64decode(params["bytes"])
            if params.get("type") == 2:
                code = server_hello_group(body)
                group = group_name(code) if code is not None else group
            elif params.get("type") == 15 and len(body) >= 6:
                sigalg = int.from_bytes(body[4:6], "big")
        elif name == "SSL_CERTIFICATES_RECEIVED" and params.get("certificates"):
            der = first_pem_der(params["certificates"][0])
            leaf = base64.b64encode(der).decode() if der else ""
        elif name == "CERT_VERIFIER_REQUEST_BOUND_TO_JOB":
            job_ids.add(params["source_dependency"]["id"])
        elif name == "SSL_CONNECT" and event.get("phase") == 2:
            if "net_error" in params:
                error = errors.get(params["net_error"], str(params["net_error"]))
            else:
                version = params.get("version", "")
                group = group_name(params["key_exchange_group"])
                sigalg = params.get("peer_signature_algorithm", sigalg)

    # Path-building errors, leaving out the one an untrusted root causes.
    path_errors = []
    for event in events:
        if event["source"]["id"] in job_ids and names.get(event["type"]) == "CERT_VERIFY_PROC_PATH_BUILT":
            for line in (event.get("params") or {}).get("errors", "").splitlines():
                if line.startswith("ERROR:") and "No matching issuer found" not in line:
                    path_errors.append(line[len("ERROR:"):].strip())
    notes = []
    if sigalg is not None:
        notes.append(f"server signed with {sigalg_name(sigalg)}")
    # An empty list doesn't mean the chain's signatures were checked: Chrome
    # reports no signature errors for a path that ends at an untrusted root.
    if path_errors:
        notes.append("path errors: " + "; ".join(sorted(set(path_errors))))
    print("\t".join([version, group, leaf, error, ". ".join(notes)]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
