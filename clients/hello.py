"""Record what a client offers in its ClientHello, then hang up."""

import argparse
import csv
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tlsnames import group_name, is_grease, sigalg_name  # noqa: E402

FIELDS = ["location", "client", "groups", "key_shares", "signature_algorithms"]


def read_exact(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            break
        data += chunk
    return data


def parse_client_hello(body):
    """Returns (groups, key_shares, sigalgs) as lists of code points."""
    groups, shares, sigalgs = [], [], []
    pos = 4 + 2 + 32  # handshake header, legacy_version, random
    pos += 1 + body[pos]  # session id
    pos += 2 + int.from_bytes(body[pos:pos + 2], "big")  # cipher suites
    pos += 1 + body[pos]  # compression methods
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    while pos + 4 <= end:
        ext = int.from_bytes(body[pos:pos + 2], "big")
        length = int.from_bytes(body[pos + 2:pos + 4], "big")
        data = body[pos + 4:pos + 4 + length]
        pos += 4 + length
        if ext == 10:  # supported_groups
            groups = [int.from_bytes(data[i:i + 2], "big") for i in range(2, len(data), 2)]
        elif ext == 13:  # signature_algorithms
            sigalgs = [int.from_bytes(data[i:i + 2], "big") for i in range(2, len(data), 2)]
        elif ext == 51:  # key_share
            i = 2
            while i + 4 <= len(data):
                shares.append(int.from_bytes(data[i:i + 2], "big"))
                i += 4 + int.from_bytes(data[i + 2:i + 4], "big")
    return groups, shares, sigalgs


def names(codes, namer):
    return ";".join(namer(c) for c in codes if not is_grease(c))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--label", required=True)
    parser.add_argument("--location", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--ready")
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((args.bind, args.port))
    server.listen(1)
    server.settimeout(args.timeout)
    if args.ready:
        open(args.ready, "w").close()
    try:
        conn, _ = server.accept()
    except socket.timeout:
        print(f"hello.py: no connection from {args.label}", file=sys.stderr)
        return 1
    with conn:
        conn.settimeout(10)
        header = read_exact(conn, 5)
        body = read_exact(conn, int.from_bytes(header[3:5], "big")) if len(header) == 5 else b""
    server.close()
    if len(header) < 5 or header[0] != 22 or not body or body[0] != 1:
        print(f"hello.py: {args.label} didn't send a ClientHello", file=sys.stderr)
        return 1
    groups, shares, sigalgs = parse_client_hello(body)
    new_file = not os.path.exists(args.out) or os.path.getsize(args.out) == 0
    with open(args.out, "a", newline="") as handle:
        writer = csv.writer(handle)
        if new_file:
            writer.writerow(FIELDS)
        writer.writerow([
            args.location,
            args.label,
            names(groups, group_name),
            names(shares, group_name),
            names(sigalgs, sigalg_name),
        ])
    return 0


if __name__ == "__main__":
    sys.exit(main())
