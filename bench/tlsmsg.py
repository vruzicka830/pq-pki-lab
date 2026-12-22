"""Sum handshake message sizes from `openssl s_client -msg` output.

Usage: python3 tlsmsg.py <s_client output file>
"""

import re
import sys

HEADER = "negotiated_group,tls_c2s,tls_s2c,server_hello,certificate,certificate_verify"
MSG = re.compile(r"^(>>>|<<<) TLS [\d.]+, Handshake \[length ([0-9a-f]+)\], (\w+)")


def analyze(text):
    c2s = s2c = 0
    sizes = {"ServerHello": 0, "Certificate": 0, "CertificateVerify": 0}
    finished = False
    for line in text.splitlines():
        m = MSG.match(line)
        if not m:
            continue
        direction, length, name = m.group(1), int(m.group(2), 16), m.group(3)
        if direction == ">>>":
            c2s += length
            if name == "Finished":
                finished = True
                break
        else:
            s2c += length
            if name in sizes:
                sizes[name] = length
    if not finished:
        raise SystemExit("no client Finished in the s_client output")
    # KEM groups print as "Negotiated TLS1.3 group", classical ones as "Peer Temp Key".
    m = re.search(r"^Negotiated TLS1.3 group: (\S+)", text, re.M) or re.search(
        r"^(?:Peer|Server) Temp Key: ([^,\s]+)", text, re.M
    )
    group = m.group(1) if m else ""
    return [group, c2s, s2c, sizes["ServerHello"], sizes["Certificate"], sizes["CertificateVerify"]]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    with open(sys.argv[1], errors="replace") as f:
        print(",".join(str(v) for v in analyze(f.read())))


if __name__ == "__main__":
    main()
