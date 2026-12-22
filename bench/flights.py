"""Count the TCP traffic of one TLS handshake in a client-side capture.

Usage: python3 flights.py <capture.pcap> <added delay in ms>

GSO/GRO merges packets, so segments are counted as ceil(payload / MSS). Server
bursts that are one added delay apart count as separate round trips.
"""

import math
import struct
import sys

HEADER = "mss,tcp_payload_c2s,tcp_payload_s2c,segments_c2s,segments_s2c,server_flight_round_trips"


def read_packets(path):
    with open(path, "rb") as f:
        data = f.read()
    # little-endian, microseconds, Ethernet: what tcpdump writes in the container
    if struct.unpack("<I", data[:4])[0] != 0xA1B2C3D4 or struct.unpack("<I", data[20:24])[0] != 1:
        raise SystemExit("unexpected pcap format")
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack("<IIII", data[pos:pos + 16])
        pkt = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        t = sec + frac / 1e6
        if len(pkt) < 14 or struct.unpack("!H", pkt[12:14])[0] != 0x0800:
            continue
        ip = pkt[14:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total_len = struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack("!HH", tcp[0:4])
        thl = (tcp[12] >> 4) * 4
        flags = tcp[13]
        src = (bytes(ip[12:16]), sport)
        dst = (bytes(ip[16:20]), dport)
        payload = total_len - ihl - thl
        yield t, src, dst, flags, payload, bytes(tcp[20:thl])


def syn_mss(options):
    mss, ts, i = None, False, 0
    while i < len(options):
        kind = options[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        length = options[i + 1] if i + 1 < len(options) else 2
        if kind == 2 and length == 4:
            mss = struct.unpack("!H", options[i + 2:i + 4])[0]
        if kind == 8:
            ts = True
        i += max(length, 2)
    return mss, ts


def analyze(path, delay_ms):
    packets = list(read_packets(path))
    syn = next(p for p in packets if p[3] & 0x02 and not p[3] & 0x10)
    client = syn[1]
    mss, ts = syn_mss(syn[5])
    mss = (mss or 1460) - (12 if ts else 0)

    data = [p for p in packets if p[4] > 0]
    client_data = [p for p in data if p[1] == client]
    server_data_all = [p for p in data if p[1] != client]
    if not client_data or not server_data_all:
        raise SystemExit("no handshake data in capture")
    first_server = server_data_all[0][0]
    # The client's Finished is its first data packet after the server's first data.
    finished = next(p for p in client_data if p[0] > first_server)
    hello = [p for p in client_data if p[0] < first_server]
    server = [p for p in server_data_all if p[0] < finished[0]]

    gap = delay_ms / 1000 / 2
    bursts = 1
    for prev, cur in zip(server, server[1:]):
        if cur[0] - prev[0] > gap:
            bursts += 1

    c2s = sum(p[4] for p in hello) + finished[4]
    s2c = sum(p[4] for p in server)
    seg = lambda ps: sum(math.ceil(p[4] / mss) for p in ps)
    return [mss, c2s, s2c, seg(hello) + seg([finished]), seg(server), bursts]


def main():
    args = [a for a in sys.argv[1:] if a != "--header"]
    if "--header" in sys.argv:
        print(HEADER)
    if len(args) != 2:
        raise SystemExit(__doc__)
    print(",".join(str(v) for v in analyze(args[0], float(args[1]))))


if __name__ == "__main__":
    main()
