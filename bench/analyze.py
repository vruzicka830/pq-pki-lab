"""Turn the bench CSVs into LaTeX tables and PDF figures.

Usage: python3 analyze.py <results folder>
"""

import csv
import os
import statistics
import sys
from collections import defaultdict
from pathlib import Path

PROFILES = ["rsa", "ecdsa", "mldsa-a", "mldsa-b"]
GROUPS = ["X25519", "X25519MLKEM768"]

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600"]
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e5e5e5"
MARKERS = ["o", "s", "^", "D"]


def read(folder, name):
    path = folder / name
    if not path.exists():
        print(f"skipping {name}: not found")
        return None
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def n(x):
    return f"{int(round(float(x))):,}"


def tt(name):
    return r"\texttt{" + name + "}"


def write_table(folder, name, columns, rows):
    lines = [r"\begin{tabular}{" + columns + "}", r"\toprule"]
    lines += rows
    lines += [r"\bottomrule", r"\end{tabular}", ""]
    out = folder / "tables" / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines))
    print(f"wrote {out}")


def network(folder):
    rows = read(folder, "network.csv") or []
    values = {r["key"]: r["value"] for r in rows}
    mss = int(values.get("mss", 1448))
    initcwnd = int(values.get("server_initcwnd", values.get("client_initcwnd", 10)))
    return mss, initcwnd


def cert_sizes(folder):
    rows = read(folder, "cert-sizes.csv")
    if rows is None:
        return
    by = {(r["profile"], r["tier"]): r for r in rows}
    body = [
        r"Profile & Root & Issuing CA & Leaf & Leaf (B) & Issuing CA (B) & Chain sent (B) \\",
        r"\midrule",
    ]
    for p in PROFILES:
        if (p, "leaf") not in by:
            continue
        alg = lambda t: by[(p, t)]["key_algorithm"]
        size = lambda t: n(by[(p, t)]["cert_der_bytes"])
        body.append(
            f"{tt(p)} & {alg('root')} & {alg('issuing')} & {alg('leaf')} & "
            f"{size('leaf')} & {size('issuing')} & {size('chain')} \\\\"
        )
    write_table(folder, "cert-sizes.tex", "@{}llllrrr@{}", body)


def handshake_bytes(folder, mss, initcwnd):
    rows = read(folder, "handshake-bytes.csv")
    if rows is None:
        return
    body = [
        r"Profile & Group & Client to server (B) & Server to client (B) & Server segments & Round trips \\",
        r"\midrule",
    ]
    for r in rows:
        body.append(
            f"{tt(r['profile'])} & {r['group']} & {n(r['tcp_payload_c2s'])} & "
            f"{n(r['tcp_payload_s2c'])} & {r['segments_s2c']} & {r['server_flight_round_trips']} \\\\"
        )
    write_table(folder, "handshake-bytes.tex", "@{}llrrrr@{}", body)

    # Figure: the server's first flight in bytes and in TCP segments. The window
    # counts segments, and TLS records don't fill every segment, so a flight
    # under 10 x MSS bytes can still need more than 10 segments.
    import matplotlib.pyplot as plt

    flight = {(r["profile"], r["group"]): r for r in rows}
    profiles = [p for p in PROFILES if any((p, g) in flight for g in GROUPS)]
    fig, axes = plt.subplots(1, 2, figsize=(6.0, 3.0))
    width, gap = 0.36, 0.02
    for ax, column, scale, label in (
        (axes[0], "tcp_payload_s2c", 1000, "Server's first flight (kB)"),
        (axes[1], "segments_s2c", 1, "Server's first flight (TCP segments)"),
    ):
        for i, g in enumerate(GROUPS):
            xs = [k + (i - 0.5) * (width + gap) for k in range(len(profiles))]
            ys = [int(flight[(p, g)][column]) / scale if (p, g) in flight else 0 for p in profiles]
            ax.bar(xs, ys, width=width, color=SERIES[i], label=g, zorder=3)
        ax.set_xticks(range(len(profiles)), profiles)
        ax.set_ylabel(label)
        style(ax)
    axes[1].axhline(initcwnd, color=TEXT_2, linewidth=1.5, linestyle=(0, (6, 4)), zorder=4)
    # The label sits over the short classical bars, clear of the tall ML-DSA ones.
    axes[1].text(-0.45, initcwnd + 0.25, f"Initial window: {initcwnd}",
                 ha="left", va="bottom", color=TEXT_2, fontsize=8)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, frameon=False, fontsize=8, loc="upper left", ncol=2, labelcolor=TEXT)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    save(fig, folder / "figures" / "first-flight.pdf", layout=False)


def handshake_time(folder):
    rows = read(folder, "handshake-time.csv")
    if rows is None:
        return
    ms = defaultdict(list)
    for r in rows:
        key = (r["profile"], r["group"], int(r["rtt_ms"]))
        ms[key].append((float(r["time_appconnect"]) - float(r["time_connect"])) * 1000)
    rtts = sorted({k[2] for k in ms})

    def stats(xs):
        p95 = statistics.quantiles(xs, n=20, method="inclusive")[18] if len(xs) > 1 else xs[0]
        return statistics.median(xs), p95

    header = "Profile & Group & " + " & ".join(
        rf"\multicolumn{{2}}{{c}}{{{t} ms added}}" for t in rtts
    ) + r" \\"
    sub = " & & " + " & ".join("Median & p95" for _ in rtts) + r" \\"
    rules = " ".join(rf"\cmidrule(lr){{{3 + 2 * i}-{4 + 2 * i}}}" for i in range(len(rtts)))
    body = [header, rules, sub, r"\midrule"]
    for p in PROFILES:
        for g in GROUPS:
            if (p, g, rtts[0]) not in ms:
                continue
            cells = []
            for t in rtts:
                med, p95 = stats(ms[(p, g, t)])
                cells += [f"{med:.1f}", f"{p95:.1f}"]
            body.append(f"{tt(p)} & {g} & " + " & ".join(cells) + r" \\")
    write_table(folder, "handshake-time.tex", "@{}ll" + "rr" * len(rtts) + "@{}", body)

    # Figure: median handshake time against added round-trip time, one panel per group.
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(6.0, 3.0), sharey=True)
    for ax, g in zip(axes, GROUPS):
        for i, p in enumerate(PROFILES):
            if (p, g, rtts[0]) not in ms:
                continue
            ys = [stats(ms[(p, g, t)])[0] for t in rtts]
            # Lines that coincide stay apart through their markers as well as their colors.
            ax.plot(rtts, ys, color=SERIES[i], linewidth=2, marker=MARKERS[i], markersize=6,
                    markeredgecolor="white", markeredgewidth=1, label=p, zorder=3)
        ax.set_title(g, fontsize=9, color=TEXT)
        ax.set_xticks(rtts)
        ax.set_xlabel("Added round-trip time (ms)")
        style(ax)
    axes[0].set_ylabel("Median handshake time (ms)")
    axes[0].legend(frameon=False, fontsize=8, loc="upper left", labelcolor=TEXT)
    save(fig, folder / "figures" / "handshake-time.pdf")


def speed(folder):
    rows = read(folder, "speed.csv")
    if rows is None:
        return
    ops = defaultdict(dict)
    for r in rows:
        ops[r["algorithm"]][r["operation"]] = float(r["ops_per_sec"])
    order = ["ECDSA-P-256", "ECDSA-P-384", "RSA-2048", "RSA-4096", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    body = [r"Algorithm & Signatures per second & Verifications per second \\", r"\midrule"]
    for a in order:
        if "sign" in ops.get(a, {}):
            body.append(f"{a} & {n(ops[a]['sign'])} & {n(ops[a]['verify'])} \\\\")
    write_table(folder, "speed-signatures.tex", "@{}lrr@{}", body)
    body = [r"Algorithm & Operation & Per second \\", r"\midrule"]
    for a in ("ML-KEM-768", "X25519"):
        for op, v in ops.get(a, {}).items():
            body.append(f"{a} & {op} & {n(v)} \\\\")
    write_table(folder, "speed-key-exchange.tex", "@{}llr@{}", body)


def style(ax):
    ax.grid(axis="y", color=GRID, linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(TEXT_2)
    ax.tick_params(colors=TEXT_2, labelsize=8, length=0)
    ax.yaxis.label.set_color(TEXT)
    ax.xaxis.label.set_color(TEXT)
    ax.yaxis.label.set_size(9)
    ax.xaxis.label.set_size(9)
    ax.set_ylim(bottom=0)


def save(fig, path, layout=True):
    if layout:
        fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    print(f"wrote {path}")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    folder = Path(sys.argv[1])
    import matplotlib

    matplotlib.use("Agg")
    matplotlib.rcParams.update({"pdf.fonttype": 42, "font.size": 9, "text.color": TEXT})
    mss, initcwnd = network(folder)
    cert_sizes(folder)
    handshake_bytes(folder, mss, initcwnd)
    handshake_time(folder)
    speed(folder)
    uid, gid = os.environ.get("HOST_UID"), os.environ.get("HOST_GID")
    if uid and gid:
        paths = [folder / d for d in ("tables", "figures") if (folder / d).exists()]
        for path in paths + [*folder.glob("tables/*"), *folder.glob("figures/*")]:
            try:
                os.chown(path, int(uid), int(gid))
            except PermissionError:
                pass


if __name__ == "__main__":
    main()
