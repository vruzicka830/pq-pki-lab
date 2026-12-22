"""Merge the container and host rows, filling in missing groups from the nginx log."""

import argparse
import csv
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csvrow import FIELDS  # noqa: E402


def read_rows(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return [], None
    with open(path, newline="") as handle:
        reader = csv.DictReader(handle)
        return list(reader), reader.fieldnames


def group_from_log(lines, request_id):
    for line in lines:
        if f"id={request_id} " in line or f"id={request_id}\"" in line:
            match = re.search(r"group=(\S+)", line)
            if match:
                return match.group(1)
    return ""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    parser.add_argument("--nginx-log", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--offers-out", required=True)
    args = parser.parse_args()

    with open(args.nginx_log, errors="replace") as handle:
        log_lines = handle.readlines()

    rows = []
    for name in ("container.csv", "host.csv"):
        found, _ = read_rows(os.path.join(args.dir, name))
        rows.extend(found)
    for row in rows:
        if row["result"] == "connected" and not row["group"] and row["request_id"]:
            group = group_from_log(log_lines, row["request_id"])
            if group:
                row["group"] = group
                note = "group from the nginx access log"
                row["notes"] = f"{row['notes']}. {note}" if row["notes"] else note
    with open(args.out, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    offers, fields = [], None
    for name in ("container-offers.csv", "host-offers.csv"):
        found, names = read_rows(os.path.join(args.dir, name))
        offers.extend(found)
        fields = fields or names
    if fields:
        with open(args.offers_out, "w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(offers)
    print(f"Wrote {len(rows)} rows to {args.out} and {len(offers)} rows to {args.offers_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
