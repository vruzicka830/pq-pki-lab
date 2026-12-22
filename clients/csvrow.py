"""Append one row to a client matrix CSV."""

import csv
import os
import sys

FIELDS = [
    "location", "client", "client_version", "tls_library", "endpoint", "port",
    "result", "group", "certificate", "error", "request_id", "notes",
]


def main():
    path, values = sys.argv[1], sys.argv[2:]
    if len(values) != len(FIELDS):
        sys.exit(f"csvrow.py: expected {len(FIELDS)} values, got {len(values)}")
    new_file = not os.path.exists(path) or os.path.getsize(path) == 0
    with open(path, "a", newline="") as handle:
        writer = csv.writer(handle)
        if new_file:
            writer.writerow(FIELDS)
        writer.writerow(" ".join(v.split()) for v in values)


if __name__ == "__main__":
    main()
