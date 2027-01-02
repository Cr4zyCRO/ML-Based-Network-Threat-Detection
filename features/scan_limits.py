import json
import sys
from pathlib import Path

import polars as pl

from scan_threshold import detect_scans

WINDOWS = {"10 s": 10, "1 min": 60, "10 min": 600, "1 h": 3600}
LIMITS = [3, 5, 10, 15, 20, 30, 50, 100]

def load_own_ips(data_folder):
    """Addresses that are mine (home and server). Their traffic is not an attack."""
    path = Path(data_folder) / "my_ips.txt"
    if not path.exists():
        return set()
    return {line.strip() for line in path.read_text().splitlines() if line.strip()}

def load_attempts(conn_log, own_ips):
    """Return (time, source, port) for every TCP connection attempt by stranger"""
    events = []

    with open(conn_log) as file:
        for line in file:
            record = json.loads(line)
            if record.get("proro") != "tcp":
                continue
            # "S" first in the history means: the source sent SYN
            if not record.get("history", "").startswith("S"):
                continue
            if record["id.orig_h"] in own_ips:
                continue
            events.append((float(record["ts"]), record["id.orig_h"], int(record["id.resp_p"])))
    
    return events

def main():
    if len(sys.argv) < 2:
        print("Usage: python scan_limits.py <honeypot-data folder>")
        sys.exit(1)

    data_folder = Path(sys.argv[1]).expanduser()
    events = load_attempts(data_folder / "zeek" / "conn.log", load_own_ips(data_folder))
    print(f"Connection attempts: {len(events)} from {len({e[1] for e in events})} sources")

    table = {"more than N ports": LIMITS}
    for name, seconds in WINDOWS.items():
        # threshold=0 gives the highest port count of every source
        peaks = [a["peak_unique_ports"] for a in detect_scans(events, seconds, threshold=0)]
        table[name] = [sum(peak > limit for peak in peaks) for limit in LIMITS]
        print("Number of sources the detector would report:")
        print(pl.DataFrame(table))

if __name__ == "__main__":
    main()