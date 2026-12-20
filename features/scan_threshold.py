import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timezone

WINDOW_SECONDS = 10
PORT_THRESHOLD = 100

def load_events(log_file):
    """Read a Zeek conn.log (JSON format) and yield (timestamp, source, destination_port)."""

    with open(log_file, 'r') as file:
        for line in file:
            if not line.strip():
                continue
            
            record = json.loads(line)
            timestamp = record.get('ts')
            source = record.get("id.orig_h")
            destination_port = record.get("id.resp_p")

            if source is None or destination_port is None or timestamp is None:
                continue

            yield (float(timestamp), source, int(destination_port))

def detect_scans(events, window=WINDOW_SECONDS, threshold=PORT_THRESHOLD):
    """Sliding-window port-scan detector
    
    events: iterable of (timestamp, source, destination_port).
    Returns one alert per source: when the threshold was first exceeded
    and the highest number of unique ports seen inside one window.
    """

    by_source = defaultdict(list)

    for timestamp, source, destination_port in events:
        by_source[source].append((timestamp, destination_port))

    alerts = []
    for source, items in by_source.items():
        items.sort()
        recent = deque() # (timestamp, destination_port) pairs currently inside the window
        counts = {}      # destination_port -> count of occurrences inside the window
        first_timestamp = None
        peak = 0

        for timestamp, destination_port in items:
            recent.append((timestamp, destination_port))
            counts[destination_port] = counts.get(destination_port, 0) + 1

            while recent and recent[0][0] < timestamp - window:
                _, old_port = recent.popleft()
                counts[old_port] -= 1
                if counts[old_port] == 0:
                    del counts[old_port]
            
            unique = len(counts)
            
            if unique > threshold:
                if first_timestamp is None:
                    first_timestamp = timestamp
                peak = max(peak, unique)

        if first_timestamp is not None:
            alerts.append(
                {"source": source,
                 "first_timestamp": first_timestamp,
                 "peak_unique_ports": peak}
            )

    return alerts

def main():
    if len(sys.argv) !=2:
        print("Usage: python scan_threshold.py <conn.log>")
        sys.exit(1)
    
    alerts = detect_scans(load_events(sys.argv[1]))

    if not alerts:
        print("[OK] No port scans detected.")
    for a in alerts:
        when = datetime.fromtimestamp(a["first_timestamp"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        print(
            f"[ALERT] Source: {a['source']} | First alert (UTC): {when} | "
            f"Peak unique ports in {WINDOW_SECONDS}s: {a['peak_unique_ports']}"
        )

if __name__ == "__main__":
    main()