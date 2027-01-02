import json
import sys
from pathlib import Path

import polars as pl

LOGIN_EVENTS = {"cowrie.login.success", "cowrie.login.failed"}

def load_logins(folder):
    """Read all Cowrie JSON logs in a folder and retzurn the login attempts"""
    rows = []
    for path in sorted(Path(folder).glob("cowrie.json*")):
        with open(path, encoding="utf-8", errors="replace") as file:
            for line in file:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue # the newest line can be half written
                if event.get("eventid") in LOGIN_EVENTS:
                    rows.append(
                        {
                            "time": event["timestamp"],
                            "source": event["src_ip"],
                            "username": str(event.get("username", "")),
                            "password": str(event.get("password", "")),
                        }
                    )
    schema = {
        "time": pl.String,
        "source": pl.String,
        "username": pl.String,
        "password": pl.String
    }

    return pl.DataFrame(rows, schema=schema)

def load_own_ips(folder):
    """Read my own IP addresses (one per line), so my tests are not counted as attacks"""
    path = Path(folder).parent / "my_ips.txt"
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text().splitlines() if line.strip()]

def summarize_sources(logins):
    """One row per source: how often it tried, and with how many passwords."""
    return (
        logins.group_by("source")
        .agg(
            pl.len().alias("attempts"),
            pl.col("username").n_unique().alias("usernames"),
            pl.col("password").n_unique().alias("passwords"),
            pl.col("time").min().str.slice(0,19).alias("first_seen"),
            pl.col("time").max().str.slice(0,19).alias("last_seen"),
        )
        .sort("attempts", descending=True)
    )

def main():
    if len(sys.argv) < 2:
        print("Usage: python cowrie_summary.py <folder with cowrie.json files>")
        sys.exit(1)

    folder = sys.argv[1]
    logins = load_logins(folder)
    own_ips = load_own_ips(folder)
    logins = logins.filter(~pl.col("source").is_in(own_ips))
    print(f"Login attempts: {logins.height} from {logins['source'].n_unique()} sources")

    if logins.is_empty():
        return

    print(summarize_sources(logins).head(10))
    print(logins["username"].value_counts(sort=True).head(10))


if __name__ == "__main__":
    main()