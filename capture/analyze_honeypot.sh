#!/usr/bin/env bash
set -euo pipefail
DATA="$HOME/honeypot-data"
mkdir -p "$DATA/zeek"

# Join all hourly files into one
mergecap -F pcap -w "$DATA/merged.pcap" "$DATA"/pcap/*.pcap

# Turn packets into connection logs
docker run --rm -v "$DATA":/data -w /data/zeek zeek/zeek \
  zeek -C -r /data/merged.pcap LogAscii::use_json=T

# Summarise and run the detector
cd "$HOME/thesis"
uv run python features/explore_conn.py "$DATA/zeek/conn.log"
uv run python features/scan_threshold.py "$DATA/zeek/conn.log"
