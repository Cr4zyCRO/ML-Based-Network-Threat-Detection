#!/usr/bin/env bash
set -euo pipefail
DATA="$HOME/honeypot-data"
mkdir -p "$DATA/pcap" "$DATA/cowrie"
rsync -av nids-vps:/var/lib/honeypot/pcap/ "$DATA/pcap/"
rsync -av --include='cowrie.json*' --exclude='*' nids-vps:/home/cowrie/honeypot/var/log/cowrie/ "$DATA/cowrie/"
