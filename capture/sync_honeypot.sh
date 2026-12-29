#!/usr/bin/env bash
set -euo pipefail
mkdir -p "$HOME/honeypot-data/pcap"
rsync -av nids-vps:/var/lib/honeypot/pcap/ "$HOME/honeypot-data/pcap/"
