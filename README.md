# net-mapper

A Python tool that scans my home network with Nmap and lists every connected device (IP, MAC address, vendor), saving each scan to a timestamped CSV.

## Requirements
- Python 3
- Nmap (with Npcap on Windows)
- python-nmap (`pip install python-nmap`)

## Usage
Run as administrator:

    python net_scan.py

## Roadmap
- [x] Stage 1: device inventory + CSV export
- [ ] Stage 2: alert on new devices between scans
- [ ] Stage 3: AI-generated security summary

Only scan networks you own or have permission to scan.
