# net-mapper

A Python tool that scans my home network with Nmap, lists every connected device (IP, MAC address, vendor), saves each scan to a timestamped CSV, and flags devices that joined or left since the last scan.

## Requirements
- Python 3
- Nmap (with Npcap on Windows)
- python-nmap (`pip install python-nmap`)

## Usage
Run as administrator:

    python net_scan.py

## Roadmap
- [x] Stage 1: device inventory + CSV export
- [x] Stage 2: alert on new devices between scans
- [ ] Stage 3: AI-generated security summary

Note: phones often use randomized private MAC addresses, so they can show up as "new" after reconnecting.

Only scan networks you own or have permission to scan.
