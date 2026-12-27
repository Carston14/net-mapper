# net-mapper

A Python tool that scans my home network with Nmap, lists every connected device (IP, MAC address, vendor), checks the 100 most common ports on each one and flags risky services, saves each scan to a timestamped CSV, flags devices that joined or left since the last scan, and uses the Claude API to write a plain-English security summary.

## Requirements
- Python 3
- Nmap (with Npcap on Windows)
- python-nmap, anthropic and flask (`pip install python-nmap anthropic flask`)
- An Anthropic API key (optional, for the AI summary)

## Setup
Save your API key as an environment variable (never put it in the code):

    setx ANTHROPIC_API_KEY "your-key-here"

Then open a new terminal. Without a key, the scan still runs and the AI summary is skipped.

## Usage
Run as administrator:

    python net_scan.py

### Dashboard
After a scan, start the dashboard:

    python dashboard.py

Then open `http://<this computer's IP>:5000` on any phone or laptop on the same Wi-Fi. It shows device counts, new devices, risky ports and the latest AI summary. It's meant for your home network only. There's no login, so don't expose it to the internet.

## Roadmap
- [x] Stage 1: device inventory + CSV export
- [x] Stage 2: alert on new devices between scans
- [x] Stage 3: AI-generated security summary
- [x] Stage 4: port scanning + risky port warnings (FTP, Telnet, SMB, RDP, VNC)
- [x] Stage 5: phone-friendly web dashboard (Flask)

Notes:
- Nmap guesses service names from port numbers, so a label can be wrong (e.g. 8009 shows as "ajp13" but is often used for casting on smart devices).
- The AI summary can get small details (like device counts) wrong, so the printed list and CSV are the source of truth.
- Phones often use randomized private MAC addresses, so they can show up as "new" after reconnecting.
- The computer running the scan shows no MAC address, so it's labeled "this computer".

Only scan networks you own or have permission to scan.
