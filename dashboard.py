"""Show my latest network scan as a web page I can open on my phone."""

import html
import os

from flask import Flask

import net_scan

app = Flask(__name__)

PAGE_TOP = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Net Mapper</title>
<style>
body { font-family: -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 16px;
       background: #0f172a; color: #e2e8f0; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 24px 0 8px; }
.sub { color: #94a3b8; font-size: 13px; }
.stats { display: flex; gap: 8px; margin-top: 12px; }
.stat { flex: 1; background: #1e293b; border-radius: 10px; padding: 10px; text-align: center; }
.num { font-size: 22px; font-weight: 700; }
.card { background: #1e293b; border-radius: 10px; padding: 12px; margin-bottom: 8px; }
.risky { border-left: 4px solid #ef4444; }
.new { border-left: 4px solid #22c55e; }
.ip { font-weight: 600; }
.vendor { color: #94a3b8; font-size: 14px; }
.ports { font-family: monospace; font-size: 13px; margin-top: 4px; }
.tag { font-size: 12px; font-weight: 600; margin-left: 6px; }
.red { color: #f87171; }
.green { color: #4ade80; }
.summary { white-space: pre-wrap; font-size: 14px; line-height: 1.5; }
</style>
</head>
<body>
"""

PAGE_BOTTOM = "</body>\n</html>\n"


def get_scan_files():
    """List the scan CSV file names, oldest first.

    Returns:
        A sorted list of file names like "scan_2026-12-27_17-22.csv".
    """
    if not os.path.exists(net_scan.SCAN_FOLDER):
        return []

    files = []
    for name in os.listdir(net_scan.SCAN_FOLDER):
        if name.startswith("scan_") and name.endswith(".csv"):
            files.append(name)
    files.sort()
    return files


def is_risky(device):
    """Check whether a device has any port from the RISKY_PORTS list open.

    Args:
        device: One device dictionary from a scan CSV.

    Returns:
        True if a risky port is open, otherwise False.
    """
    ports = device.get("ports") or ""
    for entry in ports.split():
        port = int(entry.split("/")[0])
        if port in net_scan.RISKY_PORTS:
            return True
    return False


def format_summary(text):
    """Turn Claude's **bold** markers into real bold text for the web page.

    Args:
        text: The AI summary text.

    Returns:
        HTML with the text escaped and **bold** parts wrapped in <b> tags.
    """
    parts = html.escape(text).split("**")
    result = ""
    for i in range(len(parts)):
        if i % 2 == 1:
            result = result + "<b>" + parts[i] + "</b>"
        else:
            result = result + parts[i]
    return result


def device_card(device, is_new, known):
    """Build the HTML for one device.

    Args:
        device: One device dictionary from a scan CSV.
        is_new: True if the device joined since the previous scan.
        known: The known-devices dictionary from net_scan.load_known.

    Returns:
        An HTML string for the device's card.
    """
    css = "card"
    tags = ""
    if is_risky(device):
        css = css + " risky"
        tags = tags + '<span class="tag red">RISKY PORT</span>'
    if is_new:
        css = css + " new"
        tags = tags + '<span class="tag green">NEW</span>'

    title = device["vendor"]
    key = net_scan.device_key(device)
    if key in known:
        title = known[key]
        if known[key] != device["vendor"]:
            title = known[key] + " (" + device["vendor"] + ")"
    elif len(known) > 0:
        css = css + " risky"
        tags = tags + '<span class="tag red">UNKNOWN DEVICE</span>'

    ports = device.get("ports") or ""
    if ports == "":
        ports = "no open ports found"

    return ('<div class="' + css + '">'
            + '<div class="ip">' + html.escape(device["ip"]) + tags + "</div>"
            + '<div class="vendor">' + html.escape(title) + "</div>"
            + '<div class="ports">' + html.escape(ports) + "</div>"
            + "</div>\n")


@app.route("/")
def home():
    """Show the newest scan, what changed, and the AI summary."""
    files = get_scan_files()
    if len(files) == 0:
        return (PAGE_TOP + "<h1>Net Mapper</h1>"
                + "<p>No scans yet. Run net_scan.py first.</p>" + PAGE_BOTTOM)

    latest = files[-1]
    devices = net_scan.load_scan(os.path.join(net_scan.SCAN_FOLDER, latest))

    joined = []
    gone = []
    if len(files) > 1:
        old_devices = net_scan.load_scan(os.path.join(net_scan.SCAN_FOLDER, files[-2]))
        joined, gone = net_scan.compare_scans(old_devices, devices)

    known = net_scan.load_known()

    joined_keys = []
    for device in joined:
        joined_keys.append(net_scan.device_key(device))

    risky_count = 0
    for device in devices:
        if is_risky(device):
            risky_count = risky_count + 1

    scan_time = latest[5:15] + " at " + latest[16:21].replace("-", ":")

    page = PAGE_TOP
    page = page + "<h1>Net Mapper</h1>\n"
    page = page + '<div class="sub">Last scan: ' + html.escape(scan_time) + "</div>\n"
    page = page + '<div class="stats">'
    page = page + '<div class="stat"><div class="num">' + str(len(devices)) + "</div>devices</div>"
    page = page + '<div class="stat"><div class="num green">' + str(len(joined)) + "</div>new</div>"
    page = page + '<div class="stat"><div class="num red">' + str(risky_count) + "</div>risky</div>"
    page = page + "</div>\n"

    summary_path = os.path.join(net_scan.SCAN_FOLDER, "latest_summary.txt")
    if os.path.exists(summary_path):
        with open(summary_path, encoding="utf-8") as file:
            summary = file.read()
        page = page + "<h2>AI summary</h2>\n"
        page = page + '<div class="card summary">' + format_summary(summary) + "</div>\n"

    page = page + "<h2>Devices</h2>\n"
    for device in devices:
        is_new = net_scan.device_key(device) in joined_keys
        page = page + device_card(device, is_new, known)

    if len(gone) > 0:
        page = page + "<h2>Gone since last scan</h2>\n"
        for device in gone:
            page = page + device_card(device, False, known)

    page = page + PAGE_BOTTOM
    return page


if __name__ == "__main__":
    print("Open this on your phone (same Wi-Fi): http://<this computer's IP>:5000")
    app.run(host="0.0.0.0", port=5000)
