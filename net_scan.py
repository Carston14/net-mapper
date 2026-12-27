"""Scan my home network, check open ports, flag changes, and get an AI security summary."""

import csv
import os
import sys
from datetime import datetime

import anthropic
import nmap

NETWORK = "192.168.1.0/24"
SCAN_FOLDER = "scans"
KNOWN_FILE = "known_devices.csv"
MODEL = "claude-haiku-5-5"

RISKY_PORTS = {
    21: "FTP - sends files and passwords unencrypted",
    23: "Telnet - remote login with no encryption",
    445: "SMB - Windows file sharing, a common attack target",
    3389: "RDP - remote desktop, often targeted by attackers",
    5900: "VNC - remote screen control, often weakly protected",
}


def scan_network(network):
    """Ping-scan the network and return a list of devices.

    Args:
        network: The address range to scan, like "192.168.1.0/24".

    Returns:
        A list of dictionaries, one per device, with ip, mac and vendor.
    """
    scanner = nmap.PortScanner()
    scanner.scan(hosts=network, arguments="-sn")

    devices = []
    for ip in scanner.all_hosts():
        addresses = scanner[ip]["addresses"]
        mac = addresses.get("mac", "unknown")
        vendor = scanner[ip]["vendor"].get(mac, "unknown")
        if mac == "unknown":
            vendor = "this computer (running the scan)"
        devices.append({"ip": ip, "mac": mac, "vendor": vendor})
    return devices


def scan_ports(devices):
    """Check the 100 most common ports on every device and add what's open.

    Args:
        devices: The list of device dictionaries from scan_network.
            Each one gets a new "ports" entry, like "80/http 443/https".
    """
    ips = []
    for device in devices:
        ips.append(device["ip"])

    scanner = nmap.PortScanner()
    scanner.scan(hosts=" ".join(ips), arguments="-F -T4")

    for device in devices:
        ip = device["ip"]
        open_ports = []
        if ip in scanner.all_hosts() and "tcp" in scanner[ip]:
            for port in scanner[ip]["tcp"]:
                info = scanner[ip]["tcp"][port]
                if info["state"] == "open":
                    open_ports.append(str(port) + "/" + info["name"])
        device["ports"] = " ".join(open_ports)


def find_risky_ports(devices):
    """List every open port that's on the RISKY_PORTS list.

    Args:
        devices: Devices that already have a "ports" entry.

    Returns:
        A list of warning strings, one per risky port found.
    """
    warnings = []
    for device in devices:
        for entry in device["ports"].split():
            port = int(entry.split("/")[0])
            if port in RISKY_PORTS:
                warnings.append(device["ip"] + " (" + device["vendor"] + ") port "
                                + str(port) + ": " + RISKY_PORTS[port])
    return warnings


def save_to_csv(devices):
    """Save the devices to a new CSV file named with the current time.

    Args:
        devices: The list of device dictionaries from scan_network.

    Returns:
        The path of the CSV file that was written.
    """
    if not os.path.exists(SCAN_FOLDER):
        os.makedirs(SCAN_FOLDER)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
    path = os.path.join(SCAN_FOLDER, "scan_" + timestamp + ".csv")

    with open(path, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["ip", "mac", "vendor", "ports", "name"])
        for device in devices:
            writer.writerow([device["ip"], device["mac"], device["vendor"],
                             device["ports"], device["name"]])
    return path


def get_latest_scan():
    """Find the most recent scan file in the scans folder.

    Returns:
        The path of the newest scan CSV, or None if there are no scans yet.
    """
    if not os.path.exists(SCAN_FOLDER):
        return None

    files = []
    for name in os.listdir(SCAN_FOLDER):
        if name.startswith("scan_") and name.endswith(".csv"):
            files.append(name)

    if len(files) == 0:
        return None

    files.sort()
    return os.path.join(SCAN_FOLDER, files[-1])


def load_scan(path):
    """Read a saved scan CSV back into a list of devices.

    Args:
        path: The path of the scan CSV.

    Returns:
        A list of dictionaries, one per device, with ip, mac and vendor
        (and ports, for newer scans).
    """
    devices = []
    with open(path, newline="") as file:
        reader = csv.DictReader(file)
        for row in reader:
            devices.append(row)
    return devices


def device_key(device):
    """Pick the value used to tell devices apart.

    Args:
        device: One device dictionary.

    Returns:
        The MAC address, or the IP if the MAC is unknown.
    """
    if device["mac"] == "unknown":
        return device["ip"]
    return device["mac"]


def load_known():
    """Read the known-devices list.

    Returns:
        A dictionary that maps each device's id (MAC, or IP if the MAC is
        unknown) to the name you gave it. Empty if the file doesn't exist.
    """
    known = {}
    if not os.path.exists(KNOWN_FILE):
        return known

    with open(KNOWN_FILE, newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            known[row["id"]] = row["name"]
    return known


def create_known_file(devices):
    """Start a known-devices list from the devices in this scan.

    Each device gets its vendor as a starting name, which you can edit
    in Notepad or Excel (for example "LG Electronics" to "Living room TV").

    Args:
        devices: The list of device dictionaries from scan_network.
    """
    with open(KNOWN_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["id", "name"])
        for device in devices:
            writer.writerow([device_key(device), device["vendor"]])


def label_devices(devices, known):
    """Add each device's name from the known list and find the unknown ones.

    Args:
        devices: The list of device dictionaries from scan_network.
            Each one gets a "name" entry ("" if it isn't on the list).
        known: The dictionary from load_known.

    Returns:
        A list of devices that are not on the known list.
    """
    unknown = []
    for device in devices:
        key = device_key(device)
        if key in known:
            device["name"] = known[key]
        else:
            device["name"] = ""
            unknown.append(device)
    return unknown


def compare_scans(old_devices, new_devices):
    """Find devices that joined or left since the last scan.

    Args:
        old_devices: Devices from the previous scan.
        new_devices: Devices from the current scan.

    Returns:
        Two lists: devices that are new, and devices that are gone.
    """
    old_keys = []
    for device in old_devices:
        old_keys.append(device_key(device))

    new_keys = []
    for device in new_devices:
        new_keys.append(device_key(device))

    joined = []
    for device in new_devices:
        if device_key(device) not in old_keys:
            joined.append(device)

    gone = []
    for device in old_devices:
        if device_key(device) not in new_keys:
            gone.append(device)

    return joined, gone


def print_devices(title, devices):
    """Print a heading and one line per device.

    Args:
        title: The heading to print.
        devices: The list of device dictionaries to print.
    """
    print(title)
    for device in devices:
        print("  " + device["ip"] + "  " + device["mac"] + "  " + device["vendor"])


def ai_summary(devices, joined, gone, warnings, unknown):
    """Ask Claude for a short, plain-English security summary of the scan.

    Args:
        devices: All devices found in this scan.
        joined: Devices that are new since the last scan.
        gone: Devices that left since the last scan.
        warnings: Risky open ports found by find_risky_ports.
        unknown: Devices that aren't on the known-devices list.

    Returns:
        The summary text from Claude.
    """
    lines = []
    lines.append("Devices on my home network right now (IP, MAC, vendor, my name for it, open ports):")
    for device in devices:
        ports = device["ports"]
        if ports == "":
            ports = "none"
        name = device["name"]
        if name == "":
            name = "NOT ON MY KNOWN LIST"
        lines.append(device["ip"] + "  " + device["mac"] + "  " + device["vendor"]
                     + "  [" + name + "]  open: " + ports)

    lines.append("")
    lines.append("New since last scan:")
    if len(joined) == 0:
        lines.append("none")
    for device in joined:
        lines.append(device["ip"] + "  " + device["mac"] + "  " + device["vendor"])

    lines.append("")
    lines.append("Gone since last scan:")
    if len(gone) == 0:
        lines.append("none")
    for device in gone:
        lines.append(device["ip"] + "  " + device["mac"] + "  " + device["vendor"])

    lines.append("")
    lines.append("Risky open ports:")
    if len(warnings) == 0:
        lines.append("none")
    for warning in warnings:
        lines.append(warning)

    prompt = (
        "You are helping me check my home network. Here is a scan "
        "(IP, MAC address, vendor, open ports). Write a short summary in "
        "plain English for a beginner: group the devices by type, explain "
        "any risky open ports and how to close them, point out anything "
        "unusual (devices not on my known list, randomized MACs, new devices), and give "
        "2-3 simple security tips for this network. Keep it under 250 words.\n\n"
        + "\n".join(lines)
    )

    client = anthropic.Anthropic()
    message = client.messages.create(
        model=MODEL,
        max_tokens=4000,
        messages=[{"role": "user", "content": prompt}],
    )
    summary = ""
    for block in message.content:
        if block.type == "text":
            summary = summary + block.text
    return summary


def main():
    """Run the scans, compare, save, and print an AI summary.

    Scans NETWORK by default. To scan a different range, run:
        python net_scan.py 192.168.0.0/24
    """
    previous_path = get_latest_scan()

    network = NETWORK
    if len(sys.argv) > 1:
        network = sys.argv[1]

    print("Scanning " + network + " ...")
    devices = scan_network(network)
    print("Found " + str(len(devices)) + " devices.")
    print("Checking open ports (this can take a minute) ...")
    scan_ports(devices)
    print()

    print("Open ports:")
    for device in devices:
        if device["ports"] != "":
            print("  " + device["ip"] + "  " + device["vendor"] + "  " + device["ports"])
    print()

    known = load_known()
    if len(known) == 0:
        create_known_file(devices)
        known = load_known()
        print("Created " + KNOWN_FILE + " with all " + str(len(devices)) + " devices.")
        print("Open it and rename them (like \"LG Electronics\" to \"Living room TV\").")
        print("From now on, anything not on that list gets flagged.")
        print()
    unknown = label_devices(devices, known)
    if len(unknown) == 0:
        print("All devices are on your known list.")
    else:
        print_devices("NOT ON YOUR KNOWN LIST (" + str(len(unknown)) + "):", unknown)
    print()

    warnings = find_risky_ports(devices)
    if len(warnings) == 0:
        print("No risky ports found.")
    else:
        print("RISKY PORTS (" + str(len(warnings)) + "):")
        for warning in warnings:
            print("  " + warning)
    print()

    joined = []
    gone = []
    if previous_path is None:
        print("First scan, nothing to compare yet.")
    else:
        old_devices = load_scan(previous_path)
        joined, gone = compare_scans(old_devices, devices)
        print("Compared to " + previous_path + ":")
        if len(joined) == 0 and len(gone) == 0:
            print("No changes.")
        if len(joined) > 0:
            print_devices("NEW devices (" + str(len(joined)) + "):", joined)
        if len(gone) > 0:
            print_devices("GONE devices (" + str(len(gone)) + "):", gone)

    path = save_to_csv(devices)
    print()
    print("Saved to " + path)

    if os.environ.get("ANTHROPIC_API_KEY") is None:
        print()
        print("No ANTHROPIC_API_KEY set, skipping the AI summary.")
    else:
        print()
        print("Asking Claude for a security summary...")
        print()
        summary = ai_summary(devices, joined, gone, warnings, unknown)
        print(summary)

        summary_path = os.path.join(SCAN_FOLDER, "latest_summary.txt")
        with open(summary_path, "w", encoding="utf-8") as file:
            file.write(summary)


if __name__ == "__main__":
    main()
