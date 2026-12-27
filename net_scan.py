"""Scan my home network, flag changes since the last scan, and get an AI security summary."""

import csv
import os
from datetime import datetime

import anthropic
import nmap

NETWORK = "192.168.1.0/24"
SCAN_FOLDER = "scans"
MODEL = "claude-haiku-5-5"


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
        writer.writerow(["ip", "mac", "vendor"])
        for device in devices:
            writer.writerow([device["ip"], device["mac"], device["vendor"]])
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
        A list of dictionaries, one per device, with ip, mac and vendor.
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


def ai_summary(devices, joined, gone):
    """Ask Claude for a short, plain-English security summary of the scan.

    Args:
        devices: All devices found in this scan.
        joined: Devices that are new since the last scan.
        gone: Devices that left since the last scan.

    Returns:
        The summary text from Claude.
    """
    lines = []
    lines.append("Devices on my home network right now:")
    for device in devices:
        lines.append(device["ip"] + "  " + device["mac"] + "  " + device["vendor"])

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

    prompt = (
        "You are helping me check my home network. Here is a scan "
        "(IP, MAC address, vendor). Write a short summary in plain "
        "English for a beginner: group the devices by type, point out "
        "anything that looks unusual or worth checking (unknown vendors, "
        "randomized MACs, new devices), and give 2-3 simple security "
        "tips for this network. Keep it under 200 words.\n\n"
        + "\n".join(lines)
    )

    client = anthropic.Anthropic()
    message = client.messages.create(
        model=MODEL,
        max_tokens=2000,
        messages=[{"role": "user", "content": prompt}],
    )
    summary = ""
    for block in message.content:
        if block.type == "text":
            summary = summary + block.text
    return summary


def main():
    """Run the scan, compare it, save it, and print an AI summary."""
    previous_path = get_latest_scan()

    print("Scanning " + NETWORK + " ...")
    devices = scan_network(NETWORK)
    print("Found " + str(len(devices)) + " devices.")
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
        print(ai_summary(devices, joined, gone))


if __name__ == "__main__":
    main()
