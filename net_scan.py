"""Scan my home network, list every device, and save the results to CSV."""

import csv
import os
from datetime import datetime

import nmap

NETWORK = "192.168.1.0/24"
SCAN_FOLDER = "scans"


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


def main():
    """Run the scan, print the results, and save them."""
    print("Scanning " + NETWORK + " ...")
    devices = scan_network(NETWORK)
    print("Found " + str(len(devices)) + " devices:")
    print()
    for device in devices:
        print(device["ip"] + "  " + device["mac"] + "  " + device["vendor"])

    path = save_to_csv(devices)
    print()
    print("Saved to " + path)


if __name__ == "__main__":
    main()
