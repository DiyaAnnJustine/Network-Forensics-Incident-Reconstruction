from scapy.all import rdpcap, IP, Ether
from collections import Counter, defaultdict

# --------------------------------------------------
# Load PCAP
# --------------------------------------------------

pcap_file = r"pcap\2026-02-28-traffic-analysis-exercise.pcap"

packets = rdpcap(pcap_file)

print("PCAP loaded successfully!")
print("Total packets:", len(packets))


# --------------------------------------------------
# IP Address Analysis
# --------------------------------------------------

source_ips = Counter()
destination_ips = Counter()

for packet in packets:
    if IP in packet:
        source_ips[packet[IP].src] += 1
        destination_ips[packet[IP].dst] += 1


print("\nTop Source IP Addresses:")
for ip, count in source_ips.most_common(10):
    print(f"{ip:<20} {count} packets")


print("\nTop Destination IP Addresses:")
for ip, count in destination_ips.most_common(10):
    print(f"{ip:<20} {count} packets")


# --------------------------------------------------
# IP Protocol Analysis
# --------------------------------------------------

protocols = Counter()

for packet in packets:
    if IP in packet:
        protocol_number = packet[IP].proto
        protocols[protocol_number] += 1


print("\nIP Protocols:")
for protocol, count in protocols.most_common():
    print(f"Protocol {protocol:<3} {count} packets")


# --------------------------------------------------
# Identify Primary Internal Host
# --------------------------------------------------

internal_ips = Counter()

for packet in packets:
    if IP in packet:

        src = packet[IP].src
        dst = packet[IP].dst

        # Count private/internal IP addresses
        if src.startswith("10."):
            internal_ips[src] += 1

        if dst.startswith("10."):
            internal_ips[dst] += 1


print("\nPrimary Internal Hosts:")

for ip, count in internal_ips.most_common(10):
    print(f"{ip:<20} {count} packets")


# --------------------------------------------------
# Find MAC Address of Primary Host
# --------------------------------------------------

primary_host = internal_ips.most_common(1)[0][0]

mac_addresses = Counter()

for packet in packets:

    if IP in packet and Ether in packet:

        if packet[IP].src == primary_host:

            mac_addresses[packet[Ether].src] += 1


if mac_addresses:

    primary_mac = mac_addresses.most_common(1)[0][0]

    print("\nPrimary Host Identification:")
    print("IP Address :", primary_host)
    print("MAC Address:", primary_mac)
# --------------------------------------------------
# Hostname Detection using NetBIOS
# --------------------------------------------------

import re

hostname_counter = Counter()

for packet in packets:

    if packet.haslayer("UDP"):

        raw_data = bytes(packet)

        # Look for readable Windows/NetBIOS computer names
        text = raw_data.decode("latin-1", errors="ignore")

        matches = re.findall(
            r"[A-Z][A-Z0-9_-]{4,20}",
            text.upper()
        )

        for name in matches:

            # Ignore common protocol words
            ignored = {
                "ETHERNET",
                "WINDOWS",
                "MICROSOFT",
                "WORKSTATION",
                "REDIRECTOR",
                "BROWSER"
            }

            if name not in ignored:
                hostname_counter[name] += 1


print("\nPossible Hostnames:")

for hostname, count in hostname_counter.most_common(20):
    print(f"{hostname:<30} {count} packets")
# --------------------------------------------------
# Windows User Account Detection
# --------------------------------------------------

user_counter = Counter()

for packet in packets:

    raw_data = bytes(packet)

    # Convert packet data into readable text
    text = raw_data.decode("latin-1", errors="ignore")

    # Look for the known Windows domain
    if "EASYAS123" in text:

        # Look for possible username "brolf"
        if "brolf" in text.lower():
            user_counter["brolf"] += 1


print("\nPossible Windows User Accounts:")

for username, count in user_counter.most_common():
    print(f"{username:<20} {count} packets")
from collections import Counter

tcp_connections = Counter()

for packet in packets:
    if IP in packet and packet.haslayer("TCP"):
        src = packet[IP].src
        dst = packet[IP].dst

        # Normalize the connection so A->B and B->A are counted together
        connection = tuple(sorted([src, dst]))
        tcp_connections[connection] += 1

print("\nTop TCP Connections:")

for connection, count in tcp_connections.most_common(20):
    print(f"{connection[0]:<18} <-> {connection[1]:<18} {count} packets")