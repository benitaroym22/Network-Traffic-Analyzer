"""Capture authorized network traffic and save packet metadata to CSV."""
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS
from datetime import datetime, timezone
from pathlib import Path
import csv
import argparse

REPORT_DIR = Path("reports")
CSV_FILE = REPORT_DIR / "network_traffic.csv"
FIELDS = [
    "timestamp", "source_ip", "destination_ip", "protocol",
    "source_port", "destination_port", "packet_size", "dns_query"
]

def process_packet(packet):
    if IP not in packet:
        return

    protocol = "OTHER"
    source_port = ""
    destination_port = ""
    dns_query = ""

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport
    elif ICMP in packet:
        protocol = "ICMP"

    if DNS in packet and packet[DNS].qd:
        try:
            query_name = packet[DNS].qd.qname
            dns_query = query_name.decode("utf-8", errors="replace") if isinstance(query_name, bytes) else str(query_name)
        except Exception:
            dns_query = ""

    row = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": packet[IP].src,
        "destination_ip": packet[IP].dst,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet),
        "dns_query": dns_query
    }

    REPORT_DIR.mkdir(exist_ok=True)
    file_exists = CSV_FILE.exists()
    with CSV_FILE.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        if not file_exists or CSV_FILE.stat().st_size == 0:
            writer.writeheader()
        writer.writerow(row)

def start_capture(interface=None, duration=60, packet_count=0):
    """Capture for duration seconds, or until packet_count is reached if supplied."""
    REPORT_DIR.mkdir(exist_ok=True)
    print(f"Capturing authorized traffic for up to {duration} seconds...")
    print(f"Interface: {interface or 'default'}")
    sniff(
        iface=interface or None,
        prn=process_packet,
        store=False,
        timeout=duration if packet_count <= 0 else None,
        count=packet_count if packet_count > 0 else 0
    )
    print(f"Capture complete. Data saved to {CSV_FILE}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Capture authorized network traffic.")
    parser.add_argument("--interface", default=None, help="Network interface name (optional)")
    parser.add_argument("--duration", type=int, default=60, help="Capture duration in seconds")
    parser.add_argument("--count", type=int, default=0, help="Stop after this many packets (0 = use duration)")
    args = parser.parse_args()
    start_capture(args.interface, args.duration, args.count)
