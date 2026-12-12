
"""Main runner for Network Traffic Analyzer."""

import argparse

from packet_capture import start_capture
from traffic_analysis import analyze_traffic
from intrusion_detection import detect_intrusions


def main():
    parser = argparse.ArgumentParser(
        description="Network Traffic Analyzer and Anomaly Detection System"
    )

    parser.add_argument(
        "--duration",
        type=int,
        default=60,
        help="Packet capture duration in seconds (default: 60)"
    )

    parser.add_argument(
        "--interface",
        type=str,
        default=None,
        help="Network interface to capture from (optional)"
    )

    args = parser.parse_args()

    print("\n" + "=" * 55)
    print(" NETWORK TRAFFIC ANALYZER AND ANOMALY DETECTION SYSTEM")
    print("=" * 55)

    # STEP 1: Capture network traffic
    print("\n[STEP 1] Starting packet capture...")
    start_capture(
        interface=args.interface,
        duration=args.duration
    )

    # STEP 2: Analyze network traffic
    print("\n[STEP 2] Analyzing captured network traffic...")
    analyze_traffic()

    # STEP 3: Detect suspicious activity
    print("\n[STEP 3] Running intrusion detection...")
    detect_intrusions()

    print("\n" + "=" * 55)
    print(" PROJECT EXECUTION COMPLETED")
    print("=" * 55)

    print("\nGenerated reports:")
    print("- reports/network_traffic.csv")
    print("- reports/traffic_summary.txt")
    print("- reports/security_alerts.csv")


if __name__ == "__main__":
    main()
