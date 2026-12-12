
"""Educational network intrusion detection using traffic heuristics."""

from pathlib import Path
import pandas as pd

CSV_FILE = Path("reports/network_traffic.csv")
ALERT_FILE = Path("reports/security_alerts.csv")

REQUIRED_COLUMNS = [
    "timestamp",
    "source_ip",
    "protocol",
    "destination_port"
]


def detect_intrusions(
    port_threshold=20,
    packet_threshold=100,
    window_seconds=1,
    port_window_seconds=10
):
    """Detect possible port scanning and high-rate traffic."""

    if not CSV_FILE.exists():
        print("Traffic data not found. Run packet_capture.py first.")
        return pd.DataFrame()

    try:
        df = pd.read_csv(CSV_FILE)
    except (pd.errors.EmptyDataError, pd.errors.ParserError) as error:
        print("Unable to read traffic data:", error)
        return pd.DataFrame()

    if df.empty:
        print("No traffic records available.")
        return pd.DataFrame()

    missing = set(REQUIRED_COLUMNS) - set(df.columns)

    if missing:
        print("Missing required columns:", sorted(missing))
        return pd.DataFrame()

    # Clean the data.
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce", utc=True
    )

    df["destination_port"] = pd.to_numeric(
        df["destination_port"], errors="coerce"
    )

    df = df.dropna(subset=["timestamp", "source_ip"])
    df = df.sort_values("timestamp").reset_index(drop=True)

    alerts = []

    # -------------------------------------------------
    # 1. Possible TCP Port Scanning
    # -------------------------------------------------

    tcp = df[df["protocol"].eq("TCP")].copy()

    for source_ip, group in tcp.groupby("source_ip"):

        group = group.sort_values("timestamp").reset_index(drop=True)

        times = group["timestamp"]
        ports = group["destination_port"]

        left = 0
        alerted = False

        for right in range(len(group)):

            while (
                times.iloc[right] - times.iloc[left]
            ).total_seconds() > port_window_seconds:
                left += 1

            unique_ports = ports.iloc[left:right + 1].nunique()

            if unique_ports >= port_threshold:

                alerts.append({
                    "timestamp": times.iloc[right].isoformat(),
                    "source_ip": source_ip,
                    "alert": "Possible Port Scanning",
                    "details": (
                        f"{unique_ports} distinct TCP destination ports "
                        f"within {port_window_seconds} seconds"
                    ),
                    "severity": "Medium"
                })

                alerted = True
                break

        if alerted:
            continue

    # -------------------------------------------------
    # 2. Possible High-Rate Traffic
    # -------------------------------------------------

    for source_ip, group in df.groupby("source_ip"):

        times = (
            group["timestamp"]
            .sort_values()
            .reset_index(drop=True)
        )

        left = 0

        for right in range(len(times)):

            while (
                times.iloc[right] - times.iloc[left]
            ).total_seconds() > window_seconds:
                left += 1

            count = right - left + 1

            if count >= packet_threshold:

                alerts.append({
                    "timestamp": times.iloc[right].isoformat(),
                    "source_ip": source_ip,
                    "alert": "Possible High-Rate Traffic",
                    "details": (
                        f"{count} packets observed within "
                        f"{window_seconds} second(s)"
                    ),
                    "severity": "High"
                })

                break

    # -------------------------------------------------
    # 3. Generate Security Alert Report
    # -------------------------------------------------

    result = pd.DataFrame(
        alerts,
        columns=[
            "timestamp",
            "source_ip",
            "alert",
            "details",
            "severity"
        ]
    )

    ALERT_FILE.parent.mkdir(exist_ok=True)
    result.to_csv(ALERT_FILE, index=False)

    print("\nINTRUSION DETECTION RESULTS")
    print("=" * 40)
    print("Total traffic records analyzed:", len(df))
    print("Total security alerts:", len(result))

    if not result.empty:
        print("\nDetected alerts:")
        print(result.to_string(index=False))
    else:
        print("\nNo configured traffic indicators detected.")

    print("\nAlert report saved to:", ALERT_FILE)

    return result


if __name__ == "__main__":
    detect_intrusions()
