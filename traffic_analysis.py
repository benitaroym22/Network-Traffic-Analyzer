"""Summarize captured network traffic."""
from pathlib import Path
import pandas as pd

CSV_FILE = Path("reports/network_traffic.csv")

def load_traffic():
    if not CSV_FILE.exists():
        return pd.DataFrame()
    try:
        return pd.read_csv(CSV_FILE)
    except pd.errors.EmptyDataError:
        return pd.DataFrame()

def analyze_traffic():
    df = load_traffic()
    if df.empty:
        print("No traffic data found. Run packet_capture.py first.")
        return

    print("\nNETWORK TRAFFIC ANALYSIS")
    print("=" * 30)
    print(f"Total packets: {len(df)}")
    print(f"Total captured size: {pd.to_numeric(df['packet_size'], errors='coerce').sum():,.0f} bytes")
    print("\nProtocol distribution:")
    print(df["protocol"].value_counts().to_string())
    print("\nTop source IP addresses:")
    print(df["source_ip"].value_counts().head(10).to_string())
    print("\nTop destination IP addresses:")
    print(df["destination_ip"].value_counts().head(10).to_string())

if __name__ == "__main__":
    analyze_traffic()
