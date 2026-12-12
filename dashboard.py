
"""Streamlit dashboard for Network Traffic Analyzer."""

from pathlib import Path
import pandas as pd
import plotly.express as px
import streamlit as st

TRAFFIC_FILE = Path("reports/network_traffic.csv")
ALERT_FILE = Path("reports/security_alerts.csv")

st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Network Traffic Analyzer")
st.caption("Network monitoring, traffic visualization and anomaly detection")

if st.button("🔄 Refresh Dashboard"):
    st.rerun()

# ---------------- TRAFFIC DATA ----------------

if not TRAFFIC_FILE.exists():
    st.warning("No traffic data found. Capture network packets first.")
    st.stop()

try:
    df = pd.read_csv(TRAFFIC_FILE)
except (pd.errors.EmptyDataError, pd.errors.ParserError) as error:
    st.error(f"Unable to read traffic data: {error}")
    st.stop()

if df.empty:
    st.info("No traffic records available. Capture some packets.")
    st.stop()

required_columns = [
    "timestamp", "source_ip", "destination_ip",
    "protocol", "source_port", "destination_port",
    "packet_size"
]

missing = [col for col in required_columns if col not in df.columns]

if missing:
    st.error(f"Missing required columns: {', '.join(missing)}")
    st.stop()

df["timestamp"] = pd.to_datetime(
    df["timestamp"], errors="coerce", utc=True
)
df["packet_size"] = pd.to_numeric(
    df["packet_size"], errors="coerce"
).fillna(0)

# ---------------- FILTERS ----------------

st.sidebar.header("Dashboard Filters")

protocols = sorted(df["protocol"].dropna().unique().tolist())

selected_protocols = st.sidebar.multiselect(
    "Select Protocol",
    protocols,
    default=protocols
)

filtered_df = df[df["protocol"].isin(selected_protocols)]

st.sidebar.write(f"Records displayed: {len(filtered_df):,}")

if filtered_df.empty:
    st.warning("No records match the selected filters.")
    st.stop()

# ---------------- KEY METRICS ----------------

st.subheader("Network Traffic Overview")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Packets", f"{len(filtered_df):,}")
c2.metric(
    "Unique Source IPs",
    f"{filtered_df['source_ip'].nunique():,}"
)
c3.metric(
    "Unique Destination IPs",
    f"{filtered_df['destination_ip'].nunique():,}"
)
c4.metric(
    "Total Data",
    f"{filtered_df['packet_size'].sum() / 1024:.2f} KB"
)

# ---------------- CHARTS ----------------

left, right = st.columns(2)

with left:
    st.subheader("Protocol Distribution")

    protocol_data = (
        filtered_df["protocol"]
        .value_counts()
        .rename_axis("Protocol")
        .reset_index(name="Packets")
    )

    fig = px.pie(
        protocol_data,
        names="Protocol",
        values="Packets",
        hole=0.4
    )

    st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("Network Traffic Over Time")

    time_data = (
        filtered_df.dropna(subset=["timestamp"])
        .set_index("timestamp")
        .resample("1min")
        .size()
        .reset_index(name="Packets")
    )

    if not time_data.empty:
        fig = px.line(
            time_data,
            x="timestamp",
            y="Packets",
            markers=True
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No valid timestamps available.")

# ---------------- IP ANALYSIS ----------------

left, right = st.columns(2)

with left:
    st.subheader("Top Source IP Addresses")

    sources = (
        filtered_df["source_ip"]
        .value_counts()
        .head(10)
        .rename_axis("Source IP")
        .reset_index(name="Packets")
    )

    st.plotly_chart(
        px.bar(sources, x="Source IP", y="Packets"),
        use_container_width=True
    )

with right:
    st.subheader("Top Destination IP Addresses")

    destinations = (
        filtered_df["destination_ip"]
        .value_counts()
        .head(10)
        .rename_axis("Destination IP")
        .reset_index(name="Packets")
    )

    st.plotly_chart(
        px.bar(destinations, x="Destination IP", y="Packets"),
        use_container_width=True
    )

# ---------------- PORT ANALYSIS ----------------

st.subheader("Destination Port Analysis")

port_data = filtered_df.copy()
port_data["destination_port"] = pd.to_numeric(
    port_data["destination_port"], errors="coerce"
)
port_data = port_data.dropna(subset=["destination_port"])

if not port_data.empty:
    port_data["destination_port"] = (
        port_data["destination_port"].astype(int).astype(str)
    )

    top_ports = (
        port_data["destination_port"]
        .value_counts()
        .head(10)
        .rename_axis("Destination Port")
        .reset_index(name="Packets")
    )

    st.plotly_chart(
        px.bar(
            top_ports,
            x="Destination Port",
            y="Packets",
            title="Top 10 Destination Ports"
        ),
        use_container_width=True
    )
else:
    st.info("No destination-port data available.")

# ---------------- PACKET RECORDS ----------------

st.subheader("Captured Packet Records")

st.dataframe(
    filtered_df.tail(200),
    use_container_width=True,
    hide_index=True
)

st.download_button(
    "Download Traffic CSV",
    filtered_df.to_csv(index=False),
    "network_traffic_report.csv",
    "text/csv"
)

# ---------------- SECURITY ALERTS ----------------

st.divider()
st.subheader("🚨 Security Alerts")

if ALERT_FILE.exists():
    try:
        alerts = pd.read_csv(ALERT_FILE)
    except (pd.errors.EmptyDataError, pd.errors.ParserError) as error:
        st.error(f"Unable to read security alerts: {error}")
        alerts = pd.DataFrame()

    if alerts.empty:
        st.success("No security alerts are currently recorded.")
    else:
        if "severity" in alerts.columns:
            alerts["severity"] = (
                alerts["severity"].astype(str).str.title()
            )

            high = (alerts["severity"] == "High").sum()
            medium = (alerts["severity"] == "Medium").sum()
            low = (alerts["severity"] == "Low").sum()

            a1, a2, a3, a4 = st.columns(4)

            a1.metric("Total Alerts", len(alerts))
            a2.metric("High Severity", int(high))
            a3.metric("Medium Severity", int(medium))
            a4.metric("Low Severity", int(low))

            def highlight_severity(row):
                if row["severity"] == "High":
                    return ["background-color: #ffcccc"] * len(row)
                if row["severity"] == "Medium":
                    return ["background-color: #fff0cc"] * len(row)
                return [""] * len(row)

            st.dataframe(
                alerts.style.apply(
                    highlight_severity, axis=1
                ),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.dataframe(
                alerts,
                use_container_width=True,
                hide_index=True
            )

        st.download_button(
            "Download Security Alerts",
            alerts.to_csv(index=False),
            "security_alerts.csv",
            "text/csv"
        )
else:
    st.info("No alert report found. Run intrusion detection first.")

st.caption(
    "Educational heuristic-based detection. "
    "An alert is an indicator for investigation, not proof of malicious activity."
)
