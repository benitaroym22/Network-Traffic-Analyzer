# Network Traffic Analyzer

A Python academic mini-project for authorized packet capture, traffic analysis,
basic suspicious-pattern detection, and dashboard visualization.

## Features
- Capture packet metadata from an authorized network interface.
- Extract source/destination IPs, protocol, ports, packet size, and DNS query names.
- Summarize protocol and IP distributions.
- Apply basic port-scan and high-packet-rate heuristics.
- Visualize captured traffic and alerts in Streamlit.
- Export CSV reports.

## Requirements
- Python 3.9 or newer (recommended).
- On Windows, install Npcap from https://npcap.com/ and run the capture terminal as Administrator.
- Capture only traffic on networks and devices you own or are explicitly authorized to monitor.

## Setup
```bash
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

**macOS/Linux**
```bash
source .venv/bin/activate
```

Install dependencies:
```bash
pip install -r requirements.txt
```

## Run
1. Capture traffic (default 60 seconds):
```bash
python packet_capture.py
```

Optional interface and duration:
```bash
python packet_capture.py --interface "Wi-Fi" --duration 120
```

On Linux, an interface might be `eth0` or `wlan0`. Interface names vary by machine.
To capture a fixed number of packets:
```bash
python packet_capture.py --count 500
```

2. Analyze traffic:
```bash
python traffic_analysis.py
```

3. Generate security indicators:
```bash
python intrusion_detection.py
```

Or run both analysis and detection:
```bash
python main.py
```

4. Launch the dashboard:
```bash
streamlit run dashboard.py
```

The dashboard usually opens at http://localhost:8501.

## Output files
- `reports/network_traffic.csv`: captured packet metadata.
- `reports/security_alerts.csv`: heuristic security indicators.

The `reports` directory is created automatically. Existing capture data is appended
to the traffic CSV; move or rename the CSV before a fresh run if you want a clean capture.

## Important limitations
- This project captures packet metadata, not full packet payloads.
- The port-scan and high-rate rules are simple educational heuristics and can produce
  false positives or miss attacks.
- A high packet rate is not by itself proof of a denial-of-service attack.
- This is not a production intrusion detection system and does not replace a firewall,
  endpoint protection, or professional network monitoring.
