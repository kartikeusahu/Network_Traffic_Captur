# Network Traffic Capture and Analysis

An original HCL academic project for offline packet capture inspection, protocol telemetry, endpoint communication mapping, interactive filtering, and automated PDF reporting.

---

## 1. Objectives

- Parse standard `.pcap` and `.pcapng` packet capture files without requiring live raw-socket privileges during analysis.
- Identify source and destination IP addresses (IPv4, IPv6, and ARP fallback), transport ports, and communication pairs.
- Classify and inspect **TCP**, **UDP**, **DNS**, **HTTP**, **HTTPS**, and **ICMP** network traffic.
- Compute packet size distributions, protocol shares, throughput metrics, and time-series traffic patterns.
- Provide an interactive dark-themed cybersecurity dashboard with real-time search, multi-criteria filtering, and single-packet inspection.
- Export structured summary reports in **PDF** format (alongside filtered **CSV** packet exports).

---

## 2. Methodology

The system follows a three-stage pipeline:

1. **Ingestion & Packet Dissection (`analyzer.py`)**
   - Reads `.pcap` or `.pcapng` byte streams in memory using Scapy's `rdpcap(io.BytesIO(...))` so no temporary files remain on disk.
   - Extracts timestamp, relative offset, source/destination IP, IP version, source/destination port, transport layer, TCP flags, DNS query names, HTTP request/status summaries, and packet byte lengths into a structured Pandas `DataFrame`.
   - Classifies application-level traffic into `DNS`, `HTTPS` (port 443/8443 or TLS record header signatures), `HTTP` (port 80/8080 or HTTP verb/status prefixes), `ICMP`, `TCP`, `UDP`, `ARP`, or `Other`.

2. **Statistical Aggregation & Rule-Based Checks (`analyzer.py`)**
   - Computes capture-wide KPIs (total packets, volume, duration, packet rate, min/median/avg/max/std packet sizes, unique endpoints).
   - Aggregates per-protocol breakdowns, top source/destination IPs, `source -> destination` communication pairs, destination port/service mappings, DNS query counts, and time-bucketed traffic series.
   - Runs deterministic metric checks (`detect_notable_observations`) for plaintext HTTP presence, TCP `RST` flags, `SYN` vs. `SYN-ACK` imbalances, near-MTU frames (`>= 1400` bytes), and single-source traffic concentration.

3. **Visualization & Reporting (`app.py`, `report.py`)**
   - Renders a four-tab dark cybersecurity dashboard in Streamlit with interactive Plotly charts (`px.pie`, `px.bar`, `px.histogram`, `px.box`, `px.area`).
   - Allows filtering by protocol, source IP, destination IP, port, packet size range, and keyword search.
   - Generates a multi-section A4 PDF report in memory via `fpdf2` covering either the active filtered view or the full capture.

---

## 3. Implementation & Module Breakdown

| File | Purpose |
| :--- | :--- |
| `app.py` | Streamlit dashboard UI, custom dark CSS styling, sidebar upload/filters, Plotly charts, single-packet inspector, CSV & PDF downloads. |
| `analyzer.py` | Scapy packet parser, protocol classifier, Pandas aggregation functions, multi-criteria filter engine, and deterministic observations. |
| `report.py` | `fpdf2` PDF generator (`TrafficAnalysisPDF` and `generate_pdf_report`) producing formatted multi-table summary reports. |
| `sample_data/generate_lab_dataset.py` | Reproducible Scapy generator producing authorized synthetic lab traffic in both `.pcap` and `.pcapng` formats using RFC 1918 / RFC 5737 addresses. |
| `sample_data/authorized_lab_traffic.pcap` | Pre-generated 95-packet authorized lab sample capture (`.pcap`). |
| `sample_data/authorized_lab_traffic.pcapng` | Pre-generated 95-packet authorized lab sample capture (`.pcapng`). |
| `.streamlit/config.toml` | Streamlit dark theme palette, 200 MB upload limit, and headless configuration. |
| `tests/test_analyzer_and_report.py` | Unit tests for `.pcap`/`.pcapng` parsing, error handling, statistics, filtering, and PDF generation. |
| `tests/test_app_ui.py` | Streamlit `AppTest` integration tests verifying dashboard launch, sample switching, and sidebar filters. |
| `requirements.txt` | Pinned minimum versions for `streamlit`, `scapy`, `pandas`, `plotly`, `fpdf2`, and `pytest`. |

---

## 4. Authorized Sample Dataset

The built-in dataset (`authorized_lab_traffic.pcap` / `.pcapng`) contains **95 packets** (`19,939` bytes over `22.94` seconds) synthesized strictly with RFC 1918 private lab addresses (`192.168.50.x`, `10.20.30.x`) and RFC 5737 documentation IP (`203.0.113.44`):

- **HTTPS (48 packets, 16,001 bytes)**: Simulated TLS handshakes and encrypted application chunks on port `443`.
- **UDP (14 packets, 1,172 bytes)**: Lab telemetry datagrams (port `5140`) and NTP packets (port `123`).
- **HTTP (13 packets, 1,309 bytes)**: Plaintext HTTP `GET /status` and `200 OK` exchange on port `80`, plus closed-port `RST-ACK` probes on port `8080`.
- **DNS (8 packets, 748 bytes)**: Queries and responses for `intranet.lab.local`, `api.lab.local`, `portal.example.net`, and `telemetry.lab.local`.
- **ICMP (8 packets, 448 bytes)**: Echo Request / Echo Reply reachability checks.
- **TCP (4 packets, 261 bytes)**: Administrative SSH handshake/banner exchange on port `22`.

---

## 5. Testing & Verification

All automated unit tests and Streamlit UI integration tests pass via `pytest`:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Verified behaviors:
- Loading and parsing both `.pcap` and `.pcapng` sample captures (`95` packets each).
- Rejecting empty uploads, unsupported extensions, and corrupted capture bytes with explicit `ValueError` exceptions.
- Verifying protocol classification across `TCP`, `UDP`, `DNS`, `HTTP`, `HTTPS`, and `ICMP`, plus protocol share totals (`~100%`), endpoint pairs, ports, DNS queries, and timeline buckets.
- Multi-criteria filtering (protocol, source IP, port, keyword search, and empty-match warning handling).
- Generating valid binary PDF output (`%PDF` header) via `report.py`.
- Rendering `app.py` cleanly via Streamlit `AppTest` and serving HTTP `200` on `/_stcore/health` (`ok`) and `/`.

---

## 6. Limitations

1. **Offline Capture Analysis Only**: The tool inspects uploaded `.pcap`/`.pcapng` files rather than performing live interface sniffing, avoiding Npcap/administrator privilege dependencies across student machines.
2. **Heuristic Application Classification**: When non-standard ports are used without recognizable HTTP/TLS headers, traffic defaults to `TCP` or `UDP`; encrypted TLS payloads cannot be decrypted without session keys.
3. **Single-Packet Stateless Inspection**: TCP stream reassembly across fragmented HTTP payloads or multi-packet TLS handshakes is not reconstructed into full session transcripts.
4. **Memory Bounds for Very Large Captures**: `rdpcap` loads packets into memory for interactive Pandas/Plotly exploration; multi-gigabyte captures should be pre-filtered (e.g., via `tshark` or `tcpdump`) before uploading.
5. **PDF Core Font Character Set**: `report.py` uses built-in Helvetica Latin-1 encoding (`errors="replace"`) to keep dependencies lightweight, so non-Latin characters in raw payload snippets are replaced with `?`.

---

## 7. Exact Windows Execution Instructions

Open **PowerShell** in the project directory:

```powershell
cd "C:\Users\Vasu Jindal\.gemini\antigravity\scratch\network_traffic_capture_analysis"
```

### Option A: Using the Existing Virtual Environment (`.venv`)

```powershell
# 1. Run automated tests
.\.venv\Scripts\python.exe -m pytest -v

# 2. (Optional) Regenerate sample .pcap and .pcapng datasets
.\.venv\Scripts\python.exe sample_data\generate_lab_dataset.py

# 3. Launch the Streamlit dashboard
.\.venv\Scripts\python.exe -m streamlit run app.py
```

### Option B: Fresh Setup on Any Windows Machine

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Once started, open the local URL printed in the terminal (by default `http://localhost:8501`).

---

## 8. Project Folder Structure

```text
network_traffic_capture_analysis/
├── .streamlit/
│   └── config.toml
├── sample_data/
│   ├── authorized_lab_traffic.pcap
│   ├── authorized_lab_traffic.pcapng
│   └── generate_lab_dataset.py
├── tests/
│   ├── test_analyzer_and_report.py
│   └── test_app_ui.py
├── analyzer.py
├── app.py
├── report.py
├── requirements.txt
└── README.md
```
