"""
app.py
Streamlit dark cybersecurity dashboard for Network Traffic Capture and Analysis.

Provides PCAP/PCAPNG upload, authorized lab sample loading, multi-criteria
search and filtering, interactive Plotly visualizations, protocol inspection,
endpoint communication analysis, and downloadable PDF reporting.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from analyzer import (
    compute_capture_summary,
    compute_dns_queries,
    compute_endpoint_pairs,
    compute_ip_activity,
    compute_port_activity,
    compute_protocol_stats,
    compute_time_series,
    detect_notable_observations,
    extract_packet_records,
    filter_packets,
    load_capture_packets,
)
from report import generate_pdf_report


SAMPLE_DIR = Path(__file__).resolve().parent / "sample_data"
DEFAULT_PCAP_PATH = SAMPLE_DIR / "authorized_lab_traffic.pcap"
DEFAULT_PCAPNG_PATH = SAMPLE_DIR / "authorized_lab_traffic.pcapng"

# Consistent cybersecurity color palette mapped to application protocols
PROTOCOL_COLORS = {
    "HTTPS": "#00D4FF",
    "HTTP": "#F59E0B",
    "DNS": "#10B981",
    "TCP": "#6366F1",
    "UDP": "#A855F7",
    "ICMP": "#F43F5E",
    "ARP": "#94A3B8",
    "Other": "#64748B",
}


def format_bytes(num_bytes: int | float) -> str:
    """Convert raw byte counts into human-readable B, KB, or MB strings."""
    value = float(num_bytes)
    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"
    if value >= 1024:
        return f"{value / 1024:.2f} KB"
    return f"{int(value)} B"


def apply_custom_theme() -> None:
    """Inject dark cybersecurity CSS styling for cards, headers, and status pills."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #070B14;
            color: #E5E7EB;
        }
        section[data-testid="stSidebar"] {
            background-color: #0D1424;
            border-right: 1px solid #1E293B;
        }
        .cyber-banner {
            background: linear-gradient(135deg, #0F172A 0%, #111C33 100%);
            border: 1px solid #1E3A5F;
            border-left: 4px solid #00D4FF;
            border-radius: 10px;
            padding: 16px 22px;
            margin-bottom: 18px;
        }
        .cyber-title {
            font-size: 1.55rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
            letter-spacing: 0.3px;
        }
        .cyber-subtitle {
            color: #94A3B8;
            font-size: 0.9rem;
            margin-top: 4px;
            margin-bottom: 0;
        }
        .kpi-card {
            background-color: #0F172A;
            border: 1px solid #1E293B;
            border-top: 2px solid #00D4FF;
            border-radius: 8px;
            padding: 14px 16px;
            height: 100%;
        }
        .kpi-label {
            color: #94A3B8;
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            margin-bottom: 4px;
        }
        .kpi-value {
            color: #F8FAFC;
            font-size: 1.45rem;
            font-weight: 700;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        }
        .kpi-sub {
            color: #38BDF8;
            font-size: 0.78rem;
            margin-top: 4px;
        }
        .obs-card {
            background-color: #0F172A;
            border: 1px solid #1E293B;
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 8px;
        }
        .badge {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
            margin-right: 8px;
        }
        .badge-medium { background-color: #451A03; color: #FBBF24; border: 1px solid #B45309; }
        .badge-low { background-color: #3F1D2B; color: #FB7185; border: 1px solid #BE123C; }
        .badge-info { background-color: #082F49; color: #38BDF8; border: 1px solid #0284C7; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def style_plotly_figure(fig, title: str = ""):
    """Apply consistent dark chart styling across all Plotly figures."""
    fig.update_layout(
        title=dict(text=title, font=dict(color="#F8FAFC", size=15)),
        paper_bgcolor="#0F172A",
        plot_bgcolor="#0B111E",
        font=dict(color="#CBD5E1", size=12),
        legend=dict(bgcolor="rgba(15, 23, 42, 0.7)", bordercolor="#1E293B", borderwidth=1),
        margin=dict(l=20, r=20, t=48, b=20),
    )
    fig.update_xaxes(gridcolor="#1E293B", zerolinecolor="#334155")
    fig.update_yaxes(gridcolor="#1E293B", zerolinecolor="#334155")
    return fig


@st.cache_data(show_spinner=False)
def parse_capture_cached(file_bytes: bytes, filename: str) -> pd.DataFrame:
    """Cache Scapy dissection per file buffer so UI filters stay responsive."""
    packets = load_capture_packets(file_bytes, filename)
    return extract_packet_records(packets)


def render_kpi_row(summary: dict, total_unfiltered: int) -> None:
    """Display five top-level telemetry KPI cards."""
    cols = st.columns(5)
    packet_note = (
        f"{summary['total_packets']} of {total_unfiltered} shown"
        if summary["total_packets"] != total_unfiltered
        else "Full capture scope"
    )
    cards = [
        ("Total Packets", f"{summary['total_packets']:,}", packet_note),
        ("Traffic Volume", format_bytes(summary["total_bytes"]), f"{format_bytes(summary['bytes_per_second'])}/s"),
        (
            "Unique Endpoints",
            f"{summary['unique_endpoints']}",
            f"Src: {summary['unique_src_ips']} | Dst: {summary['unique_dst_ips']}",
        ),
        (
            "Avg Packet Size",
            f"{summary['avg_packet_size']} B",
            f"Range: {summary['min_packet_size']} - {summary['max_packet_size']} B",
        ),
        (
            "Capture Duration",
            f"{summary['capture_duration_s']} s",
            f"{summary['packets_per_second']} pkt/s",
        ),
    ]
    for col, (label, value, sub) in zip(cols, cards):
        col.markdown(
            f"""
            <div class="kpi-card">
                <div class="kpi-label">{label}</div>
                <div class="kpi-value">{value}</div>
                <div class="kpi-sub">{sub}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_protocol_tab(filtered_df: pd.DataFrame, proto_stats: pd.DataFrame) -> None:
    """Render protocol distribution charts, packet size histogram, and statistics table."""
    col_left, col_right = st.columns(2)

    with col_left:
        fig_donut = px.pie(
            proto_stats,
            names="protocol",
            values="packet_count",
            hole=0.52,
            color="protocol",
            color_discrete_map=PROTOCOL_COLORS,
        )
        fig_donut.update_traces(textposition="inside", textinfo="percent+label")
        st.plotly_chart(
            style_plotly_figure(fig_donut, "Protocol Share by Packet Count"),
            width="stretch",
        )

    with col_right:
        fig_bytes = px.bar(
            proto_stats,
            x="protocol",
            y="total_bytes",
            color="protocol",
            color_discrete_map=PROTOCOL_COLORS,
            text="total_bytes",
        )
        fig_bytes.update_traces(texttemplate="%{text:,} B", textposition="outside")
        fig_bytes.update_layout(showlegend=False, xaxis_title="Protocol", yaxis_title="Bytes")
        st.plotly_chart(
            style_plotly_figure(fig_bytes, "Traffic Volume (Bytes) by Protocol"),
            width="stretch",
        )

    col_hist, col_box = st.columns(2)
    with col_hist:
        fig_hist = px.histogram(
            filtered_df,
            x="packet_size",
            color="app_protocol",
            nbins=24,
            color_discrete_map=PROTOCOL_COLORS,
            barmode="stack",
        )
        fig_hist.update_layout(xaxis_title="Packet Size (Bytes)", yaxis_title="Packet Count")
        st.plotly_chart(
            style_plotly_figure(fig_hist, "Packet Size Distribution"),
            width="stretch",
        )

    with col_box:
        fig_box = px.box(
            filtered_df,
            x="app_protocol",
            y="packet_size",
            color="app_protocol",
            color_discrete_map=PROTOCOL_COLORS,
        )
        fig_box.update_layout(showlegend=False, xaxis_title="Protocol", yaxis_title="Packet Size (Bytes)")
        st.plotly_chart(
            style_plotly_figure(fig_box, "Packet Size Spread by Protocol"),
            width="stretch",
        )

    st.subheader("Protocol & Packet Size Statistics")
    st.dataframe(proto_stats, width="stretch", hide_index=True)


def render_endpoints_tab(
    filtered_df: pd.DataFrame,
    src_stats: pd.DataFrame,
    dst_stats: pd.DataFrame,
    endpoint_pairs: pd.DataFrame,
) -> None:
    """Render traffic timeline and source/destination endpoint communication analytics."""
    bucket_sec = st.select_slider(
        "Timeline Aggregation Interval (seconds)",
        options=[1, 2, 5, 10, 30],
        value=1,
    )
    ts_df = compute_time_series(filtered_df, bucket_seconds=bucket_sec)

    if not ts_df.empty:
        fig_timeline = px.area(
            ts_df,
            x="time_bucket_s",
            y="packet_count",
            color="app_protocol",
            color_discrete_map=PROTOCOL_COLORS,
            markers=True,
        )
        fig_timeline.update_layout(
            xaxis_title="Relative Capture Time (seconds)",
            yaxis_title="Packets per Interval",
        )
        st.plotly_chart(
            style_plotly_figure(fig_timeline, "Traffic Timeline by Protocol"),
            width="stretch",
        )

    col_src, col_dst = st.columns(2)
    with col_src:
        st.subheader("Top Source IP Addresses")
        if not src_stats.empty:
            fig_src = px.bar(
                src_stats.head(10).iloc[::-1],
                x="packets_sent",
                y="ip_address",
                orientation="h",
                text="packets_sent",
                color_discrete_sequence=["#00D4FF"],
            )
            fig_src.update_layout(xaxis_title="Packets Sent", yaxis_title="Source IP")
            st.plotly_chart(style_plotly_figure(fig_src, "Top Active Sources"), width="stretch")
            st.dataframe(src_stats, width="stretch", hide_index=True)
        else:
            st.info("No IPv4/IPv6 source addresses present in filtered view.")

    with col_dst:
        st.subheader("Top Destination IP Addresses")
        if not dst_stats.empty:
            fig_dst = px.bar(
                dst_stats.head(10).iloc[::-1],
                x="packets_received",
                y="ip_address",
                orientation="h",
                text="packets_received",
                color_discrete_sequence=["#10B981"],
            )
            fig_dst.update_layout(xaxis_title="Packets Received", yaxis_title="Destination IP")
            st.plotly_chart(style_plotly_figure(fig_dst, "Top Targeted Destinations"), width="stretch")
            st.dataframe(dst_stats, width="stretch", hide_index=True)
        else:
            st.info("No IPv4/IPv6 destination addresses present in filtered view.")

    st.subheader("Endpoint Communication Pairs (Source -> Destination)")
    if not endpoint_pairs.empty:
        top_pairs = endpoint_pairs.head(12).copy()
        top_pairs["flow_label"] = top_pairs["src_ip"] + " -> " + top_pairs["dst_ip"]
        fig_pairs = px.bar(
            top_pairs.iloc[::-1],
            x="total_bytes",
            y="flow_label",
            orientation="h",
            color="packet_count",
            color_continuous_scale="Tealgrn",
            hover_data=["protocols", "dst_ports"],
        )
        fig_pairs.update_layout(xaxis_title="Total Bytes", yaxis_title="Endpoint Flow")
        st.plotly_chart(style_plotly_figure(fig_pairs, "Top Endpoint Flows by Volume"), width="stretch")
        st.dataframe(endpoint_pairs, width="stretch", hide_index=True)
    else:
        st.info("No endpoint pairs found in the current selection.")


def render_deep_dive_tab(
    filtered_df: pd.DataFrame,
    port_activity: pd.DataFrame,
    dns_queries: pd.DataFrame,
    observations: list[dict],
) -> None:
    """Render TCP, UDP, DNS, HTTP, HTTPS, and ICMP inspection panels."""
    st.subheader("Deterministic Traffic Observations")
    for item in observations:
        level = item["severity"].lower()
        badge_cls = (
            "badge-medium"
            if level == "medium"
            else "badge-low" if level == "low" else "badge-info"
        )
        st.markdown(
            f"""
            <div class="obs-card">
                <span class="badge {badge_cls}">{item['severity'].upper()}</span>
                <strong>{item['category']}:</strong> {item['finding']}
            </div>
            """,
            unsafe_allow_html=True,
        )

    col_tcp, col_ports = st.columns(2)
    with col_tcp:
        st.subheader("TCP Flag Distribution")
        tcp_df = filtered_df[filtered_df["transport_protocol"] == "TCP"]
        if not tcp_df.empty:
            flag_counts = (
                tcp_df["tcp_flags"]
                .replace("", "NONE")
                .value_counts()
                .rename_axis("tcp_flags")
                .reset_index(name="packet_count")
            )
            fig_flags = px.bar(
                flag_counts,
                x="tcp_flags",
                y="packet_count",
                text="packet_count",
                color_discrete_sequence=["#6366F1"],
            )
            fig_flags.update_layout(xaxis_title="TCP Flags", yaxis_title="Count")
            st.plotly_chart(style_plotly_figure(fig_flags, "Observed TCP Control Flags"), width="stretch")
            st.dataframe(flag_counts, width="stretch", hide_index=True)
        else:
            st.info("No TCP packets in the filtered dataset.")

    with col_ports:
        st.subheader("Destination Ports & Services")
        if not port_activity.empty:
            top_ports = port_activity.head(10).copy()
            top_ports["port_label"] = top_ports["dst_port"].astype(str) + " (" + top_ports["service"] + ")"
            fig_ports = px.bar(
                top_ports.iloc[::-1],
                x="packet_count",
                y="port_label",
                orientation="h",
                text="packet_count",
                color_discrete_sequence=["#00D4FF"],
            )
            fig_ports.update_layout(xaxis_title="Packets", yaxis_title="Port / Service")
            st.plotly_chart(style_plotly_figure(fig_ports, "Top Destination Ports"), width="stretch")
            st.dataframe(port_activity, width="stretch", hide_index=True)
        else:
            st.info("No TCP/UDP port numbers present in the filtered dataset.")

    col_dns, col_http = st.columns(2)
    with col_dns:
        st.subheader("DNS Queries Observed")
        if not dns_queries.empty:
            st.dataframe(dns_queries, width="stretch", hide_index=True)
        else:
            st.info("No DNS domain queries in the filtered dataset.")

    with col_http:
        st.subheader("HTTP & HTTPS Activity")
        web_df = filtered_df[filtered_df["app_protocol"].isin(["HTTP", "HTTPS"])][
            ["packet_no", "app_protocol", "src_ip", "dst_ip", "dst_port", "packet_size", "info"]
        ]
        if not web_df.empty:
            st.dataframe(web_df, width="stretch", hide_index=True)
        else:
            st.info("No HTTP or HTTPS packets in the filtered dataset.")

    col_udp, col_icmp = st.columns(2)
    with col_udp:
        st.subheader("UDP Datagram Summary (Non-DNS)")
        udp_df = filtered_df[filtered_df["app_protocol"] == "UDP"][
            ["packet_no", "src_ip", "src_port", "dst_ip", "dst_port", "packet_size", "info"]
        ]
        if not udp_df.empty:
            st.dataframe(udp_df, width="stretch", hide_index=True)
        else:
            st.info("No non-DNS UDP packets in the filtered dataset.")

    with col_icmp:
        st.subheader("ICMP Control & Diagnostic Traffic")
        icmp_df = filtered_df[filtered_df["app_protocol"] == "ICMP"][
            ["packet_no", "timestamp_utc", "src_ip", "dst_ip", "packet_size", "info"]
        ]
        if not icmp_df.empty:
            st.dataframe(icmp_df, width="stretch", hide_index=True)
        else:
            st.info("No ICMP packets in the filtered dataset.")


def render_explorer_tab(filtered_df: pd.DataFrame) -> None:
    """Render searchable packet table, individual packet inspector, and CSV export."""
    st.subheader(f"Packet Log ({len(filtered_df):,} matching packets)")
    display_cols = [
        "packet_no",
        "timestamp_utc",
        "relative_time_s",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "app_protocol",
        "transport_protocol",
        "packet_size",
        "tcp_flags",
        "info",
    ]
    st.dataframe(filtered_df[display_cols], width="stretch", hide_index=True, height=420)

    col_inspect, col_export = st.columns([2, 1])
    with col_inspect:
        selected_no = st.selectbox(
            "Inspect Single Packet by Packet #",
            options=filtered_df["packet_no"].tolist(),
        )
        pkt_row = filtered_df[filtered_df["packet_no"] == selected_no].iloc[0]
        with st.expander(f"Decoded Packet #{selected_no} Details", expanded=True):
            detail_dict = {
                "Packet Number": int(pkt_row["packet_no"]),
                "Timestamp (UTC)": pkt_row["timestamp_utc"],
                "Relative Time": f"{pkt_row['relative_time_s']} s",
                "IP Version": pkt_row["ip_version"],
                "Source Endpoint": f"{pkt_row['src_ip']}:{pkt_row['src_port']}" if pd.notna(pkt_row["src_port"]) else pkt_row["src_ip"],
                "Destination Endpoint": f"{pkt_row['dst_ip']}:{pkt_row['dst_port']}" if pd.notna(pkt_row["dst_port"]) else pkt_row["dst_ip"],
                "Transport Protocol": pkt_row["transport_protocol"],
                "Application Protocol": pkt_row["app_protocol"],
                "Packet Size": f"{int(pkt_row['packet_size'])} bytes",
                "TCP Flags": pkt_row["tcp_flags"] or "N/A",
                "DNS Query": pkt_row["dns_query"] or "N/A",
                "Summary": pkt_row["info"],
            }
            st.json(detail_dict)

    with col_export:
        st.markdown("#### Export Filtered Table")
        csv_bytes = filtered_df.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="Download Filtered Packets (CSV)",
            data=csv_bytes,
            file_name="filtered_packet_records.csv",
            mime="text/csv",
            width="stretch",
        )


def main() -> None:
    st.set_page_config(
        page_title="Network Traffic Capture & Analysis",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_custom_theme()

    # Initialize session state for active dataset
    if "capture_bytes" not in st.session_state:
        st.session_state.capture_bytes = None
        st.session_state.capture_name = ""

    # Auto-load the authorized lab sample on first launch if available
    if st.session_state.capture_bytes is None and DEFAULT_PCAP_PATH.exists():
        st.session_state.capture_bytes = DEFAULT_PCAP_PATH.read_bytes()
        st.session_state.capture_name = DEFAULT_PCAP_PATH.name

    with st.sidebar:
        st.header("Capture Source")
        uploaded_file = st.file_uploader(
            "Upload PCAP / PCAPNG File",
            type=["pcap", "pcapng"],
            help="Supports standard Wireshark/tcpdump .pcap and .pcapng captures.",
        )
        if uploaded_file is not None:
            st.session_state.capture_bytes = uploaded_file.getvalue()
            st.session_state.capture_name = uploaded_file.name

        sample_col1, sample_col2 = st.columns(2)
        if sample_col1.button("Lab Sample (.pcap)", width="stretch") and DEFAULT_PCAP_PATH.exists():
            st.session_state.capture_bytes = DEFAULT_PCAP_PATH.read_bytes()
            st.session_state.capture_name = DEFAULT_PCAP_PATH.name
        if sample_col2.button("Lab Sample (.pcapng)", width="stretch") and DEFAULT_PCAPNG_PATH.exists():
            st.session_state.capture_bytes = DEFAULT_PCAPNG_PATH.read_bytes()
            st.session_state.capture_name = DEFAULT_PCAPNG_PATH.name

        st.divider()

    st.markdown(
        """
        <div class="cyber-banner">
            <h1 class="cyber-title">Network Traffic Capture & Analysis</h1>
            <p class="cyber-subtitle">
                Packet Inspection, Protocol Telemetry, Endpoint Mapping & Automated PDF Reporting
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.session_state.capture_bytes is None:
        st.warning("Upload a .pcap or .pcapng capture file from the sidebar to begin analysis.")
        return

    try:
        raw_df = parse_capture_cached(st.session_state.capture_bytes, st.session_state.capture_name)
    except ValueError as err:
        st.error(str(err))
        return

    if raw_df.empty:
        st.warning("No decodable packets were found in this capture.")
        return

    available_protocols = sorted(raw_df["app_protocol"].unique().tolist())
    min_pkt_size = int(raw_df["packet_size"].min())
    max_pkt_size = int(raw_df["packet_size"].max())

    # Sidebar Search & Filter Controls
    with st.sidebar:
        st.header("Search & Filters")
        selected_protocols = st.multiselect(
            "Protocols",
            options=available_protocols,
            default=available_protocols,
        )
        src_ip_filter = st.text_input("Source IP contains", placeholder="e.g. 192.168.50.10")
        dst_ip_filter = st.text_input("Destination IP contains", placeholder="e.g. 10.20.30")
        port_filter = st.text_input("Port (Src or Dst)", placeholder="e.g. 443, 80, 53")
        search_keyword = st.text_input("Keyword Search", placeholder="Domain, flag, HTTP method...")

        if min_pkt_size < max_pkt_size:
            size_range = st.slider(
                "Packet Size (Bytes)",
                min_value=min_pkt_size,
                max_value=max_pkt_size,
                value=(min_pkt_size, max_pkt_size),
            )
        else:
            size_range = (min_pkt_size, max_pkt_size)

        st.divider()
        st.header("PDF Report Export")
        report_scope = st.radio(
            "Report Scope",
            options=["Filtered View", "Full Capture"],
            index=0,
        )

    filtered_df = filter_packets(
        raw_df,
        protocols=selected_protocols,
        src_ip=src_ip_filter,
        dst_ip=dst_ip_filter,
        port_query=port_filter,
        search_text=search_keyword,
        min_size=size_range[0],
        max_size=size_range[1],
    )

    if filtered_df.empty:
        st.warning("No packets match the active sidebar filters. Relax one or more filter criteria.")
        return

    # Compute analytics for the active view
    summary = compute_capture_summary(filtered_df)
    proto_stats = compute_protocol_stats(filtered_df)
    src_stats, dst_stats = compute_ip_activity(filtered_df)
    endpoint_pairs = compute_endpoint_pairs(filtered_df)
    port_activity = compute_port_activity(filtered_df)
    dns_queries = compute_dns_queries(filtered_df)
    observations = detect_notable_observations(filtered_df)

    # Prepare PDF bytes according to chosen report scope
    if report_scope == "Full Capture":
        pdf_df = raw_df
        pdf_summary = compute_capture_summary(pdf_df)
        pdf_proto = compute_protocol_stats(pdf_df)
        pdf_src, pdf_dst = compute_ip_activity(pdf_df)
        pdf_pairs = compute_endpoint_pairs(pdf_df)
        pdf_ports = compute_port_activity(pdf_df)
        pdf_dns = compute_dns_queries(pdf_df)
        pdf_obs = detect_notable_observations(pdf_df)
        filter_note = "Full capture (all packets)"
    else:
        pdf_summary = summary
        pdf_proto = proto_stats
        pdf_src, pdf_dst = src_stats, dst_stats
        pdf_pairs = endpoint_pairs
        pdf_ports = port_activity
        pdf_dns = dns_queries
        pdf_obs = observations
        filter_note = (
            f"Filtered view ({len(filtered_df)}/{len(raw_df)} packets)"
            if len(filtered_df) != len(raw_df)
            else "Full capture (no active filters)"
        )

    pdf_bytes = generate_pdf_report(
        source_filename=st.session_state.capture_name,
        summary=pdf_summary,
        protocol_stats=pdf_proto,
        top_src_ips=pdf_src,
        top_dst_ips=pdf_dst,
        endpoint_pairs=pdf_pairs,
        port_activity=pdf_ports,
        dns_queries=pdf_dns,
        observations=pdf_obs,
        filter_note=filter_note,
    )

    # Top bar showing active file metadata and PDF download button
    meta_col, btn_col = st.columns([3, 1])
    with meta_col:
        st.caption(
            f"Active Capture: **{st.session_state.capture_name}** | "
            f"Window: `{summary['start_time_utc']}` to `{summary['end_time_utc']}` UTC"
        )
    with btn_col:
        st.download_button(
            label="Download PDF Report",
            data=pdf_bytes,
            file_name=f"{Path(st.session_state.capture_name).stem}_analysis_report.pdf",
            mime="application/pdf",
            width="stretch",
        )

    with st.sidebar:
        st.download_button(
            label="Export PDF Summary",
            data=pdf_bytes,
            file_name=f"{Path(st.session_state.capture_name).stem}_analysis_report.pdf",
            mime="application/pdf",
            width="stretch",
        )

    render_kpi_row(summary, total_unfiltered=len(raw_df))
    st.markdown("<br>", unsafe_allow_html=True)

    tab_overview, tab_endpoints, tab_protocols, tab_explorer = st.tabs(
        [
            "Protocol & Size Analytics",
            "Endpoints & Timeline",
            "Protocol Deep Dive",
            "Packet Explorer & Search",
        ]
    )

    with tab_overview:
        render_protocol_tab(filtered_df, proto_stats)

    with tab_endpoints:
        render_endpoints_tab(filtered_df, src_stats, dst_stats, endpoint_pairs)

    with tab_protocols:
        render_deep_dive_tab(filtered_df, port_activity, dns_queries, observations)

    with tab_explorer:
        render_explorer_tab(filtered_df)


if __name__ == "__main__":
    main()
