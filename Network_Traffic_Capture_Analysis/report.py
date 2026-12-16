"""
report.py
PDF report generation module using fpdf2.

Builds a structured summary report containing capture metadata, traffic KPIs,
protocol statistics, top IP endpoints, communication pairs, port usage,
DNS queries, and deterministic packet-level observations.
"""

from __future__ import annotations

from datetime import datetime, timezone
from fpdf import FPDF
from fpdf.enums import XPos, YPos
import pandas as pd


def _safe_text(value: object, max_length: int = 80) -> str:
    """
    Convert any value to a Latin-1 safe string for built-in PDF core fonts.
    Truncates long strings so table cells remain cleanly aligned.
    """
    text = str(value if value is not None else "-")
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _format_bytes(num_bytes: int | float) -> str:
    """Format byte counts into readable B, KB, or MB units."""
    val = float(num_bytes)
    if val >= 1024 * 1024:
        return f"{val / (1024 * 1024):.2f} MB"
    if val >= 1024:
        return f"{val / 1024:.2f} KB"
    return f"{int(val)} B"


class TrafficAnalysisPDF(FPDF):
    """Custom FPDF subclass with dark-navy header and footer page numbering."""

    def __init__(self, source_name: str):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.source_name = _safe_text(source_name, max_length=55)
        self.set_auto_page_break(auto=True, margin=15)

    def header(self) -> None:
        self.set_fill_color(11, 17, 30)
        self.rect(0, 0, 210, 18, style="F")
        self.set_xy(12, 5)
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(0, 212, 255)
        self.cell(120, 8, "NETWORK TRAFFIC CAPTURE & ANALYSIS REPORT")
        self.set_font("Helvetica", "", 8)
        self.set_text_color(203, 213, 225)
        self.cell(66, 8, f"Source: {self.source_name}", align="R")
        self.ln(16)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self.cell(95, 8, f"Generated {generated_utc}", align="L")
        self.cell(91, 8, f"Page {self.page_no()} of {{nb}}", align="R")


def _add_section_title(pdf: TrafficAnalysisPDF, title: str) -> None:
    """Render a consistent section heading with a dark accent underline."""
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 7, _safe_text(title, 90), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    y = pdf.get_y()
    pdf.set_draw_color(0, 180, 216)
    pdf.set_line_width(0.5)
    pdf.line(10, y, 200, y)
    pdf.ln(3)


def _add_table(
    pdf: TrafficAnalysisPDF,
    headers: list[str],
    rows: list[list[object]],
    col_widths: list[float],
    alignments: list[str] | None = None,
) -> None:
    """Render a clean bordered table with header styling and alternating row shading."""
    if not rows:
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 6, "No matching records available for this section.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        return

    aligns = alignments or ["L"] * len(headers)

    # Header row
    pdf.set_fill_color(17, 24, 39)
    pdf.set_text_color(248, 250, 252)
    pdf.set_font("Helvetica", "B", 8.5)
    for idx, heading in enumerate(headers):
        pdf.cell(col_widths[idx], 7, _safe_text(heading, 32), border=1, align=aligns[idx], fill=True)
    pdf.ln()

    # Data rows
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(30, 41, 59)
    for row_idx, row in enumerate(rows):
        # Prevent orphaned rows right at page boundary
        if pdf.get_y() > 268:
            pdf.add_page()
            pdf.set_fill_color(17, 24, 39)
            pdf.set_text_color(248, 250, 252)
            pdf.set_font("Helvetica", "B", 8.5)
            for idx, heading in enumerate(headers):
                pdf.cell(col_widths[idx], 7, _safe_text(heading, 32), border=1, align=aligns[idx], fill=True)
            pdf.ln()
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(30, 41, 59)

        fill_row = row_idx % 2 == 1
        pdf.set_fill_color(241, 245, 249) if fill_row else pdf.set_fill_color(255, 255, 255)
        for idx, value in enumerate(row):
            max_chars = max(10, int(col_widths[idx] * 0.58))
            pdf.cell(
                col_widths[idx],
                6.5,
                _safe_text(value, max_length=max_chars),
                border=1,
                align=aligns[idx],
                fill=fill_row,
            )
        pdf.ln()


def generate_pdf_report(
    source_filename: str,
    summary: dict,
    protocol_stats: pd.DataFrame,
    top_src_ips: pd.DataFrame,
    top_dst_ips: pd.DataFrame,
    endpoint_pairs: pd.DataFrame,
    port_activity: pd.DataFrame,
    dns_queries: pd.DataFrame,
    observations: list[dict],
    filter_note: str = "Full capture (no active filters)",
) -> bytes:
    """
    Build the complete traffic analysis PDF report and return raw PDF bytes.
    """
    pdf = TrafficAnalysisPDF(source_filename)
    pdf.alias_nb_pages()
    pdf.add_page()

    # 1. Capture Overview & Key Metrics
    _add_section_title(pdf, "1. Capture Overview & Traffic Summary")
    overview_rows = [
        ["Capture File", source_filename, "Filter Scope", filter_note],
        ["Start Time (UTC)", summary.get("start_time_utc", "N/A"), "End Time (UTC)", summary.get("end_time_utc", "N/A")],
        ["Total Packets", f"{summary.get('total_packets', 0):,}", "Total Volume", _format_bytes(summary.get("total_bytes", 0))],
        ["Capture Duration", f"{summary.get('capture_duration_s', 0)} s", "Packet Rate", f"{summary.get('packets_per_second', 0)} pkt/s"],
        ["Unique Source IPs", summary.get("unique_src_ips", 0), "Unique Dest IPs", summary.get("unique_dst_ips", 0)],
        [
            "Packet Size (Avg/Med)",
            f"{summary.get('avg_packet_size', 0)} / {summary.get('median_packet_size', 0)} B",
            "Size Range (Min/Max)",
            f"{summary.get('min_packet_size', 0)} / {summary.get('max_packet_size', 0)} B",
        ],
    ]
    _add_table(
        pdf,
        headers=["Metric", "Value", "Metric", "Value"],
        rows=overview_rows,
        col_widths=[36, 59, 36, 59],
        alignments=["L", "L", "L", "L"],
    )

    # 2. Protocol Distribution
    _add_section_title(pdf, "2. Protocol Distribution & Packet Size Statistics")
    proto_rows = [
        [
            row["protocol"],
            f"{int(row['packet_count']):,}",
            f"{row['packet_share_pct']}%",
            _format_bytes(row["total_bytes"]),
            f"{row['byte_share_pct']}%",
            f"{row['avg_size_bytes']} B",
            f"{int(row['min_size_bytes'])}-{int(row['max_size_bytes'])} B",
        ]
        for _, row in protocol_stats.head(12).iterrows()
    ]
    _add_table(
        pdf,
        headers=["Protocol", "Packets", "Pkt %", "Volume", "Byte %", "Avg Size", "Min-Max"],
        rows=proto_rows,
        col_widths=[26, 22, 20, 28, 20, 32, 42],
        alignments=["L", "R", "R", "R", "R", "R", "R"],
    )

    # 3. Top Source & Destination IPs
    _add_section_title(pdf, "3. Top Source IP Addresses (Max 10)")
    src_rows = [
        [
            row["ip_address"],
            f"{int(row['packets_sent']):,}",
            _format_bytes(row["bytes_sent"]),
            int(row["unique_destinations"]),
            row["protocols_used"],
        ]
        for _, row in top_src_ips.head(10).iterrows()
    ]
    _add_table(
        pdf,
        headers=["Source IP", "Packets Sent", "Bytes Sent", "Unique Dst", "Protocols"],
        rows=src_rows,
        col_widths=[45, 28, 30, 25, 62],
        alignments=["L", "R", "R", "R", "L"],
    )

    _add_section_title(pdf, "4. Top Destination IP Addresses (Max 10)")
    dst_rows = [
        [
            row["ip_address"],
            f"{int(row['packets_received']):,}",
            _format_bytes(row["bytes_received"]),
            int(row["unique_sources"]),
            row["protocols_used"],
        ]
        for _, row in top_dst_ips.head(10).iterrows()
    ]
    _add_table(
        pdf,
        headers=["Destination IP", "Packets Recv", "Bytes Recv", "Unique Src", "Protocols"],
        rows=dst_rows,
        col_widths=[45, 28, 30, 25, 62],
        alignments=["L", "R", "R", "R", "L"],
    )

    # 5. Endpoint Communication Pairs
    _add_section_title(pdf, "5. Endpoint Communication Pairs (Top 12)")
    pair_rows = [
        [
            row["src_ip"],
            row["dst_ip"],
            f"{int(row['packet_count']):,}",
            _format_bytes(row["total_bytes"]),
            row["protocols"],
            row["dst_ports"],
        ]
        for _, row in endpoint_pairs.head(12).iterrows()
    ]
    _add_table(
        pdf,
        headers=["Source IP", "Destination IP", "Packets", "Bytes", "Protocols", "Dst Ports"],
        rows=pair_rows,
        col_widths=[36, 36, 20, 24, 38, 36],
        alignments=["L", "L", "R", "R", "L", "L"],
    )

    # 6. Destination Port & Service Breakdown
    _add_section_title(pdf, "6. Top Destination Ports & Services (Top 10)")
    port_rows = [
        [
            int(row["dst_port"]),
            row["service"],
            f"{int(row['packet_count']):,}",
            _format_bytes(row["total_bytes"]),
            row["protocols"],
        ]
        for _, row in port_activity.head(10).iterrows()
    ]
    _add_table(
        pdf,
        headers=["Port", "Service", "Packets", "Bytes", "Protocols"],
        rows=port_rows,
        col_widths=[22, 50, 28, 32, 58],
        alignments=["R", "L", "R", "R", "L"],
    )

    # 7. DNS Queries Observed
    if not dns_queries.empty:
        _add_section_title(pdf, "7. DNS Queries Observed (Top 10)")
        dns_rows = [
            [row["dns_query"], f"{int(row['packet_count']):,}", row["requesting_ips"]]
            for _, row in dns_queries.head(10).iterrows()
        ]
        _add_table(
            pdf,
            headers=["Queried Domain", "DNS Packets", "Requesting Source IPs"],
            rows=dns_rows,
            col_widths=[85, 25, 80],
            alignments=["L", "R", "L"],
        )

    # 8. Deterministic Metric Observations
    _add_section_title(pdf, "8. Deterministic Traffic Observations")
    obs_rows = [
        [item.get("category", "-"), item.get("severity", "-"), item.get("finding", "-")]
        for item in observations
    ]
    _add_table(
        pdf,
        headers=["Category", "Level", "Observed Finding"],
        rows=obs_rows,
        col_widths=[40, 22, 128],
        alignments=["L", "L", "L"],
    )

    return bytes(pdf.output())
