"""PDF report creation, separated from the GUI event handlers."""

from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .config import COMMON_TCP_PORTS, UDP_PORTS
from .models import Device


def create_pdf_report(
    output: Path,
    devices: dict[str, Device],
    events: list[tuple],
    audit_results: dict[str, tuple[list[int], list[int]]],
    host: str,
) -> None:
    """Write the current measurements, recent events, and audit results to PDF."""
    output.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output), pagesize=letter, title="Nameless Monitor Report")
    styles = getSampleStyleSheet()

    # Start the PDF with its title and the identity of the computer producing it.
    story = [
        Paragraph("Nameless Monitor — Network Snapshot", styles["Title"]),
        Paragraph(f"Generated {datetime.now():%Y-%m-%d %H:%M:%S}", styles["Normal"]),
        Spacer(1, 14),
        Paragraph(f"Reporting host: {escape(host)}", styles["Heading2"]),
    ]

    # Each discovered host gets one row with its current summary measurements.
    rows = [["Device", "IP address", "MAC address", "Average", "Min–max", "Loss"]]
    for device in sorted(devices.values(), key=lambda item: item.ip):
        rows.append([
            device.hostname,
            device.ip,
            device.mac,
            f"{device.average_latency:.1f} ms" if device.average_latency is not None else "—",
            device.min_max,
            f"{device.packet_loss:.1f}%" if device.sent else "—",
        ])
    if len(rows) == 1:
        rows.append(["No devices discovered", "—", "—", "—", "—", "—"])

    table = Table(rows, repeatRows=1, colWidths=[85, 65, 82, 65, 80, 42])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#162a44")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f2f6fb")),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cad4e0")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([table, Spacer(1, 16), Paragraph("Recent activity", styles["Heading2"])])

    # Escape event strings because ReportLab interprets Paragraph text as markup.
    for stamp, status, description in events[:40][::-1]:
        story.append(Paragraph(
            f"{stamp:%Y-%m-%d %H:%M:%S} · <b>{escape(status)}</b> · {escape(description)}",
            styles["BodyText"],
        ))

    # Include only audit targets with at least one observed open service.
    for ip, (tcp_ports, udp_ports) in audit_results.items():
        if not tcp_ports and not udp_ports:
            continue
        services = [f"TCP {port} {COMMON_TCP_PORTS[port][0]}" for port in tcp_ports]
        services.extend(f"UDP {port} {UDP_PORTS[port]}" for port in udp_ports)
        story.extend([
            Spacer(1, 10),
            Paragraph(f"Service audit — {escape(ip)}", styles["Heading3"]),
            Paragraph(escape(", ".join(services)), styles["BodyText"]),
        ])

    doc.build(story)
