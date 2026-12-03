"""Shared labels, colors, and small service catalogs for the application."""

# The UI uses one palette so every screen feels like part of the same dashboard.
APP_NAME = "Nameless Monitor"
BG = "#0b1220"
PANEL = "#121d2f"
PANEL_ALT = "#17243a"
TEXT = "#e5edf8"
MUTED = "#91a3ba"
ACCENT = "#4da3ff"
GREEN = "#35c98b"
AMBER = "#f5b942"
RED = "#f06a75"

# These TCP ports are checked by the security page. The second value explains
# why an open service may need attention; it is guidance, not an automatic fix.
COMMON_TCP_PORTS = {
    21: ("FTP", "Disable FTP or replace it with SFTP; FTP sends credentials without encryption."),
    22: ("SSH", "Keep SSH patched and restrict access to trusted administrator devices."),
    23: ("Telnet", "Disable Telnet and use SSH; Telnet traffic is unencrypted."),
    25: ("SMTP", "Restrict mail relay access and require authenticated, encrypted submission."),
    53: ("DNS", "Limit DNS access to intended clients and keep the resolver updated."),
    80: ("HTTP", "Use HTTPS for sign-in or sensitive data and redirect plain HTTP where possible."),
    110: ("POP3", "Disable POP3 or require its encrypted form, POP3S."),
    139: ("NetBIOS", "Disable NetBIOS over TCP/IP where it is not needed; limit SMB to trusted LANs."),
    443: ("HTTPS", "Keep the HTTPS service and its TLS configuration up to date."),
    445: ("SMB", "Restrict SMB to trusted subnets and keep the host fully patched."),
    3306: ("MySQL", "Do not expose the database to the LAN unless required; restrict it to app hosts."),
    3389: ("RDP", "Restrict Remote Desktop to trusted administrators and require strong authentication."),
    5432: ("PostgreSQL", "Restrict database access to approved application hosts and trusted users."),
    5900: ("VNC", "Disable VNC if unused; otherwise use a protected tunnel and strong authentication."),
    8080: ("HTTP-alt", "Confirm this service is expected and protect its administrative endpoints."),
}

# These UDP services are probed when Scapy packet access is available.
UDP_PORTS = {53: "DNS", 67: "DHCP", 123: "NTP", 161: "SNMP", 5353: "mDNS"}
