# Nameless Monitor

A Python desktop dashboard for local network discovery, connectivity monitoring,
common-port service auditing, event logging, email alerts, and PDF reports.

## Run

1. Install Python 3.10 or newer.
2. Install Npcap on Windows if you want Scapy ARP discovery. Run the app with
   administrator privileges when your packet capture setup requires it.
3. Open a terminal in the folder that contains `nameless_monitor`, install
   dependencies, and launch the package:

   ```powershell
   py -m pip install -r nameless_monitor\requirements.txt
   py -m nameless_monitor
   ```

## Code map

- `__main__.py` is the launch point. It creates the main window and starts the
  CustomTkinter event loop.
- `main.py` builds the screens and responds to button clicks. It owns the
  in-memory device list, event log, chart data, and alert settings.
- `config.py` contains the shared colors and the common TCP/UDP service lists.
- `models.py` defines a `Device`: its address, recent ping history, packet loss,
  and audit results.
- `network.py` does the slow network work: finds the local subnet, discovers
  devices, pings hosts, and checks common service ports.
- `reporting.py` formats the current session data into a PDF.

The usual action flow is **button → worker thread → message queue → screen
update**. The worker thread does not edit widgets directly; it sends its result
to a queue, and `main.py` applies that result on the UI thread. This keeps the
window responsive while a scan is running.

The monitoring and audit actions run only after you click their controls. Scans
are limited to the detected local IPv4 subnet, and discovery skips subnets with
more than 512 usable hosts.

## Included views

- **Monitor:** host details, average and min/max latency, packet loss, device
  table, and timestamped events.
- **Analytics:** latency history and a TCP/UDP service breakdown from completed
  audits.
- **Security:** common-port TCP checks plus optional Scapy UDP probes, with
  plain-language remediation suggestions.
- **Reports:** export a timestamped PDF snapshot using ReportLab.
- **Alerts:** optional SMTP email on the first threshold crossing in an incident.

SMTP host, sender, recipient, and any login credentials stay in memory for the
current app session and are not written to disk. Port 465 uses implicit TLS;
other ports use STARTTLS. The app sends a single alert email when a device first
crosses a threshold and logs delivery errors in the activity log.
