# Nameless Networking

A Python desktop app for local network discovery, connectivity monitoring, basic service audits, alerts, and PDF reports.

## Start the app

From this repository folder, install the required packages and run the app:

```powershell
py -m pip install -r requirements.txt
py -m nameless_monitor
```

For setup details and a map of the source files, see [`nameless_monitor/README.md`](nameless_monitor/README.md).

Scapy ARP discovery and UDP probes may require Npcap and elevated privileges on Windows. The app does not scan until you start a scan or audit from the UI.
