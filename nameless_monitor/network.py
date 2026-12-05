"""Network operations kept separate from the window and its widgets."""

from __future__ import annotations

import ipaddress
import platform
import queue
import socket
import subprocess
import threading
import time

from .config import COMMON_TCP_PORTS, UDP_PORTS

# Scapy is optional: ICMP ping fallback still supports basic discovery when the
# packet-capture driver or Scapy package is unavailable.
try:
    from scapy.all import ARP, Ether, IP, UDP, conf, sr1, srp
except ImportError:
    ARP = Ether = IP = UDP = conf = sr1 = srp = None


def _network_from_route(network: int, mask: int) -> ipaddress.IPv4Network:
    """Turn Scapy's numeric route address and mask into a readable subnet."""
    network_address = ipaddress.IPv4Address(network)
    netmask = ipaddress.IPv4Address(mask)
    prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
    return ipaddress.IPv4Network((network_address, prefix), strict=False)


def guess_local_subnet() -> ipaddress.IPv4Network:
    """Prefer the default internet route, with a /24 hostname fallback."""
    if conf is not None:
        route_table = conf.route.routes
        default_routes = []

        # The default route is usually the active Wi-Fi or Ethernet connection.
        # Prefer it over a more-specific route added by a VPN such as Radmin.
        for network, mask, gateway, interface, address, metric in route_table:
            try:
                route_network = _network_from_route(network, mask)
                source_ip = ipaddress.IPv4Address(address)
                gateway_ip = ipaddress.IPv4Address(gateway)
                if (route_network.network_address.is_unspecified
                        and route_network.prefixlen == 0 and not source_ip.is_unspecified
                        and not gateway_ip.is_unspecified):
                    default_routes.append((metric, interface, source_ip))
            except (ValueError, ipaddress.AddressValueError):
                continue

        # Find the directly connected subnet that contains the default route's
        # source address. Ignore /32 host routes, which cover only this laptop.
        if default_routes:
            _metric, default_interface, source_ip = min(default_routes, key=lambda item: item[0])
            local_routes = []
            for network, mask, gateway, interface, _address, metric in route_table:
                try:
                    gateway_ip = ipaddress.IPv4Address(gateway)
                    candidate = _network_from_route(network, mask)
                    if (interface == default_interface and gateway_ip.is_unspecified
                            and 0 < candidate.prefixlen < 32 and source_ip in candidate):
                        local_routes.append((candidate.prefixlen, -metric, candidate))
                except (ValueError, ipaddress.AddressValueError):
                    continue
            if local_routes:
                return max(local_routes, key=lambda route: (route[0], route[1]))[2]

        # Keep the previous route-based choice only when no default route exists.
        routes = []
        for network, mask, _gateway, _interface, address, metric in route_table:
            if not address or address == "0.0.0.0":
                continue
            try:
                candidate = _network_from_route(network, mask)
                # A /32 route is just one IP address, not a subnet to discover.
                if 0 < candidate.prefixlen < 32:
                    routes.append((candidate.prefixlen, -metric, candidate))
            except (ValueError, ipaddress.AddressValueError):
                continue
        if routes:
            return max(routes, key=lambda route: (route[0], route[1]))[2]

    address = socket.gethostbyname(socket.gethostname())
    if address.startswith("127."):
        raise RuntimeError("Could not detect a LAN IPv4 address. Connect to the network and retry.")
    return ipaddress.IPv4Network(f"{address}/24", strict=False)


def discover_devices(max_hosts: int = 512) -> tuple[list[tuple[str, str]], str | None]:
    """Find responding hosts on the local subnet; never scan an oversized range."""
    network = guess_local_subnet()
    hosts = list(network.hosts())
    if len(hosts) > max_hosts:
        raise RuntimeError(
            f"Detected subnet {network} has {len(hosts)} hosts. "
            f"Narrow it to {max_hosts} hosts or fewer before scanning."
        )

    # Prefer a single ARP sweep because it returns both an IP and a MAC address.
    if srp is not None:
        try:
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
            # Send the ARP request through the same interface used to reach this subnet.
            iface = conf.route.route(str(network.network_address))[0] if conf is not None else None
            answered, _ = srp(packet, iface=iface, timeout=2, verbose=0)
            found = [(received.psrc, received.hwsrc) for _, received in answered]
            if found:
                # ARP can return only part of the subnet, so ping the addresses
                # it did not find and combine both sets instead of stopping early.
                arp_devices = dict(found)
                remaining_hosts = [host for host in hosts if str(host) not in arp_devices]
                ping_devices = _ping_discovery(remaining_hosts)
                for address, mac in ping_devices:
                    arp_devices.setdefault(address, mac)
                combined = sorted(
                    arp_devices.items(), key=lambda device: ipaddress.IPv4Address(device[0])
                )
                notice = (
                    f"ARP found {len(found)} device(s); ping found "
                    f"{len(ping_devices)} additional device(s)."
                )
                return combined, notice
            notice = "ARP discovery found no devices; trying ping fallback."
        except Exception as exc:  # Npcap, permissions, or interface errors.
            notice = f"ARP discovery unavailable ({exc}); trying ping fallback."
    else:
        notice = "Scapy is unavailable; trying ping fallback."

    # Ping fallback is bounded to 48 workers so a small LAN is not flooded.
    return _ping_discovery(hosts), notice


def _ping_discovery(hosts: list[ipaddress.IPv4Address]) -> list[tuple[str, str]]:
    """Check the candidate IPs concurrently and return responders without MACs."""
    found: list[tuple[str, str]] = []
    results: queue.Queue[str] = queue.Queue()
    iterator = iter(hosts)
    lock = threading.Lock()

    def worker() -> None:
        while True:
            # A lock makes taking the next address safe across worker threads.
            with lock:
                address = next(iterator, None)
            if address is None:
                return
            if ping_host(str(address), timeout_ms=450) is not None:
                results.put(str(address))

    worker_count = min(48, max(1, len(hosts)))
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(worker_count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=12)
    while not results.empty():
        found.append((results.get(), "Unknown"))
    return found


def ping_host(address: str, timeout_ms: int = 1200) -> float | None:
    """Return one ping round-trip time in ms, or None when no reply arrives."""
    windows = platform.system().lower() == "windows"
    if windows:
        args = ["ping", "-n", "1", "-w", str(timeout_ms), address]
    else:
        args = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), address]

    started = time.perf_counter()
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout_ms / 1000 + 1
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None

    # Prefer the operating system's displayed time; use a stopwatch as fallback.
    import re

    match = re.search(r"(?:time|time<)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", result.stdout.lower())
    return float(match.group(1)) if match else (time.perf_counter() - started) * 1000


def scan_services(target: str) -> tuple[list[int], list[int], str | None]:
    """Check a small common-port list and report open TCP/UDP responders."""
    open_tcp: list[int] = []
    for port in COMMON_TCP_PORTS:
        try:
            # A TCP handshake confirms a responding listening service.
            with socket.create_connection((target, port), timeout=0.35):
                open_tcp.append(port)
        except OSError:
            pass

    open_udp: list[int] = []
    udp_notice = None
    if sr1 is not None and IP is not None and UDP is not None:
        for port in UDP_PORTS:
            try:
                # UDP has no handshake, so only a returned UDP packet counts as a response.
                reply = sr1(IP(dst=target) / UDP(dport=port), timeout=0.35, verbose=0)
                if reply is not None and UDP in reply:
                    open_udp.append(port)
            except Exception:
                udp_notice = "UDP probes stopped; Scapy raw packet access was unavailable."
                break
    else:
        udp_notice = "UDP probes skipped; install Scapy and configure packet capture to enable them."

    return open_tcp, open_udp, udp_notice
