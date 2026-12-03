"""Small data objects used by the dashboard."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Device:
    """One discovered host plus the measurements collected for it."""

    # Stable identity fields come from the subnet scan and reverse DNS lookup.
    ip: str
    mac: str = "Unknown"
    hostname: str = "Unknown"

    # `history` stores (time, milliseconds); None means the ping was lost.
    latency_ms: float | None = None
    history: list[tuple[datetime, float | None]] = field(default_factory=list)
    sent: int = 0
    lost: int = 0
    consecutive_failures: int = 0

    # Audit results are kept with the device for later display and reporting.
    open_tcp: list[int] = field(default_factory=list)
    open_udp: list[int] = field(default_factory=list)

    @property
    def packet_loss(self) -> float:
        """Return loss over the latest 20 checks, rather than since app launch."""
        recent = self.history[-20:]
        lost = sum(value is None for _, value in recent)
        return lost / len(recent) * 100 if recent else 0.0

    @property
    def average_latency(self) -> float | None:
        """Average successful ping times from the retained history."""
        values = [latency for _, latency in self.history if latency is not None]
        return sum(values) / len(values) if values else None

    @property
    def min_max(self) -> str:
        """Format the smallest and largest successful ping times for the UI."""
        values = [latency for _, latency in self.history if latency is not None]
        return f"{min(values):.1f}–{max(values):.1f} ms" if values else "—"
