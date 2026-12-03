"""Core data structures shared across the IDS."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Optional


class Severity(IntEnum):
    """Alert severity. IntEnum so severities can be compared and filtered."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"Unknown severity '{value}'. Valid: {valid}") from exc


@dataclass(slots=True)
class PacketInfo:
    """Normalized, library-independent view of a packet.

    Detectors work only with this class, never with Scapy objects directly.
    That keeps detection logic fast to test and independent of the capture backend.
    """

    timestamp: float
    protocol: str  # "TCP", "UDP", "ICMP", "ARP", "OTHER"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: str = ""  # Scapy-style flag string, e.g. "S", "SA", "R"
    icmp_type: Optional[int] = None
    src_mac: Optional[str] = None
    arp_op: Optional[int] = None  # 1 = who-has (request), 2 = is-at (reply)
    arp_psrc: Optional[str] = None
    arp_hwsrc: Optional[str] = None
    dns_query: Optional[str] = None
    length: int = 0

    @property
    def is_syn(self) -> bool:
        """Pure SYN (connection attempt), not SYN-ACK."""
        return "S" in self.tcp_flags and "A" not in self.tcp_flags


@dataclass(slots=True)
class Alert:
    """A single detection result."""

    timestamp: float
    detector: str
    severity: Severity
    message: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)
    # Who is attacking. Usually src_ip, but not always (e.g. reverse shell -> the remote listener,
    # ARP spoofing -> identified by MAC, distributed flood -> unknown/spoofed).
    attacker_ip: Optional[str] = None
    attacker_mac: Optional[str] = None
    # Filled by the enricher: network type, MAC, hostname...
    attacker_info: dict[str, Any] = field(default_factory=dict)

    @property
    def attacker_key(self) -> Optional[str]:
        """Stable identifier for the attacker: IP if known, otherwise MAC."""
        return self.attacker_ip or self.attacker_mac

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "detector": self.detector,
            "severity": self.severity.name,
            "message": self.message,
            "attacker_ip": self.attacker_ip,
            "attacker_mac": self.attacker_mac,
            "attacker_info": self.attacker_info,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "details": self.details,
        }
