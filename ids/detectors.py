"""Detection rules.

Every detector receives a normalized PacketInfo and returns zero or more Alerts.
Detectors keep their own state (sliding windows, tables) and must be cheap per packet.
"""

from __future__ import annotations

import ipaddress
import math
from abc import ABC, abstractmethod
from collections import Counter
from typing import Any

from .models import Alert, PacketInfo, Severity
from .window import SlidingWindowCounter, SlidingWindowSet

_SOURCE = object()  # sentinel: "attacker is the packet's source"

class Detector(ABC):
    """Base class for all detectors."""

    name: str = "base"
    default_severity: Severity = Severity.MEDIUM

    def __init__(self, **options: Any) -> None:
        self.severity = Severity.from_str(options.pop("severity")) if "severity" in options else self.default_severity
        self.options = options

    @abstractmethod
    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        """Analyze one packet and return any alerts it triggers."""

    def prune(self, now: float) -> None:
        """Release old state. Called periodically by the engine."""

    def _alert(
        self,
        pkt: PacketInfo,
        message: str,
        *,
        severity: Severity | None = None,
        attacker_ip: str | None | object = _SOURCE,
        attacker_mac: str | None = None,
        **details: Any,
    ) -> Alert:
        """Build an alert. By default the packet's source is the attacker; detectors override when it isn't."""
        if attacker_ip is _SOURCE:
            attacker_ip = pkt.src_ip
            attacker_mac = attacker_mac or pkt.src_mac
        return Alert(
            timestamp=pkt.timestamp,
            detector=self.name,
            severity=severity or self.severity,
            message=message,
            src_ip=pkt.src_ip,
            dst_ip=pkt.dst_ip,
            details=details,
            attacker_ip=attacker_ip,  # type: ignore[arg-type]
            attacker_mac=attacker_mac,
        )


class PortScanDetector(Detector):
    """One source probing many distinct ports on a host within a short time (e.g. nmap -sS)."""

    name = "port_scan"
    default_severity = Severity.HIGH

    def __init__(self, threshold: int = 20, window: float = 10.0, **options: Any) -> None:
        super().__init__(**options)
        self.threshold = threshold
        self.ports = SlidingWindowSet(window)

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        is_probe = (pkt.protocol == "TCP" and pkt.is_syn) or pkt.protocol == "UDP"
        if not is_probe or pkt.dst_port is None or pkt.src_ip is None:
            return []

        key = (pkt.src_ip, pkt.dst_ip)
        distinct = self.ports.add(key, (pkt.protocol, pkt.dst_port), pkt.timestamp)
        if distinct < self.threshold:
            return []

        sample = sorted(port for _, port in self.ports.values(key))[:10]
        self.ports.reset(key)  # start counting again so a long scan produces periodic alerts
        return [
            self._alert(
                pkt,
                f"Possible port scan: {pkt.src_ip} probed {distinct} ports on {pkt.dst_ip} "
                f"within {self.ports.window:.0f}s",
                distinct_ports=distinct,
                sample_ports=sample,
            )
        ]

    def prune(self, now: float) -> None:
        self.ports.prune(now)


class SynFloodDetector(Detector):
    """Very high rate of SYN packets towards one target (DoS attempt)."""

    name = "syn_flood"
    default_severity = Severity.CRITICAL

    def __init__(self, threshold: int = 200, window: float = 5.0, **options: Any) -> None:
        super().__init__(**options)
        self.threshold = threshold
        self.counter = SlidingWindowCounter(window)
        self.sources = SlidingWindowSet(window)
        self.source_counts: dict[tuple, Counter[str]] = {}

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.protocol != "TCP" or not pkt.is_syn or pkt.dst_ip is None:
            return []

        key = (pkt.dst_ip, pkt.dst_port)
        count = self.counter.add(key, pkt.timestamp)
        unique_sources = self.sources.add(key, pkt.src_ip, pkt.timestamp)
        self.source_counts.setdefault(key, Counter())[pkt.src_ip or "?"] += 1
        if count < self.threshold:
            return []

        top_sources = self.source_counts.pop(key).most_common(5)
        self.counter.reset(key)
        self.sources.reset(key)

        if unique_sources == 1:
            # Single source: we know exactly who is flooding.
            return [
                self._alert(
                    pkt,
                    f"Possible SYN flood: {count} SYN packets to {pkt.dst_ip}:{pkt.dst_port} "
                    f"in {self.counter.window:.0f}s from {pkt.src_ip}",
                    syn_count=count,
                    unique_sources=1,
                    target_port=pkt.dst_port,
                )
            ]

        # Many sources are usually spoofed (fake) addresses, so no single IP can be blamed.
        # The alert is keyed on the target, which also lets the AlertManager de-duplicate it.
        alert = self._alert(
            pkt,
            f"Possible SYN flood: {count} SYN packets to {pkt.dst_ip}:{pkt.dst_port} "
            f"in {self.counter.window:.0f}s from {unique_sources} sources (likely spoofed)",
            attacker_ip=None,
            syn_count=count,
            unique_sources=unique_sources,
            target_port=pkt.dst_port,
            top_sources=[{"ip": ip, "packets": n} for ip, n in top_sources],
        )
        alert.src_ip = None
        return [alert]

    def prune(self, now: float) -> None:
        self.counter.prune(now)
        self.sources.prune(now)
        for key in [k for k in self.source_counts if k not in self.counter]:
            del self.source_counts[key]


class IcmpFloodDetector(Detector):
    """Ping flood: many ICMP echo requests from one source."""

    name = "icmp_flood"
    default_severity = Severity.MEDIUM

    ECHO_REQUEST = 8

    def __init__(self, threshold: int = 100, window: float = 5.0, **options: Any) -> None:
        super().__init__(**options)
        self.threshold = threshold
        self.counter = SlidingWindowCounter(window)

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.protocol != "ICMP" or pkt.icmp_type != self.ECHO_REQUEST or pkt.src_ip is None:
            return []

        key = (pkt.src_ip, pkt.dst_ip)
        count = self.counter.add(key, pkt.timestamp)
        if count < self.threshold:
            return []

        self.counter.reset(key)
        return [
            self._alert(
                pkt,
                f"Possible ICMP flood: {count} echo requests from {pkt.src_ip} to {pkt.dst_ip} "
                f"in {self.counter.window:.0f}s",
                echo_requests=count,
            )
        ]

    def prune(self, now: float) -> None:
        self.counter.prune(now)


class BruteForceDetector(Detector):
    """Many connection attempts to an authentication service (SSH, RDP, FTP, ...)."""

    name = "brute_force"
    default_severity = Severity.HIGH

    DEFAULT_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL"}

    def __init__(
        self,
        threshold: int = 15,
        window: float = 60.0,
        ports: dict[int, str] | list[int] | None = None,
        **options: Any,
    ) -> None:
        super().__init__(**options)
        self.threshold = threshold
        if ports is None:
            self.ports = dict(self.DEFAULT_PORTS)
        elif isinstance(ports, dict):
            self.ports = {int(p): str(n) for p, n in ports.items()}
        else:
            self.ports = {int(p): self.DEFAULT_PORTS.get(int(p), f"port {p}") for p in ports}
        self.counter = SlidingWindowCounter(window)

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.protocol != "TCP" or not pkt.is_syn or pkt.dst_port not in self.ports:
            return []

        key = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        count = self.counter.add(key, pkt.timestamp)
        if count < self.threshold:
            return []

        self.counter.reset(key)
        service = self.ports[pkt.dst_port]
        return [
            self._alert(
                pkt,
                f"Possible {service} brute force: {count} connection attempts from {pkt.src_ip} "
                f"to {pkt.dst_ip}:{pkt.dst_port} in {self.counter.window:.0f}s",
                attempts=count,
                service=service,
                target_port=pkt.dst_port,
            )
        ]

    def prune(self, now: float) -> None:
        self.counter.prune(now)


class ArpSpoofDetector(Detector):
    """An IP address suddenly announced by a different MAC address (ARP cache poisoning / MITM)."""

    name = "arp_spoof"
    default_severity = Severity.CRITICAL

    ARP_REPLY = 2

    def __init__(self, trusted: dict[str, str] | None = None, **options: Any) -> None:
        super().__init__(**options)
        # Optional static IP -> MAC bindings, e.g. for the default gateway.
        self.trusted = {ip: mac.lower() for ip, mac in (trusted or {}).items()}
        self.table: dict[str, str] = dict(self.trusted)

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.protocol != "ARP" or pkt.arp_op != self.ARP_REPLY or not pkt.arp_psrc or not pkt.arp_hwsrc:
            return []

        ip, mac = pkt.arp_psrc, pkt.arp_hwsrc.lower()
        known = self.table.get(ip)
        if known is None:
            self.table[ip] = mac
            return []
        if known == mac:
            return []

        alerts = [
            self._alert(
                pkt,
                f"Possible ARP spoofing: {ip} changed from {known} to {mac}",
                # The packet claims to come from `ip` (e.g. the router), which is exactly the lie.
                # The real attacker is the device with the new MAC; the enricher looks up its IP.
                attacker_ip=None,
                attacker_mac=mac,
                ip=ip,
                previous_mac=known,
                new_mac=mac,
                trusted_binding=ip in self.trusted,
            )
        ]
        # Keep trusted bindings pinned, otherwise follow the change to avoid alerting on every packet.
        if ip not in self.trusted:
            self.table[ip] = mac
        return alerts


class DnsAnomalyDetector(Detector):
    """Suspicious DNS queries: very long or high-entropy names typical for DNS tunneling / exfiltration."""

    name = "dns_anomaly"
    default_severity = Severity.MEDIUM

    def __init__(self, max_length: int = 60, entropy_threshold: float = 4.0, min_label_length: int = 20, **options: Any) -> None:
        super().__init__(**options)
        self.max_length = max_length
        self.entropy_threshold = entropy_threshold
        self.min_label_length = min_label_length

    @staticmethod
    def shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text)
        total = len(text)
        return -sum((c / total) * math.log2(c / total) for c in counts.values())

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if not pkt.dns_query:
            return []

        name = pkt.dns_query
        reasons: list[str] = []
        if len(name) > self.max_length:
            reasons.append(f"length {len(name)} > {self.max_length}")

        longest_label = max(name.split("."), key=len)
        entropy = self.shannon_entropy(longest_label)
        if len(longest_label) >= self.min_label_length and entropy >= self.entropy_threshold:
            reasons.append(f"high-entropy label (entropy {entropy:.2f})")

        if not reasons:
            return []
        return [
            self._alert(
                pkt,
                f"Suspicious DNS query from {pkt.src_ip}: {name[:80]} ({'; '.join(reasons)})",
                query=name,
                length=len(name),
                entropy=round(entropy, 2),
                reasons=reasons,
            )
        ]


class SuspiciousPortDetector(Detector):
    """Traffic to ports commonly used by backdoors, reverse shells and legacy malware."""

    name = "suspicious_port"
    default_severity = Severity.MEDIUM

    DEFAULT_PORTS = {
        4444: "Metasploit default listener",
        1337: "common backdoor",
        31337: "Back Orifice / elite backdoor",
        6667: "IRC (botnet C2)",
        12345: "NetBus",
        5555: "Android Debug Bridge",
    }

    def __init__(self, ports: dict[int, str] | list[int] | None = None, **options: Any) -> None:
        super().__init__(**options)
        if ports is None:
            self.ports = dict(self.DEFAULT_PORTS)
        elif isinstance(ports, dict):
            self.ports = {int(p): str(d) for p, d in ports.items()}
        else:
            self.ports = {int(p): self.DEFAULT_PORTS.get(int(p), "suspicious port") for p in ports}

    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.protocol not in ("TCP", "UDP") or pkt.dst_port not in self.ports:
            return []
        if pkt.protocol == "TCP" and not pkt.is_syn:
            return []  # alert once per connection attempt, not on every packet
        description = self.ports[pkt.dst_port]
        attacker = self.guess_attacker(pkt.src_ip, pkt.dst_ip)
        return [
            self._alert(
                pkt,
                f"Connection to suspicious port {pkt.dst_port} ({description}) "
                f"from {pkt.src_ip} to {pkt.dst_ip}",
                attacker_ip=attacker,
                attacker_mac=pkt.src_mac if attacker == pkt.src_ip else None,
                port=pkt.dst_port,
                description=description,
            )
        ]

    @staticmethod
    def guess_attacker(src: str | None, dst: str | None) -> str | None:
        """Which side of a suspicious-port connection is the attacker?

        - outside -> inside: someone from the internet connects to a backdoor here -> source
        - inside -> outside: a compromised machine calls home (reverse shell, C2) -> destination
        - otherwise: the host listening on the suspicious port (the destination) is the suspicious one
        """
        def is_internal(ip: str | None) -> bool:
            try:
                return ip is not None and not ipaddress.ip_address(ip).is_global
            except ValueError:
                return False

        if src and dst and not is_internal(src) and is_internal(dst):
            return src
        return dst


DETECTORS: dict[str, type[Detector]] = {
    cls.name: cls
    for cls in (
        PortScanDetector,
        SynFloodDetector,
        IcmpFloodDetector,
        BruteForceDetector,
        ArpSpoofDetector,
        DnsAnomalyDetector,
        SuspiciousPortDetector,
    )
}
