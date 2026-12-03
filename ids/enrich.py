"""Attacker enrichment: who is behind an alert?

For every emitted alert we try to answer:
- Is the attacker on the local network or on the internet?
- What is its MAC address (local network only)?
- Does it have a hostname (reverse DNS)?
- For ARP spoofing, which IP belongs to the spoofing MAC?

The enricher learns IP <-> MAC pairs passively from observed traffic. It never sends
packets to the attacker; the only network activity is the optional reverse DNS lookup.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from collections import OrderedDict
from typing import Any, Optional

from .alerts import LOGGER_NAME
from .models import Alert, PacketInfo

log = logging.getLogger(f"{LOGGER_NAME}.enrich")


def classify_ip(ip: str) -> str:
    """Human-readable network type of an IP address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid address"
    if addr.is_loopback:
        return "this computer (loopback)"
    if addr.is_link_local:
        return "local network (link-local)"
    if addr.is_multicast:
        return "multicast"
    if addr.is_private:
        return "local network"
    if addr.is_global:
        return "internet"
    return "reserved"


def is_local(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_private or addr.is_link_local or addr.is_loopback


class _BoundedMap(OrderedDict):
    """Dict that forgets the least recently updated entries beyond `max_size`."""

    def __init__(self, max_size: int) -> None:
        super().__init__()
        self.max_size = max_size

    def put(self, key: Any, value: Any) -> None:
        self[key] = value
        self.move_to_end(key)
        while len(self) > self.max_size:
            self.popitem(last=False)


class AttackerEnricher:
    def __init__(self, reverse_dns: bool = True, dns_timeout: float = 1.0, max_hosts: int = 10_000) -> None:
        self.reverse_dns = reverse_dns
        self.dns_timeout = dns_timeout
        self.ip_to_mac: _BoundedMap = _BoundedMap(max_hosts)
        self.mac_to_ip: _BoundedMap = _BoundedMap(max_hosts)
        self._hostnames: _BoundedMap = _BoundedMap(max_hosts)

    def observe(self, pkt: PacketInfo) -> None:
        """Learn IP <-> MAC pairs from normal IP traffic on the local network.

        ARP packets are skipped on purpose: a spoofer's ARP replies contain a forged IP,
        so learning from them would map the attacker's MAC to the router's IP.
        """
        if pkt.protocol == "ARP" or not pkt.src_ip or not pkt.src_mac or not is_local(pkt.src_ip):
            return
        mac = pkt.src_mac.lower()
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return
        self.ip_to_mac.put(pkt.src_ip, mac)
        self.mac_to_ip.put(mac, pkt.src_ip)

    def enrich(self, alert: Alert) -> None:
        """Fill attacker_ip / attacker_mac / attacker_info on an alert, in place."""
        info: dict[str, Any] = {}

        if alert.attacker_mac:
            alert.attacker_mac = alert.attacker_mac.lower()
        if alert.attacker_ip is None and alert.attacker_mac:
            resolved = self.mac_to_ip.get(alert.attacker_mac)
            if resolved:
                alert.attacker_ip = resolved
                info["ip_source"] = "resolved from MAC address"

        ip = alert.attacker_ip
        if ip:
            info["network"] = classify_ip(ip)
            if is_local(ip):
                known_mac = self.ip_to_mac.get(ip)
                if alert.attacker_mac is None and known_mac:
                    alert.attacker_mac = known_mac
            hostname = self.hostname(ip)
            if hostname:
                info["hostname"] = hostname
        elif alert.attacker_mac:
            info["network"] = "local network"

        alert.attacker_info.update(info)

    def hostname(self, ip: str) -> Optional[str]:
        """Reverse DNS lookup with a timeout and a cache. Returns None if unknown."""
        if not self.reverse_dns or classify_ip(ip).startswith("this computer"):
            return None
        if ip in self._hostnames:
            return self._hostnames[ip]

        result: dict[str, str] = {}

        def lookup() -> None:
            try:
                result["name"] = socket.gethostbyaddr(ip)[0]
            except (OSError, UnicodeError):
                pass

        # A daemon thread lets us give up after `dns_timeout` without blocking packet processing
        # (socket.gethostbyaddr has no timeout parameter of its own).
        worker = threading.Thread(target=lookup, daemon=True)
        worker.start()
        worker.join(self.dns_timeout)
        name = result.get("name")
        if name == ip:
            name = None
        self._hostnames.put(ip, name)
        return name
