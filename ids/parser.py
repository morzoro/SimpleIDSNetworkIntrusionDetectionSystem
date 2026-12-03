"""Convert Scapy packets into PacketInfo.

Scapy is imported lazily so the rest of the package (and the test suite)
works even on machines where Scapy isn't installed.
"""

from __future__ import annotations

from typing import Any, Optional

from .models import PacketInfo


def parse_packet(pkt: Any) -> Optional[PacketInfo]:
    """Return a PacketInfo for packets we care about, otherwise None."""
    from scapy.layers.dns import DNSQR
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether

    timestamp = float(getattr(pkt, "time", 0.0))
    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else None

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return PacketInfo(
            timestamp=timestamp,
            protocol="ARP",
            src_mac=src_mac,
            arp_op=int(arp.op),
            arp_psrc=arp.psrc,
            arp_hwsrc=arp.hwsrc,
            src_ip=arp.psrc,
            dst_ip=arp.pdst,
            length=len(pkt),
        )

    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
    else:
        return None

    info = PacketInfo(
        timestamp=timestamp,
        protocol="OTHER",
        src_ip=ip_layer.src,
        dst_ip=ip_layer.dst,
        src_mac=src_mac,
        length=len(pkt),
    )

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        info.protocol = "TCP"
        info.src_port = int(tcp.sport)
        info.dst_port = int(tcp.dport)
        info.tcp_flags = str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        info.protocol = "UDP"
        info.src_port = int(udp.sport)
        info.dst_port = int(udp.dport)
    elif pkt.haslayer(ICMP):
        info.protocol = "ICMP"
        info.icmp_type = int(pkt[ICMP].type)

    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode(errors="replace")
        info.dns_query = qname.rstrip(".")

    return info
