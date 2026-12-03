"""Parser tests. Skipped automatically if Scapy isn't installed."""

from __future__ import annotations

import pytest

scapy = pytest.importorskip("scapy.all")

from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402

from ids.parser import parse_packet  # noqa: E402


def test_tcp_syn():
    info = parse_packet(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=22, flags="S"))
    assert info.protocol == "TCP"
    assert info.dst_port == 22
    assert info.is_syn


def test_dns_query():
    info = parse_packet(Ether() / IP() / UDP(dport=53) / DNS(qd=DNSQR(qname="example.com")))
    assert info.protocol == "UDP"
    assert info.dns_query == "example.com"


def test_icmp():
    info = parse_packet(Ether() / IP() / ICMP(type=8))
    assert info.protocol == "ICMP" and info.icmp_type == 8


def test_arp_reply():
    info = parse_packet(Ether(src="aa:aa:aa:aa:aa:aa") / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:aa:aa:aa:aa:aa"))
    assert info.protocol == "ARP"
    assert info.arp_op == 2
    assert info.arp_psrc == "192.168.1.1"


def test_non_ip_packet_is_ignored():
    assert parse_packet(Ether(type=0x88CC)) is None
