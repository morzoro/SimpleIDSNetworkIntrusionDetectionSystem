"""Unit tests for detection rules. They use PacketInfo directly, so Scapy is not required."""

from __future__ import annotations

import pytest

from ids.detectors import (
    ArpSpoofDetector,
    BruteForceDetector,
    DnsAnomalyDetector,
    IcmpFloodDetector,
    PortScanDetector,
    SuspiciousPortDetector,
    SynFloodDetector,
)
from ids.models import PacketInfo, Severity


def tcp(src="10.0.0.66", dst="192.168.1.10", dport=80, flags="S", ts=0.0, sport=50000) -> PacketInfo:
    return PacketInfo(timestamp=ts, protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, tcp_flags=flags)


def run(detector, packets):
    alerts = []
    for pkt in packets:
        alerts.extend(detector.inspect(pkt))
    return alerts


class TestPortScan:
    def test_detects_scan(self):
        det = PortScanDetector(threshold=20, window=10)
        alerts = run(det, [tcp(dport=p, ts=p * 0.01) for p in range(1, 21)])
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.HIGH
        assert alerts[0].details["distinct_ports"] == 20

    def test_ignores_slow_scan_outside_window(self):
        det = PortScanDetector(threshold=20, window=10)
        # One port every second: never 20 distinct ports within 10 s.
        assert run(det, [tcp(dport=p, ts=float(p)) for p in range(1, 60)]) == []

    def test_ignores_repeated_connections_to_same_port(self):
        det = PortScanDetector(threshold=5, window=10)
        assert run(det, [tcp(dport=443, ts=i * 0.1) for i in range(100)]) == []

    def test_ignores_syn_ack(self):
        det = PortScanDetector(threshold=5, window=10)
        assert run(det, [tcp(dport=p, flags="SA", ts=p * 0.01) for p in range(1, 50)]) == []

    def test_separate_sources_are_counted_separately(self):
        det = PortScanDetector(threshold=10, window=10)
        pkts = [tcp(src=f"10.0.0.{p}", dport=p, ts=p * 0.01) for p in range(1, 30)]
        assert run(det, pkts) == []


class TestSynFlood:
    def test_detects_distributed_flood(self):
        det = SynFloodDetector(threshold=100, window=5)
        pkts = [tcp(src=f"203.0.113.{i % 250}", dport=80, ts=i * 0.001) for i in range(100)]
        alerts = run(det, pkts)
        assert len(alerts) == 1
        assert alerts[0].severity == Severity.CRITICAL
        assert alerts[0].src_ip is None  # many spoofed sources -> alert keyed on target
        assert alerts[0].details["unique_sources"] > 1

    def test_below_threshold(self):
        det = SynFloodDetector(threshold=100, window=5)
        assert run(det, [tcp(ts=i * 0.01) for i in range(99)]) == []


class TestIcmpFlood:
    def test_detects_ping_flood(self):
        det = IcmpFloodDetector(threshold=50, window=5)
        pkts = [PacketInfo(timestamp=i * 0.01, protocol="ICMP", src_ip="1.2.3.4", dst_ip="5.6.7.8", icmp_type=8) for i in range(50)]
        assert len(run(det, pkts)) == 1

    def test_ignores_echo_replies(self):
        det = IcmpFloodDetector(threshold=10, window=5)
        pkts = [PacketInfo(timestamp=i * 0.01, protocol="ICMP", src_ip="1.2.3.4", dst_ip="5.6.7.8", icmp_type=0) for i in range(50)]
        assert run(det, pkts) == []


class TestBruteForce:
    def test_detects_ssh_brute_force(self):
        det = BruteForceDetector(threshold=10, window=60)
        alerts = run(det, [tcp(dport=22, ts=i * 0.5, sport=40000 + i) for i in range(10)])
        assert len(alerts) == 1
        assert alerts[0].details["service"] == "SSH"

    def test_ignores_non_auth_ports(self):
        det = BruteForceDetector(threshold=5, window=60)
        assert run(det, [tcp(dport=443, ts=i * 0.1) for i in range(50)]) == []

    def test_custom_port_list(self):
        det = BruteForceDetector(threshold=3, window=60, ports=[8080])
        assert len(run(det, [tcp(dport=8080, ts=i) for i in range(3)])) == 1


class TestArpSpoof:
    @staticmethod
    def arp_reply(ip, mac, ts=0.0):
        return PacketInfo(timestamp=ts, protocol="ARP", arp_op=2, arp_psrc=ip, arp_hwsrc=mac, src_ip=ip)

    def test_detects_mac_change(self):
        det = ArpSpoofDetector()
        alerts = run(det, [self.arp_reply("192.168.1.1", "aa:aa:aa:aa:aa:aa"), self.arp_reply("192.168.1.1", "bb:bb:bb:bb:bb:bb", 1)])
        assert len(alerts) == 1
        assert alerts[0].details["previous_mac"] == "aa:aa:aa:aa:aa:aa"
        assert alerts[0].details["new_mac"] == "bb:bb:bb:bb:bb:bb"

    def test_same_mac_is_fine(self):
        det = ArpSpoofDetector()
        assert run(det, [self.arp_reply("192.168.1.1", "aa:aa:aa:aa:aa:aa", i) for i in range(10)]) == []

    def test_mac_comparison_is_case_insensitive(self):
        det = ArpSpoofDetector()
        assert run(det, [self.arp_reply("10.0.0.1", "AA:AA:AA:AA:AA:AA"), self.arp_reply("10.0.0.1", "aa:aa:aa:aa:aa:aa", 1)]) == []

    def test_trusted_binding_keeps_alerting(self):
        det = ArpSpoofDetector(trusted={"192.168.1.1": "aa:aa:aa:aa:aa:aa"})
        pkts = [self.arp_reply("192.168.1.1", "bb:bb:bb:bb:bb:bb", i) for i in range(3)]
        alerts = run(det, pkts)
        assert len(alerts) == 3
        assert all(a.details["trusted_binding"] for a in alerts)

    def test_ignores_arp_requests(self):
        det = ArpSpoofDetector()
        pkt = PacketInfo(timestamp=0, protocol="ARP", arp_op=1, arp_psrc="1.1.1.1", arp_hwsrc="cc:cc:cc:cc:cc:cc")
        assert det.inspect(pkt) == []


class TestDnsAnomaly:
    @staticmethod
    def dns(name):
        return PacketInfo(timestamp=0, protocol="UDP", src_ip="192.168.1.20", dst_ip="8.8.8.8", dst_port=53, dns_query=name)

    @pytest.mark.parametrize("name", ["google.com", "is.muni.cz", "www.github.com", "mail.seznam.cz"])
    def test_normal_domains_pass(self, name):
        assert DnsAnomalyDetector().inspect(self.dns(name)) == []

    def test_detects_tunneling_like_name(self):
        name = "a8f3k2j9x7q1m5n0p4r6t8v2w3y9z1b7.exfil.example.com"
        alerts = DnsAnomalyDetector().inspect(self.dns(name))
        assert len(alerts) == 1
        assert any("entropy" in r for r in alerts[0].details["reasons"])

    def test_detects_overly_long_name(self):
        name = ".".join(["sub"] * 25) + ".example.com"
        alerts = DnsAnomalyDetector(max_length=60).inspect(self.dns(name))
        assert len(alerts) == 1
        assert any("length" in r for r in alerts[0].details["reasons"])

    def test_entropy(self):
        assert DnsAnomalyDetector.shannon_entropy("aaaa") == 0
        assert DnsAnomalyDetector.shannon_entropy("abcd") == pytest.approx(2.0)


class TestSuspiciousPort:
    def test_detects_metasploit_port(self):
        alerts = SuspiciousPortDetector().inspect(tcp(dport=4444))
        assert len(alerts) == 1
        assert "Metasploit" in alerts[0].message

    def test_only_on_connection_attempt(self):
        assert SuspiciousPortDetector().inspect(tcp(dport=4444, flags="A")) == []

    def test_normal_port(self):
        assert SuspiciousPortDetector().inspect(tcp(dport=443)) == []


def test_severity_override_from_config():
    det = PortScanDetector(threshold=2, window=10, severity="critical")
    alerts = run(det, [tcp(dport=1), tcp(dport=2, ts=0.1)])
    assert alerts[0].severity == Severity.CRITICAL
