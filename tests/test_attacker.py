"""Tests for attacker identification and enrichment."""

from __future__ import annotations

import pytest

from ids.alerts import AlertManager, format_attacker
from ids.config import load_config
from ids.detectors import ArpSpoofDetector, PortScanDetector, SuspiciousPortDetector, SynFloodDetector
from ids.engine import IDSEngine
from ids.enrich import AttackerEnricher, classify_ip
from ids.models import Alert, PacketInfo, Severity

ATTACKER = "192.168.1.66"
ATTACKER_MAC = "de:ad:be:ef:00:66"
VICTIM = "192.168.1.10"


def tcp(src=ATTACKER, dst=VICTIM, dport=80, ts=0.0, src_mac=ATTACKER_MAC, flags="S") -> PacketInfo:
    return PacketInfo(timestamp=ts, protocol="TCP", src_ip=src, dst_ip=dst, dst_port=dport, tcp_flags=flags, src_mac=src_mac)


def arp_reply(ip, mac, ts=0.0) -> PacketInfo:
    return PacketInfo(timestamp=ts, protocol="ARP", arp_op=2, arp_psrc=ip, arp_hwsrc=mac, src_ip=ip, src_mac=mac)


@pytest.mark.parametrize(
    "ip, expected",
    [
        ("127.0.0.1", "this computer (loopback)"),
        ("192.168.1.66", "local network"),
        ("10.0.0.5", "local network"),
        ("169.254.1.1", "local network (link-local)"),
        ("8.8.8.8", "internet"),
        ("not-an-ip", "invalid address"),
    ],
)
def test_classify_ip(ip, expected):
    assert classify_ip(ip) == expected


class TestDetectorsSetAttacker:
    def test_port_scan_attacker_is_source(self):
        det = PortScanDetector(threshold=3, window=10)
        alerts = [a for p in range(1, 4) for a in det.inspect(tcp(dport=p, ts=p * 0.1))]
        assert alerts[0].attacker_ip == ATTACKER
        assert alerts[0].attacker_mac == ATTACKER_MAC

    def test_single_source_syn_flood_names_attacker(self):
        det = SynFloodDetector(threshold=10, window=5)
        alerts = [a for i in range(10) for a in det.inspect(tcp(ts=i * 0.01))]
        assert alerts[0].attacker_ip == ATTACKER

    def test_distributed_syn_flood_lists_top_sources(self):
        det = SynFloodDetector(threshold=30, window=5)
        pkts = [tcp(src=f"203.0.113.{i % 3}", ts=i * 0.01) for i in range(30)]
        alerts = [a for p in pkts for a in det.inspect(p)]
        assert alerts[0].attacker_ip is None
        top = alerts[0].details["top_sources"]
        assert {s["ip"] for s in top} == {"203.0.113.0", "203.0.113.1", "203.0.113.2"}
        assert sum(s["packets"] for s in top) == 30
        assert "spoofed" in format_attacker(alerts[0])

    def test_arp_spoof_attacker_is_new_mac_not_router_ip(self):
        det = ArpSpoofDetector()
        det.inspect(arp_reply("192.168.1.1", "aa:aa:aa:aa:aa:aa"))
        alert = det.inspect(arp_reply("192.168.1.1", ATTACKER_MAC, 1))[0]
        assert alert.attacker_ip is None  # 192.168.1.1 is the router being impersonated
        assert alert.attacker_mac == ATTACKER_MAC

    @pytest.mark.parametrize(
        "src, dst, expected",
        [
            ("192.168.1.10", "203.0.114.5", "203.0.114.5"),  # reverse shell calling out -> remote listener
            ("8.8.4.4", "192.168.1.10", "8.8.4.4"),  # internet connects to a backdoor here -> source
            ("192.168.1.10", "192.168.1.66", "192.168.1.66"),  # local: the listener on the port
        ],
    )
    def test_suspicious_port_direction(self, src, dst, expected):
        alert = SuspiciousPortDetector().inspect(tcp(src=src, dst=dst, dport=4444))[0]
        assert alert.attacker_ip == expected


class TestEnricher:
    def test_learns_mac_and_resolves_arp_spoofer_ip(self):
        enricher = AttackerEnricher(reverse_dns=False)
        enricher.observe(tcp())  # attacker's normal traffic reveals its IP <-> MAC pair
        alert = Alert(timestamp=0, detector="arp_spoof", severity=Severity.CRITICAL, message="m", attacker_mac=ATTACKER_MAC.upper())
        enricher.enrich(alert)
        assert alert.attacker_ip == ATTACKER
        assert alert.attacker_info["ip_source"] == "resolved from MAC address"
        assert alert.attacker_info["network"] == "local network"

    def test_does_not_learn_from_forged_arp(self):
        enricher = AttackerEnricher(reverse_dns=False)
        enricher.observe(arp_reply("192.168.1.1", ATTACKER_MAC))
        assert ATTACKER_MAC not in enricher.mac_to_ip

    def test_does_not_learn_mac_for_internet_ips(self):
        # Packets from the internet carry the router's MAC, not the sender's.
        enricher = AttackerEnricher(reverse_dns=False)
        enricher.observe(tcp(src="8.8.8.8", src_mac="aa:bb:cc:00:00:01"))
        assert "8.8.8.8" not in enricher.ip_to_mac

    def test_fills_mac_for_known_local_ip(self):
        enricher = AttackerEnricher(reverse_dns=False)
        enricher.observe(tcp())
        alert = Alert(timestamp=0, detector="x", severity=Severity.LOW, message="m", attacker_ip=ATTACKER)
        enricher.enrich(alert)
        assert alert.attacker_mac == ATTACKER_MAC

    def test_hostname_lookup_is_cached(self, monkeypatch):
        calls = []

        def fake_lookup(ip):
            calls.append(ip)
            return ("kali.local", [], [ip])

        monkeypatch.setattr("socket.gethostbyaddr", fake_lookup)
        enricher = AttackerEnricher(reverse_dns=True)
        assert enricher.hostname("192.168.1.66") == "kali.local"
        assert enricher.hostname("192.168.1.66") == "kali.local"
        assert calls == ["192.168.1.66"]

    def test_hostname_lookup_failure_returns_none(self, monkeypatch):
        def failing(ip):
            raise OSError("no PTR record")

        monkeypatch.setattr("socket.gethostbyaddr", failing)
        assert AttackerEnricher(reverse_dns=True).hostname("192.168.1.66") is None

    def test_no_dns_for_loopback(self, monkeypatch):
        monkeypatch.setattr("socket.gethostbyaddr", lambda ip: pytest.fail("should not be called"))
        assert AttackerEnricher(reverse_dns=True).hostname("127.0.0.1") is None


def test_format_attacker():
    alert = Alert(
        timestamp=0, detector="x", severity=Severity.HIGH, message="m",
        attacker_ip=ATTACKER, attacker_mac=ATTACKER_MAC,
        attacker_info={"network": "local network", "hostname": "kali.local"},
    )
    assert format_attacker(alert) == f"Attacker: {ATTACKER} (local network, MAC {ATTACKER_MAC}, host kali.local)"


def test_engine_reports_attackers_end_to_end():
    config = load_config()
    config["enrichment"]["reverse_dns"] = False
    engine = IDSEngine.from_config(config)

    for port in range(1, 30):  # port scan
        engine.process(tcp(dport=port, ts=port * 0.01))
    for i in range(20):  # SSH brute force
        engine.process(tcp(dport=22, ts=1 + i * 0.5))
    engine.process(arp_reply("192.168.1.1", "aa:aa:aa:aa:aa:aa", 20))
    engine.process(arp_reply("192.168.1.1", ATTACKER_MAC, 21))  # ARP spoofing by the same device

    alerts = list(engine.alerts.recent)
    assert {a.detector for a in alerts} == {"port_scan", "brute_force", "arp_spoof"}
    assert all(a.attacker_ip == ATTACKER for a in alerts)

    report = engine.alerts.attacker_report()
    assert len(report) == 1  # one attacker, all three attacks attributed to it
    assert report[0].startswith(ATTACKER)
    assert "3 alert(s)" in report[0] and "CRITICAL" in report[0]
    assert "arp_spoof" in report[0] and "port_scan" in report[0]


def test_alert_manager_without_enricher_still_logs_attacker():
    import logging

    records: list[logging.LogRecord] = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(record)

    handler = Collect()
    logger = logging.getLogger("ids.alerts")
    logger.addHandler(handler)  # attach directly: independent of other tests' logging setup
    try:
        AlertManager().handle(Alert(timestamp=0, detector="x", severity=Severity.HIGH, message="m", attacker_ip="8.8.8.8"))
    finally:
        logger.removeHandler(handler)
    assert any("Attacker: 8.8.8.8" in r.getMessage() for r in records)
