"""End-to-end test: generate the demo pcap and run the real CLI on it in a fresh Python process.

A fresh process matters: inside pytest other tests may already have imported `scapy.all`,
which would hide bugs where the CLI forgets to load Scapy's protocol layers.
Skipped automatically if Scapy isn't installed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("scapy")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_DETECTORS = {
    "port_scan",
    "brute_force",
    "syn_flood",
    "icmp_flood",
    "arp_spoof",
    "dns_anomaly",
    "suspicious_port",
}


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=120
    )


def test_demo_pcap_triggers_every_detector(tmp_path):
    pcap = tmp_path / "demo.pcap"
    gen = run("tools/generate_demo_pcap.py", "-o", str(pcap))
    assert gen.returncode == 0, gen.stderr
    assert "WARNING" not in gen.stderr, gen.stderr

    log_dir = tmp_path / "logs"
    result = run("-m", "ids", "--pcap", str(pcap), "--log-dir", str(log_dir))
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "unknown LL type" not in output

    alerts = [json.loads(line) for line in (log_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {a["detector"] for a in alerts} == EXPECTED_DETECTORS
    assert len(alerts) == len(EXPECTED_DETECTORS)  # one alert per attack, duplicates suppressed

    # Attacker attribution: the demo attacker is 192.168.1.66 with MAC de:ad:be:ef:00:66.
    by_detector = {a["detector"]: a for a in alerts}
    for name in ("port_scan", "brute_force", "icmp_flood", "arp_spoof", "suspicious_port"):
        assert by_detector[name]["attacker_ip"] == "192.168.1.66", name
        assert by_detector[name]["attacker_mac"] == "de:ad:be:ef:00:66", name
    assert by_detector["syn_flood"]["attacker_ip"] is None  # spoofed sources
    assert "192.168.1.66" in output and "Attackers (most dangerous first)" in output


def test_unknown_interface_gives_helpful_error(tmp_path):
    result = run("-m", "ids", "--iface", "definitely-not-an-iface0", "--log-dir", str(tmp_path))
    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert "Traceback" not in output
    assert "Available interfaces" in output
