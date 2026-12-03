"""Tests for the engine, alert manager, config loading and logging output."""

from __future__ import annotations

import json
import logging

import pytest

from ids.alerts import AlertManager, setup_logging
from ids.config import DEFAULT_CONFIG, load_config
from ids.detectors import Detector
from ids.engine import IDSEngine
from ids.models import Alert, PacketInfo, Severity
from ids.window import SlidingWindowCounter, SlidingWindowSet


def make_alert(ts=0.0, severity=Severity.HIGH, src="1.1.1.1", dst="2.2.2.2", detector="test"):
    return Alert(timestamp=ts, detector=detector, severity=severity, message="msg", src_ip=src, dst_ip=dst)


class TestAlertManager:
    def test_cooldown_suppresses_duplicates(self):
        mgr = AlertManager(cooldown=30)
        assert mgr.handle(make_alert(ts=0))
        assert not mgr.handle(make_alert(ts=10))
        assert mgr.handle(make_alert(ts=31))
        assert mgr.suppressed == 1
        assert mgr.emitted_count == 2

    def test_different_sources_not_suppressed(self):
        mgr = AlertManager(cooldown=30)
        assert mgr.handle(make_alert(src="1.1.1.1"))
        assert mgr.handle(make_alert(src="9.9.9.9"))

    def test_min_severity_filter(self):
        mgr = AlertManager(min_severity=Severity.HIGH)
        assert not mgr.handle(make_alert(severity=Severity.MEDIUM))
        assert mgr.handle(make_alert(severity=Severity.CRITICAL))

    def test_callback_and_failing_callback(self):
        received = []
        mgr = AlertManager()
        mgr.add_callback(lambda a: 1 / 0)  # broken notifier must not break the pipeline
        mgr.add_callback(received.append)
        assert mgr.handle(make_alert())
        assert len(received) == 1


class TestEngine:
    def test_from_default_config_loads_all_detectors(self):
        engine = IDSEngine.from_config(load_config())
        assert {d.name for d in engine.detectors} == set(DEFAULT_CONFIG["detectors"])

    def test_disabled_detector_is_skipped(self):
        config = load_config()
        config["detectors"]["port_scan"]["enabled"] = False
        engine = IDSEngine.from_config(config)
        assert "port_scan" not in {d.name for d in engine.detectors}

    def test_unknown_detector_raises(self):
        config = load_config()
        config["detectors"]["does_not_exist"] = {}
        with pytest.raises(ValueError):
            IDSEngine.from_config(config)

    def test_end_to_end_port_scan(self):
        engine = IDSEngine.from_config(load_config())
        for port in range(1, 101):
            engine.process(PacketInfo(timestamp=port * 0.01, protocol="TCP", src_ip="10.0.0.66", dst_ip="192.168.1.10", dst_port=port, tcp_flags="S"))
        assert engine.stats["packets"] == 100
        assert engine.stats["alerts_raised"] == 5   # every 20 ports
        assert engine.stats["alerts_emitted"] == 1  # the rest are inside the cooldown
        assert "Packets analyzed: 100" in engine.summary()

    def test_crashing_detector_does_not_stop_engine(self):
        class Broken(Detector):
            name = "broken"

            def inspect(self, pkt):
                raise RuntimeError("boom")

        engine = IDSEngine([Broken()], AlertManager())
        engine.process(PacketInfo(timestamp=0, protocol="TCP"))
        assert engine.stats["detector_errors"] == 1


class TestConfig:
    def test_partial_config_merges_with_defaults(self, tmp_path):
        path = tmp_path / "c.yaml"
        path.write_text("detectors:\n  port_scan:\n    threshold: 5\n", encoding="utf-8")
        cfg = load_config(path)
        assert cfg["detectors"]["port_scan"]["threshold"] == 5
        assert cfg["detectors"]["port_scan"]["window"] == 10  # default kept
        assert cfg["detectors"]["syn_flood"]["enabled"] is True

    def test_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_config(tmp_path / "nope.yaml")

    def test_bundled_config_is_valid(self):
        from pathlib import Path

        cfg = load_config(Path(__file__).resolve().parent.parent / "config.yaml")
        IDSEngine.from_config(cfg)


def test_logging_writes_text_and_json(tmp_path):
    setup_logging(log_dir=tmp_path, console=False)
    try:
        AlertManager().handle(make_alert(ts=1_700_000_000, severity=Severity.CRITICAL))
        for handler in logging.getLogger("ids.alerts").handlers:
            handler.flush()

        text = (tmp_path / "alerts.log").read_text(encoding="utf-8")
        assert "CRITICAL" in text and "[test] msg" in text

        record = json.loads((tmp_path / "alerts.jsonl").read_text(encoding="utf-8").strip())
        assert record["severity"] == "CRITICAL"
        assert record["src_ip"] == "1.1.1.1"
        assert record["@timestamp"].startswith("2023-11-14")
    finally:
        for name in ("ids", "ids.alerts"):
            for handler in logging.getLogger(name).handlers:
                handler.close()
            logging.getLogger(name).handlers.clear()


def test_sliding_windows_prune():
    counter = SlidingWindowCounter(window=5)
    counter.add("a", 0)
    counter.prune(100)
    assert len(counter) == 0

    distinct = SlidingWindowSet(window=5)
    assert distinct.add("k", 1, 0) == 1
    assert distinct.add("k", 2, 1) == 2
    assert distinct.add("k", 3, 10) == 1  # first two expired
