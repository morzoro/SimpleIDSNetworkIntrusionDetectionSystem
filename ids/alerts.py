"""Logging setup and alert handling (dedup, console, rotating log file, JSON lines)."""

from __future__ import annotations

import json
import logging
import sys
from collections import deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable, Hashable

from .models import Alert, Severity

LOGGER_NAME = "ids"
ALERT_LOGGER_NAME = "ids.alerts"

_COLORS = {
    logging.DEBUG: "\033[90m",
    logging.INFO: "\033[36m",
    logging.WARNING: "\033[33m",
    logging.ERROR: "\033[31m",
    logging.CRITICAL: "\033[1;41m",
}
_RESET = "\033[0m"

SEVERITY_TO_LEVEL = {
    Severity.LOW: logging.INFO,
    Severity.MEDIUM: logging.WARNING,
    Severity.HIGH: logging.ERROR,
    Severity.CRITICAL: logging.CRITICAL,
}


class ColorFormatter(logging.Formatter):
    """Colored console output, only when writing to a real terminal."""

    def __init__(self, fmt: str, use_color: bool) -> None:
        super().__init__(fmt, datefmt="%Y-%m-%d %H:%M:%S")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if self.use_color:
            return f"{_COLORS.get(record.levelno, '')}{text}{_RESET}"
        return text


class JsonLinesFormatter(logging.Formatter):
    """One JSON object per line, easy to ship into ELK/Splunk/Wazuh."""

    def format(self, record: logging.LogRecord) -> str:
        alert: Alert | None = getattr(record, "alert", None)
        payload = alert.to_dict() if alert else {"message": record.getMessage()}
        payload["@timestamp"] = datetime.fromtimestamp(
            alert.timestamp if alert else record.created, tz=timezone.utc
        ).isoformat()
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(
    log_dir: str | Path = "logs",
    level: str = "INFO",
    max_bytes: int = 5 * 1024 * 1024,
    backup_count: int = 5,
    console: bool = True,
) -> None:
    """Configure application logs (ids.log) and alert logs (alerts.log + alerts.jsonl)."""
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)
    text_fmt = "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s"

    root = logging.getLogger(LOGGER_NAME)
    root.setLevel(level.upper())
    root.handlers.clear()
    root.propagate = False

    app_file = RotatingFileHandler(log_path / "ids.log", maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
    app_file.setFormatter(logging.Formatter(text_fmt))
    root.addHandler(app_file)

    if console:
        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(ColorFormatter(text_fmt, use_color=sys.stdout.isatty()))
        root.addHandler(stream)

    alert_logger = logging.getLogger(ALERT_LOGGER_NAME)
    alert_logger.setLevel(logging.DEBUG)
    alert_logger.handlers.clear()
    # Alerts also propagate to the "ids" logger, so they appear on the console and in ids.log.
    alert_logger.propagate = True

    alerts_text = RotatingFileHandler(log_path / "alerts.log", maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
    alerts_text.setFormatter(logging.Formatter(text_fmt))
    alert_logger.addHandler(alerts_text)

    alerts_json = RotatingFileHandler(log_path / "alerts.jsonl", maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
    alerts_json.setFormatter(JsonLinesFormatter())
    alert_logger.addHandler(alerts_json)


class AlertManager:
    """Filters, de-duplicates and dispatches alerts.

    - min_severity: drop alerts below this level
    - cooldown: suppress identical alerts (same detector + src + dst) for N seconds,
      so a 10-minute flood doesn't produce 10,000 log lines
    """

    def __init__(self, min_severity: Severity = Severity.LOW, cooldown: float = 30.0) -> None:
        self.min_severity = min_severity
        self.cooldown = cooldown
        self.logger = logging.getLogger(ALERT_LOGGER_NAME)
        self._last_seen: dict[Hashable, float] = {}
        self.suppressed = 0
        self.emitted_count = 0
        self.recent: deque[Alert] = deque(maxlen=1000)  # bounded, safe for long live captures
        self._callbacks: list[Callable[[Alert], None]] = []
        # Called on every alert that passes filtering, before it is logged (see enrich.py).
        self.enricher: Callable[[Alert], None] | None = None
        self.attackers: dict[str, dict] = {}

    def add_callback(self, callback: Callable[[Alert], None]) -> None:
        """Register an extra sink, e.g. a webhook or e-mail notifier."""
        self._callbacks.append(callback)

    def handle(self, alert: Alert) -> bool:
        """Process one alert. Returns True if it was emitted, False if filtered or suppressed."""
        if alert.severity < self.min_severity:
            return False

        key = (alert.detector, alert.src_ip, alert.dst_ip)
        last = self._last_seen.get(key)
        if last is not None and alert.timestamp - last < self.cooldown:
            self.suppressed += 1
            return False
        self._last_seen[key] = alert.timestamp

        # Enrich only alerts that will actually be emitted: lookups (reverse DNS) cost time.
        if self.enricher is not None:
            try:
                self.enricher(alert)
            except Exception:
                logging.getLogger(LOGGER_NAME).exception("Alert enrichment failed")

        self.emitted_count += 1
        self.recent.append(alert)
        self._track_attacker(alert)
        self.logger.log(
            SEVERITY_TO_LEVEL[alert.severity],
            "[%s] %s | %s",
            alert.detector,
            alert.message,
            format_attacker(alert),
            extra={"alert": alert},
        )
        for callback in self._callbacks:
            try:
                callback(alert)
            except Exception:  # a broken notifier must never stop detection
                logging.getLogger(LOGGER_NAME).exception("Alert callback failed")
        return True

    def prune(self, now: float) -> None:
        cutoff = now - self.cooldown
        for key in [k for k, ts in self._last_seen.items() if ts < cutoff]:
            del self._last_seen[key]

    MAX_TRACKED_ATTACKERS = 10_000

    def _track_attacker(self, alert: Alert) -> None:
        key = alert.attacker_key
        if key is None:
            return
        entry = self.attackers.get(key)
        if entry is None:
            if len(self.attackers) >= self.MAX_TRACKED_ATTACKERS:
                return
            entry = self.attackers[key] = {
                "ip": alert.attacker_ip,
                "mac": alert.attacker_mac,
                "info": {},
                "alerts": 0,
                "detectors": {},
                "max_severity": alert.severity,
                "first_seen": alert.timestamp,
            }
        entry["alerts"] += 1
        entry["detectors"][alert.detector] = entry["detectors"].get(alert.detector, 0) + 1
        entry["max_severity"] = max(entry["max_severity"], alert.severity)
        entry["last_seen"] = alert.timestamp
        entry["ip"] = entry["ip"] or alert.attacker_ip
        entry["mac"] = entry["mac"] or alert.attacker_mac
        entry["info"].update(alert.attacker_info)

    def attacker_report(self, top: int = 10) -> list[str]:
        """Lines summarizing the most active attackers, most dangerous first."""
        ranked = sorted(
            self.attackers.values(),
            key=lambda e: (e["max_severity"], e["alerts"]),
            reverse=True,
        )[:top]
        lines = []
        for entry in ranked:
            who = entry["ip"] or f"MAC {entry['mac']}"
            detectors = ", ".join(entry["detectors"])
            extra = _describe(entry["info"].get("network"), entry["mac"] if entry["ip"] else None, entry["info"].get("hostname"))
            lines.append(
                f"{who:<18} {entry['alerts']:>3} alert(s), max {entry['max_severity'].name:<8} [{detectors}]"
                + (f" - {extra}" if extra else "")
            )
        return lines


def _describe(network: str | None, mac: str | None, hostname: str | None) -> str:
    parts = [p for p in (network, f"MAC {mac}" if mac else None, f"host {hostname}" if hostname else None) if p]
    return ", ".join(parts)


def format_attacker(alert: Alert) -> str:
    """One-line attacker description appended to every alert log line."""
    if alert.attacker_ip or alert.attacker_mac:
        who = alert.attacker_ip or f"unknown IP (MAC {alert.attacker_mac})"
        extra = _describe(
            alert.attacker_info.get("network"),
            alert.attacker_mac if alert.attacker_ip else None,
            alert.attacker_info.get("hostname"),
        )
        return f"Attacker: {who}" + (f" ({extra})" if extra else "")

    top = alert.details.get("top_sources")
    if top:
        sample = ", ".join(s["ip"] for s in top[:3])
        return f"Attacker: unknown, sources likely spoofed (most active: {sample})"
    return "Attacker: unknown"
