"""Detection engine: routes packets through detectors and alerts through the AlertManager."""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any, Iterable

from .alerts import LOGGER_NAME, AlertManager
from .detectors import DETECTORS, Detector
from .enrich import AttackerEnricher
from .models import Alert, PacketInfo, Severity

log = logging.getLogger(f"{LOGGER_NAME}.engine")


class IDSEngine:
    PRUNE_INTERVAL = 30.0  # seconds of packet time between state cleanups

    def __init__(
        self,
        detectors: Iterable[Detector],
        alert_manager: AlertManager,
        enricher: AttackerEnricher | None = None,
    ) -> None:
        self.detectors = list(detectors)
        self.alerts = alert_manager
        self.enricher = enricher
        if enricher is not None:
            alert_manager.enricher = enricher.enrich
        self.stats: Counter[str] = Counter()
        self._last_prune: float | None = None

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "IDSEngine":
        detectors: list[Detector] = []
        for name, options in config.get("detectors", {}).items():
            options = dict(options or {})
            if not options.pop("enabled", True):
                log.info("Detector '%s' disabled", name)
                continue
            detector_cls = DETECTORS.get(name)
            if detector_cls is None:
                raise ValueError(f"Unknown detector '{name}'. Available: {', '.join(DETECTORS)}")
            detectors.append(detector_cls(**options))
            log.debug("Loaded detector '%s' with options %s", name, options)

        alert_cfg = config.get("alerts", {})
        manager = AlertManager(
            min_severity=Severity.from_str(str(alert_cfg.get("min_severity", "LOW"))),
            cooldown=float(alert_cfg.get("cooldown", 30)),
        )
        enrich_cfg = config.get("enrichment", {})
        enricher = AttackerEnricher(
            reverse_dns=bool(enrich_cfg.get("reverse_dns", True)),
            dns_timeout=float(enrich_cfg.get("dns_timeout", 1.0)),
        )
        return cls(detectors, manager, enricher)

    def process(self, pkt: PacketInfo) -> list[Alert]:
        """Run one packet through all detectors. Returns the alerts that were actually emitted."""
        self.stats["packets"] += 1
        self.stats[f"proto_{pkt.protocol}"] += 1
        if self.enricher is not None:
            self.enricher.observe(pkt)

        emitted: list[Alert] = []
        for detector in self.detectors:
            try:
                alerts = detector.inspect(pkt)
            except Exception:
                # One buggy rule or malformed packet must not kill the whole IDS.
                self.stats["detector_errors"] += 1
                log.exception("Detector '%s' failed on packet %s", detector.name, pkt)
                continue
            for alert in alerts:
                self.stats["alerts_raised"] += 1
                if self.alerts.handle(alert):
                    self.stats["alerts_emitted"] += 1
                    emitted.append(alert)

        self._maybe_prune(pkt.timestamp)
        return emitted

    def _maybe_prune(self, now: float) -> None:
        if self._last_prune is None:
            self._last_prune = now
            return
        if now - self._last_prune < self.PRUNE_INTERVAL:
            return
        for detector in self.detectors:
            detector.prune(now)
        self.alerts.prune(now)
        self._last_prune = now

    def summary(self) -> str:
        protocols = ", ".join(
            f"{key.removeprefix('proto_')}={value}" for key, value in sorted(self.stats.items()) if key.startswith("proto_")
        )
        captured = f"Captured: {self.stats['captured']} | " if "captured" in self.stats else ""
        return (
            f"{captured}Packets analyzed: {self.stats['packets']} ({protocols or 'none'}) | "
            f"Alerts emitted: {self.stats['alerts_emitted']} | "
            f"Suppressed duplicates: {self.alerts.suppressed} | "
            f"Detector errors: {self.stats['detector_errors']}"
        )
