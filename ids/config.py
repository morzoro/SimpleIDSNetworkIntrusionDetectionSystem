"""Configuration loading with sensible defaults."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "logging": {
        "log_dir": "logs",
        "level": "INFO",
        "max_bytes": 5 * 1024 * 1024,
        "backup_count": 5,
    },
    "alerts": {
        "min_severity": "LOW",
        "cooldown": 30,
    },
    "enrichment": {
        "reverse_dns": True,
        "dns_timeout": 1.0,
    },
    "capture": {
        "interface": None,
        "bpf_filter": "",
    },
    "detectors": {
        "port_scan": {"enabled": True, "threshold": 20, "window": 10},
        "syn_flood": {"enabled": True, "threshold": 200, "window": 5},
        "icmp_flood": {"enabled": True, "threshold": 100, "window": 5},
        "brute_force": {"enabled": True, "threshold": 15, "window": 60},
        "arp_spoof": {"enabled": True, "trusted": {}},
        "dns_anomaly": {"enabled": True, "max_length": 60, "entropy_threshold": 4.0, "min_label_length": 20},
        "suspicious_port": {"enabled": True},
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load YAML config and merge it over the defaults. Missing keys fall back to defaults."""
    if path is None:
        return copy.deepcopy(DEFAULT_CONFIG)

    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with config_path.open(encoding="utf-8") as fh:
        user_config = yaml.safe_load(fh) or {}
    if not isinstance(user_config, dict):
        raise ValueError(f"Config file {config_path} must contain a YAML mapping at the top level")

    return _deep_merge(DEFAULT_CONFIG, user_config)
