"""Command-line interface.

Examples:
    sudo python -m ids --iface eth0
    python -m ids --pcap samples/demo_attacks.pcap
    python -m ids --pcap capture.pcap --config config.yaml --min-severity HIGH
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from typing import Any

from . import __version__
from .alerts import LOGGER_NAME, setup_logging
from .config import load_config
from .detectors import DETECTORS
from .engine import IDSEngine
from .models import Severity
from .parser import parse_packet

log = logging.getLogger(f"{LOGGER_NAME}.cli")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ids",
        description="Simple network Intrusion Detection System (Scapy-based).",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("-i", "--iface", help="Network interface for live capture (requires root).")
    source.add_argument("-r", "--pcap", help="Analyze a saved .pcap/.pcapng file instead of live traffic.")
    parser.add_argument("-c", "--config", help="Path to YAML config (defaults are used if omitted).")
    parser.add_argument("-f", "--filter", dest="bpf_filter", help="BPF filter, e.g. 'tcp or udp port 53'.")
    parser.add_argument("--log-dir", help="Directory for log files (default: logs).")
    parser.add_argument("--min-severity", choices=[s.name for s in Severity], help="Only report alerts at or above this level.")
    parser.add_argument("--no-dns", action="store_true", help="Don't look up attacker hostnames via reverse DNS.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Debug logging.")
    parser.add_argument("--list-detectors", action="store_true", help="List available detectors and exit.")
    parser.add_argument("--list-interfaces", action="store_true", help="List network interfaces and exit.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def apply_cli_overrides(config: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    if args.iface:
        config["capture"]["interface"] = args.iface
    if args.bpf_filter:
        config["capture"]["bpf_filter"] = args.bpf_filter
    if args.log_dir:
        config["logging"]["log_dir"] = args.log_dir
    if args.min_severity:
        config["alerts"]["min_severity"] = args.min_severity
    if args.no_dns or args.pcap:
        # For recorded captures, today's DNS answers say nothing about who owned an IP back then
        # (and demo IPs could even match real devices on your network), so skip lookups.
        config["enrichment"]["reverse_dns"] = False
    if args.verbose:
        config["logging"]["level"] = "DEBUG"
    return config


def _load_scapy() -> Any:
    """Import the full Scapy package.

    `scapy.all` registers all protocol layers (Ethernet, IP, ARP, DNS, ...). Importing only
    submodules such as `scapy.utils` leaves link-layer types unregistered, and PcapReader then
    decodes every packet as Raw ("unknown LL type") so nothing gets analyzed.
    """
    import scapy.all as scapy_all

    return scapy_all


def available_interfaces() -> list[str]:
    return sorted(_load_scapy().get_if_list())


def _make_handler(engine: IDSEngine):
    def handle(pkt: Any) -> None:
        engine.stats["captured"] += 1
        try:
            info = parse_packet(pkt)
        except Exception:
            engine.stats["parse_errors"] += 1
            log.debug("Could not parse packet", exc_info=True)
            return
        if info is not None:
            engine.process(info)

    return handle


def run_pcap(engine: IDSEngine, path: str, bpf_filter: str = "") -> None:
    scapy_all = _load_scapy()

    log.info("Analyzing capture file %s", path)
    handler = _make_handler(engine)
    if bpf_filter:
        # PcapReader can't apply BPF; sniff(offline=...) can (needs tcpdump installed).
        scapy_all.sniff(offline=path, filter=bpf_filter, prn=handler, store=False)
        return
    with scapy_all.PcapReader(path) as reader:
        for pkt in reader:
            handler(pkt)


def run_live(engine: IDSEngine, iface: str | None, bpf_filter: str = "") -> None:
    scapy_all = _load_scapy()

    if iface and iface not in scapy_all.get_if_list():
        raise ValueError(
            f"Interface '{iface}' not found. Available interfaces: {', '.join(available_interfaces())}"
        )
    iface = iface or str(scapy_all.conf.iface)
    log.info("Starting live capture on %s%s", iface, f" (filter: {bpf_filter})" if bpf_filter else "")
    log.info("Press Ctrl+C to stop.")
    scapy_all.sniff(iface=iface, filter=bpf_filter or None, prn=_make_handler(engine), store=False)


def _raise_keyboard_interrupt(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.list_detectors:
        for name, cls in DETECTORS.items():
            doc = (cls.__doc__ or "").strip().splitlines()[0]
            print(f"{name:<16} [{cls.default_severity.name:<8}] {doc}")
        return 0

    if args.list_interfaces:
        try:
            print("\n".join(available_interfaces()))
        except ImportError:
            print("Scapy is not installed. Run: pip install -r requirements.txt", file=sys.stderr)
            return 1
        return 0

    try:
        config = apply_cli_overrides(load_config(args.config), args)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return 2

    log_cfg = config["logging"]
    setup_logging(
        log_dir=log_cfg["log_dir"],
        level=log_cfg["level"],
        max_bytes=int(log_cfg["max_bytes"]),
        backup_count=int(log_cfg["backup_count"]),
    )

    try:
        engine = IDSEngine.from_config(config)
    except (TypeError, ValueError) as exc:
        log.error("Invalid detector configuration: %s", exc)
        return 2
    log.info("IDS %s started with detectors: %s", __version__, ", ".join(d.name for d in engine.detectors))

    try:
        import scapy  # noqa: F401
    except ImportError:
        log.error("Scapy is not installed. Run: pip install -r requirements.txt")
        return 1

    # Turn SIGTERM (e.g. systemd stop) into a clean shutdown with a summary.
    signal.signal(signal.SIGTERM, _raise_keyboard_interrupt)

    capture = config["capture"]
    try:
        if args.pcap:
            run_pcap(engine, args.pcap, capture.get("bpf_filter") or "")
        else:
            run_live(engine, capture.get("interface"), capture.get("bpf_filter") or "")
    except KeyboardInterrupt:
        log.info("Stopping...")
    except PermissionError:
        log.error("Permission denied. Live capture needs root: sudo python -m ids --iface <name>")
        return 1
    except FileNotFoundError as exc:
        log.error("File not found: %s", exc)
        return 1
    except OSError as exc:
        log.error("Capture failed: %s", exc)
        return 1
    except ValueError as exc:  # e.g. unknown interface, invalid BPF filter
        log.error("%s", exc)
        return 1
    finally:
        log.info(engine.summary())
        report = engine.alerts.attacker_report()
        if report:
            log.info("Attackers (most dangerous first):")
            for line in report:
                log.info("  %s", line)
        if engine.stats["captured"] and not engine.stats["packets"]:
            log.warning(
                "Captured %d packets but none could be decoded as IP/ARP traffic.", engine.stats["captured"]
            )

    return 0


if __name__ == "__main__":
    sys.exit(main())
