# Simple IDS – Network Intrusion Detection System

A lightweight network **Intrusion Detection System** written in Python with **Scapy**.
It inspects live traffic or `.pcap` files, detects common attacks and suspicious behaviour,
and produces structured alerts (console, rotating log files and JSON lines ready for a SIEM).

## Features

| Detector | What it catches | Default severity |
|---|---|---|
| `port_scan` | One source probing many distinct TCP/UDP ports in a short time (e.g. `nmap -sS`) | HIGH |
| `syn_flood` | High rate of SYN packets to one target, incl. spoofed/distributed sources | CRITICAL |
| `icmp_flood` | Ping flood (many ICMP echo requests) | MEDIUM |
| `brute_force` | Repeated connection attempts to SSH, RDP, FTP, Telnet, VNC, MySQL, PostgreSQL | HIGH |
| `arp_spoof` | IP address re-announced with a different MAC (ARP poisoning / MITM), optional pinned bindings | CRITICAL |
| `dns_anomaly` | Overly long or high-entropy DNS names typical for DNS tunneling / data exfiltration | MEDIUM |
| `suspicious_port` | Connections to backdoor / reverse-shell / C2 ports (4444, 1337, 31337, 6667, ...) | MEDIUM |

Every alert also says **who is attacking**:

- attacker IP address, and whether it is on the **local network** or the **internet**
- attacker **MAC address** (local network), learned passively from observed traffic
- **hostname** via reverse DNS (live mode, cached, with timeout)
- for **ARP spoofing**, the spoofer's real IP is resolved from its MAC (the packet itself claims to be the router)
- for **reverse shells** (e.g. port 4444), the remote listener is reported, not the infected machine
- for **distributed SYN floods**, sources are likely spoofed, so the most active ones are listed instead
- at exit, a **ranking of attackers** with all their alerts

Engineering highlights:

- **Sliding time windows** with packet timestamps, so detection works the same for live capture and pcap replay.
- **Alert de-duplication** (cooldown per detector + source + destination) so a flood doesn't produce 10,000 log lines.
- **Three log outputs:** colored console, rotating `alerts.log`, and `alerts.jsonl` (one JSON object per line, easy to ingest into ELK, Splunk or Wazuh).
- **Fault isolation:** a crashing rule or malformed packet is logged and counted, but never stops the IDS.
- **Bounded memory:** old state is pruned periodically, safe for long-running captures.
- **Backend-independent detection:** detectors work on a normalized `PacketInfo`, so they're unit-tested without Scapy or root.
- **YAML configuration** with defaults, per-detector thresholds, severity overrides and enable/disable switches.

## Architecture

```
  Scapy sniff / PcapReader
            │  raw packets
            ▼
     parser.parse_packet ──► PacketInfo (normalized)
            │
            ▼
        IDSEngine ──► AttackerEnricher.observe (learns IP <-> MAC)
            │
            ├──────► Detector 1..N (sliding windows, state tables)
            │                 │ Alert
            ▼                 ▼
        statistics       AlertManager (severity filter, cooldown)
                              │
                              ▼
                     AttackerEnricher.enrich (network type, MAC, hostname)
                              │
                ┌─────────────┼──────────────┬──────────────┐
                ▼             ▼              ▼              ▼
            console      alerts.log     alerts.jsonl   attacker ranking
```

```
simple-ids/
├── ids/
│   ├── cli.py         # argument parsing, live / pcap capture
│   ├── engine.py      # routes packets to detectors, stats, pruning
│   ├── detectors.py   # detection rules
│   ├── window.py      # sliding-window counters
│   ├── alerts.py      # logging setup, AlertManager, attacker ranking
│   ├── enrich.py      # attacker enrichment (network type, MAC, hostname)
│   ├── parser.py      # Scapy packet -> PacketInfo
│   ├── models.py      # PacketInfo, Alert, Severity
│   └── config.py      # YAML loading + defaults
├── tools/generate_demo_pcap.py   # synthetic attack traffic for safe testing
├── tests/                        # pytest suite
└── config.yaml
```

## Installation

```bash
git clone <your-repo-url> simple-ids && cd simple-ids
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Usage

### 1. Safe demo (no root, no real attacks)

```bash
python tools/generate_demo_pcap.py            # creates samples/demo_attacks.pcap
python -m ids --pcap samples/demo_attacks.pcap
```

Expected result: 7 alerts, one per simulated attack (port scan, SSH brute force, SYN flood,
ICMP flood, ARP spoofing, DNS tunneling, reverse shell on port 4444), with duplicates suppressed,
and an attacker ranking showing that `192.168.1.66` is behind 5 of the attacks.

### 2. Live monitoring

```bash
python -m ids --list-interfaces                 # e.g. lo, enp3s0, wlp2s0
sudo .venv/bin/python -m ids --iface wlp2s0
sudo .venv/bin/python -m ids --iface wlp2s0 --filter "not port 22" --min-severity HIGH
```

Interface names differ per system (modern Linux uses names like `wlp2s0` / `enp3s0`, not `wlan0` / `eth0`).
Without `--iface`, Scapy's default interface is used. Stop with `Ctrl+C`; a traffic and alert summary is printed on exit.

### 3. Analyze an existing capture

```bash
python -m ids --pcap capture.pcap --config config.yaml
```

### Options

```
-i, --iface IFACE        live capture interface (requires root)
-r, --pcap FILE          analyze a .pcap/.pcapng file
-c, --config FILE        YAML config
-f, --filter BPF         BPF filter, e.g. "tcp or udp port 53"
--log-dir DIR            log directory (default: logs)
--min-severity LEVEL     LOW | MEDIUM | HIGH | CRITICAL
--no-dns                 don't look up attacker hostnames (always off for --pcap)
--list-detectors         show available detectors
--list-interfaces        show network interfaces
-v, --verbose            debug logging
```

## Sample output

```
[ERROR   ] ids.alerts: [port_scan] Possible port scan: 192.168.1.66 probed 20 ports on 192.168.1.10 within 10s | Attacker: 192.168.1.66 (local network, MAC de:ad:be:ef:00:66)
[ERROR   ] ids.alerts: [brute_force] Possible SSH brute force: 15 connection attempts from 192.168.1.66 to 192.168.1.10:22 in 60s | Attacker: 192.168.1.66 (local network, MAC de:ad:be:ef:00:66)
[CRITICAL] ids.alerts: [syn_flood] Possible SYN flood: 200 SYN packets to 192.168.1.10:80 in 5s from 138 sources (likely spoofed) | Attacker: unknown, sources likely spoofed (most active: 203.0.113.139, ...)
[CRITICAL] ids.alerts: [arp_spoof] Possible ARP spoofing: 192.168.1.1 changed from aa:bb:cc:00:00:01 to de:ad:be:ef:00:66 | Attacker: 192.168.1.66 (local network, MAC de:ad:be:ef:00:66)
[WARNING ] ids.alerts: [suspicious_port] Connection to suspicious port 4444 (Metasploit default listener) from 192.168.1.10 to 192.168.1.66 | Attacker: 192.168.1.66 (local network, MAC de:ad:be:ef:00:66)
...
[INFO    ] ids.cli: Captured: 1038 | Packets analyzed: 1038 (...) | Alerts emitted: 7 | Suppressed duplicates: 10 | Detector errors: 0
[INFO    ] ids.cli: Attackers (most dangerous first):
[INFO    ] ids.cli:   192.168.1.66         5 alert(s), max CRITICAL [port_scan, brute_force, icmp_flood, arp_spoof, suspicious_port] - local network, MAC de:ad:be:ef:00:66
[INFO    ] ids.cli:   192.168.1.20         1 alert(s), max MEDIUM   [dns_anomaly] - local network, MAC 02:00:00:00:00:20
```

`logs/alerts.jsonl` (one line per alert):

```json
{"detector": "arp_spoof", "severity": "CRITICAL", "attacker_ip": "192.168.1.66", "attacker_mac": "de:ad:be:ef:00:66", "attacker_info": {"ip_source": "resolved from MAC address", "network": "local network"}, "src_ip": "192.168.1.1", "message": "Possible ARP spoofing: ...", "details": {"previous_mac": "aa:bb:cc:00:00:01", "new_mac": "de:ad:be:ef:00:66"}, "@timestamp": "2023-11-14T22:18:52+00:00"}
```

Note: for `dns_anomaly`, the reported "attacker" is the local machine sending the suspicious queries,
which in practice usually means an **infected** host rather than a hacker sitting at it.

## Configuration

See [`config.yaml`](config.yaml). Every key is optional. Example – stricter scan detection and a pinned gateway MAC:

```yaml
detectors:
  port_scan:
    threshold: 10
    window: 5
    severity: CRITICAL
  arp_spoof:
    trusted:
      192.168.1.1: "aa:bb:cc:dd:ee:ff"
```

## Testing

```bash
pytest -v
```

Detector tests use `PacketInfo` directly and run without Scapy or root. Parser tests and an end-to-end test
(generate demo pcap → run the real CLI in a fresh process → check every detector fired) run when Scapy is installed.

## Extending: writing a new detector

```python
from ids.detectors import Detector, DETECTORS
from ids.models import Severity

class TelnetDetector(Detector):
    """Any cleartext Telnet connection attempt."""
    name = "telnet"
    default_severity = Severity.LOW

    def inspect(self, pkt):
        if pkt.protocol == "TCP" and pkt.is_syn and pkt.dst_port == 23:
            return [self._alert(pkt, f"Telnet connection from {pkt.src_ip} to {pkt.dst_ip}")]
        return []

DETECTORS[TelnetDetector.name] = TelnetDetector
```

## Limitations and future work

- Signature/threshold-based: no deep payload inspection or ML-based anomaly detection.
- Encrypted traffic (TLS, DoH) hides payload-level indicators.
- Python + Scapy is fine for a home or lab network, not for multi-gigabit links (that's what Suricata/Zeek are for).
- Attacker IPs from the internet can be spoofed (especially in floods) or belong to a VPN, proxy or hijacked machine.
- Ideas: Slack/e-mail/webhook notifier via `AlertManager.add_callback`, GeoIP/ASN enrichment (country, provider), Grafana dashboard over `alerts.jsonl`, threat-intel IP blocklists, MITRE ATT&CK technique tags per alert.

## Legal and ethical use

Only monitor networks you own or are explicitly authorized to monitor. The demo pcap is synthetic
and is never sent over the network.

## License

MIT
