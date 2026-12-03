"""Generate a .pcap file with synthetic attack traffic for safely testing the IDS.

Nothing is sent over the network: packets are only crafted and written to a file.

    python tools/generate_demo_pcap.py                # -> samples/demo_attacks.pcap
    python -m ids --pcap samples/demo_attacks.pcap
"""

from __future__ import annotations

import argparse
import random
import string
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

# The attacker sits on the same local network as the victims (e.g. a dorm or café Wi-Fi).
ATTACKER = "192.168.1.66"
VICTIM = "192.168.1.10"
VICTIM_MAC = "02:00:00:00:00:10"
GATEWAY = "192.168.1.1"
GATEWAY_MAC = "aa:bb:cc:00:00:01"
ATTACKER_MAC = "de:ad:be:ef:00:66"
CLIENT = "192.168.1.20"
CLIENT_MAC = "02:00:00:00:00:20"
ROUTER_MAC = GATEWAY_MAC


def eth(src: str = CLIENT_MAC, dst: str = ROUTER_MAC) -> Ether:
    """Ethernet header with explicit MACs, so Scapy never tries to resolve them via ARP."""
    return Ether(src=src, dst=dst)


class Timeline:
    """Gives every packet a realistic, increasing timestamp."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def stamp(self, pkt, step: float):
        self.now += step
        pkt.time = self.now
        return pkt


def normal_traffic(t: Timeline, count: int = 150) -> list:
    pkts = []
    for _ in range(count):
        port = random.choice([80, 443, 443, 443, 53])
        sport = random.randint(40000, 60000)
        if port == 53:
            name = random.choice(["google.com", "muni.cz", "github.com", "is.muni.cz", "seznam.cz"])
            pkt = eth() / IP(src=CLIENT, dst="8.8.8.8") / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=name))
        else:
            pkt = eth() / IP(src=CLIENT, dst="142.250.0.1") / TCP(sport=sport, dport=port, flags="S")
        pkts.append(t.stamp(pkt, random.uniform(0.05, 0.3)))
    return pkts


def port_scan(t: Timeline) -> list:
    return [
        t.stamp(eth(ATTACKER_MAC, VICTIM_MAC) / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=54321, dport=port, flags="S"), 0.01)
        for port in range(1, 101)
    ]


def ssh_brute_force(t: Timeline) -> list:
    return [
        t.stamp(eth(ATTACKER_MAC, VICTIM_MAC) / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=random.randint(40000, 60000), dport=22, flags="S"), 0.5)
        for _ in range(30)
    ]


def syn_flood(t: Timeline) -> list:
    # Spoofed random internet sources arriving through the router, as in a real SYN flood.
    return [
        t.stamp(
            eth(ROUTER_MAC, VICTIM_MAC)
            / IP(src=f"203.0.113.{random.randint(1, 254)}", dst=VICTIM)
            / TCP(sport=random.randint(1024, 65535), dport=80, flags="S"),
            0.001,
        )
        for _ in range(400)
    ]


def icmp_flood(t: Timeline) -> list:
    return [t.stamp(eth(ATTACKER_MAC, VICTIM_MAC) / IP(src=ATTACKER, dst=VICTIM) / ICMP(type=8), 0.005) for _ in range(150)]


def arp_spoof(t: Timeline) -> list:
    legit = Ether(src=GATEWAY_MAC, dst=CLIENT_MAC) / ARP(op=2, psrc=GATEWAY, hwsrc=GATEWAY_MAC, pdst=CLIENT)
    spoofed = Ether(src=ATTACKER_MAC, dst=CLIENT_MAC) / ARP(op=2, psrc=GATEWAY, hwsrc=ATTACKER_MAC, pdst=CLIENT)
    return [t.stamp(legit, 1.0), t.stamp(spoofed, 1.0)]


def dns_tunneling(t: Timeline) -> list:
    pkts = []
    for _ in range(5):
        payload = "".join(random.choices(string.ascii_lowercase + string.digits, k=48))
        name = f"{payload}.exfil.example.com"
        pkt = eth() / IP(src=CLIENT, dst="8.8.8.8") / UDP(sport=random.randint(40000, 60000), dport=53) / DNS(rd=1, qd=DNSQR(qname=name))
        pkts.append(t.stamp(pkt, 0.2))
    return pkts


def reverse_shell(t: Timeline) -> list:
    return [t.stamp(eth(VICTIM_MAC, ATTACKER_MAC) / IP(src=VICTIM, dst=ATTACKER) / TCP(sport=49152, dport=4444, flags="S"), 0.5)]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-o", "--output", default="samples/demo_attacks.pcap")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducible output.")
    args = parser.parse_args()

    random.seed(args.seed)
    t = Timeline()
    packets = []
    # Normal traffic between attacks, with pauses so sliding windows and cooldowns reset.
    for scenario in (port_scan, ssh_brute_force, syn_flood, icmp_flood, arp_spoof, dns_tunneling, reverse_shell):
        packets += normal_traffic(t, 50)
        packets += scenario(t)
        t.now += 60

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    print(f"Wrote {len(packets)} packets to {output}")


if __name__ == "__main__":
    main()
