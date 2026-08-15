#!/usr/bin/env python3
"""
Generate the demo pcaps: three attacks + one benign baseline.

We CRAFT packets with Scapy and write them to .pcap files. Crafting/writing does
NOT put packets on the wire and needs no admin/Npcap -- it just builds the data
structures a real capture would contain. NetSentinel then analyses these files
exactly as it would analyse a Wireshark capture, so the demo is deterministic and
fully reproducible.

Run:  python tools/generate_pcaps.py
"""

from __future__ import annotations

import os
import random

from scapy.all import Ether, IP, TCP, ARP, wrpcap  # type: ignore

OUT = os.path.join(os.path.dirname(__file__), "..", "pcaps")
OUT = os.path.abspath(OUT)
os.makedirs(OUT, exist_ok=True)

ATTACKER = "192.168.1.100"
VICTIM = "192.168.1.10"
GATEWAY = "192.168.1.1"
ATTACKER_MAC = "de:ad:be:ef:00:01"
VICTIM_MAC = "00:0c:29:aa:bb:cc"
GATEWAY_MAC = "00:50:56:c0:00:08"


def _handshake(src, dst, sport, dport, t0, src_mac, dst_mac):
    """A complete, benign 3-way handshake (SYN, SYN-ACK, ACK)."""
    return [
        Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1000),
        Ether(src=dst_mac, dst=src_mac) / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=5000, ack=1001),
        Ether(src=src_mac, dst=dst_mac) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=5001),
    ]


def gen_syn_scan():
    """Fan-OUT: attacker sends SYN to 200 ports on the victim, no completion."""
    pkts = []
    t = 1000.0
    for i, dport in enumerate(range(1, 201)):
        p = (Ether(src=ATTACKER_MAC, dst=VICTIM_MAC) /
             IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000 + i, dport=dport, flags="S", seq=1000))
        p.time = t + i * 0.001
        pkts.append(p)
    # a couple of open ports reply (realistic), most stay half-open
    for dport in (22, 80):
        pkts.append(Ether(src=VICTIM_MAC, dst=ATTACKER_MAC) /
                    IP(src=VICTIM, dst=ATTACKER) / TCP(sport=dport, dport=40000, flags="SA"))
    wrpcap(os.path.join(OUT, "syn_scan.pcap"), pkts)
    return "syn_scan.pcap", len(pkts)


def gen_syn_flood():
    """Fan-IN: high-volume SYNs from spoofed sources to one port, no completion."""
    pkts = []
    t = 2000.0
    for i in range(600):
        src = f"10.0.{random.randint(0,255)}.{random.randint(1,254)}"  # spoofed
        p = (Ether(src=ATTACKER_MAC, dst=VICTIM_MAC) /
             IP(src=src, dst=VICTIM) / TCP(sport=random.randint(1024, 65535),
                                           dport=80, flags="S", seq=random.randint(0, 2**32 - 1)))
        p.time = t + i * 0.0005
        pkts.append(p)
    wrpcap(os.path.join(OUT, "syn_flood.pcap"), pkts)
    return "syn_flood.pcap", len(pkts)


def gen_arp_spoof():
    """Attacker claims to be the gateway: gateway IP now maps to the attacker MAC."""
    pkts = []
    # legitimate baseline: gateway announces its real MAC once
    pkts.append(Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff") /
                ARP(op=2, psrc=GATEWAY, hwsrc=GATEWAY_MAC, pdst=VICTIM, hwdst=VICTIM_MAC))
    # attack: repeated gratuitous replies binding GATEWAY IP -> ATTACKER MAC
    for _ in range(15):
        pkts.append(Ether(src=ATTACKER_MAC, dst=VICTIM_MAC) /
                    ARP(op=2, psrc=GATEWAY, hwsrc=ATTACKER_MAC, pdst=VICTIM, hwdst=VICTIM_MAC))
    wrpcap(os.path.join(OUT, "arp_spoof.pcap"), pkts)
    return "arp_spoof.pcap", len(pkts)


def gen_benign():
    """Baseline: a handful of normal, completed connections. Must produce ZERO alerts."""
    pkts = []
    pkts += _handshake("192.168.1.50", VICTIM, 51000, 443, 3000.0, "00:0c:29:11:11:11", VICTIM_MAC)
    pkts += _handshake("192.168.1.51", VICTIM, 52000, 80, 3001.0, "00:0c:29:22:22:22", VICTIM_MAC)
    pkts += _handshake("192.168.1.50", "192.168.1.20", 51001, 22, 3002.0, "00:0c:29:11:11:11", "00:0c:29:33:33:33")
    # one legitimate ARP reply, no conflict
    pkts.append(Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff") /
                ARP(op=2, psrc=GATEWAY, hwsrc=GATEWAY_MAC, pdst=VICTIM))
    wrpcap(os.path.join(OUT, "benign.pcap"), pkts)
    return "benign.pcap", len(pkts)


if __name__ == "__main__":
    for gen in (gen_syn_scan, gen_syn_flood, gen_arp_spoof, gen_benign):
        name, n = gen()
        print(f"[+] wrote {name:16} ({n} packets)")
    print(f"\npcaps in: {OUT}")
