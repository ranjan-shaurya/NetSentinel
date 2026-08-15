"""
Packet parsing + stateful flow reconstruction.

This is what makes NetSentinel *stateful* rather than a per-packet matcher. A
naive detector looks at one packet ("this has a SYN flag") and cannot tell a
port scan from a normal connection. A stateful engine groups packets into
**flows** (one logical connection = src, dst, sport, dport) and tracks the TCP
handshake state of each: did it complete (SYN -> SYN-ACK -> ACK), or stay
half-open (SYN with no reply)?

Half-open connections are the fingerprint of a SYN/stealth scan and of a SYN
flood. You cannot see that without reconstructing connection state -- which is
exactly the point an interviewer is probing when they ask "is it stateful?".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scapy.all import rdpcap, IP, TCP, ARP  # type: ignore

# TCP flag bits.
FIN = 0x01
SYN = 0x02
RST = 0x04
ACK = 0x10


@dataclass
class Flow:
    """One TCP connection, keyed by (src, dst, sport, dport)."""
    src: str
    dst: str
    sport: int
    dport: int
    syn: bool = False
    syn_ack: bool = False
    ack: bool = False
    rst: bool = False
    fin: bool = False
    syn_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def established(self) -> bool:
        # Full three-way handshake observed.
        return self.syn and self.syn_ack and self.ack

    @property
    def half_open(self) -> bool:
        # SYN sent, but the handshake never completed (no SYN-ACK back).
        return self.syn and not self.syn_ack


@dataclass
class ArpReply:
    time: float
    ip: str          # claimed IP (psrc)
    mac: str         # claiming MAC (hwsrc)
    op: int          # 1=request, 2=reply


@dataclass
class TrafficModel:
    flows: dict = field(default_factory=dict)         # (src,dst,sport,dport) -> Flow
    arp_replies: list = field(default_factory=list)   # list[ArpReply]
    counts: dict = field(default_factory=lambda: {"packets": 0, "tcp": 0, "arp": 0})

    @property
    def stats(self) -> dict:
        return {
            "packets": self.counts["packets"],
            "tcp": self.counts["tcp"],
            "arp": self.counts["arp"],
            "flows": len(self.flows),
        }


def load_pcap(path: str) -> TrafficModel:
    """Read a pcap and reconstruct flows + ARP state."""
    packets = rdpcap(path)
    model = TrafficModel()

    for pkt in packets:
        model.counts["packets"] += 1
        ts = float(pkt.time)

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            model.counts["arp"] += 1
            model.arp_replies.append(
                ArpReply(time=ts, ip=arp.psrc, mac=arp.hwsrc, op=int(arp.op))
            )
            continue

        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            model.counts["tcp"] += 1
            ip = pkt[IP]
            tcp = pkt[TCP]
            flags = int(tcp.flags)
            key = (ip.src, ip.dst, int(tcp.sport), int(tcp.dport))

            # A SYN-ACK belongs to the *reverse* flow (server -> client); attach
            # it to the client-initiated flow so we can judge completion.
            is_syn = bool(flags & SYN) and not bool(flags & ACK)
            is_syn_ack = bool(flags & SYN) and bool(flags & ACK)

            if is_syn_ack:
                rev = (ip.dst, ip.src, int(tcp.dport), int(tcp.sport))
                flow = model.flows.get(rev)
                if flow is None:
                    flow = Flow(ip.dst, ip.src, int(tcp.dport), int(tcp.sport))
                    model.flows[rev] = flow
                flow.syn_ack = True
                flow.last_seen = ts
                continue

            flow = model.flows.get(key)
            if flow is None:
                flow = Flow(ip.src, ip.dst, int(tcp.sport), int(tcp.dport), first_seen=ts)
                model.flows[key] = flow

            flow.last_seen = ts
            if is_syn:
                flow.syn = True
                flow.syn_count += 1
            if flags & ACK and not (flags & SYN):
                flow.ack = True
            if flags & RST:
                flow.rst = True
            if flags & FIN:
                flow.fin = True

    return model
