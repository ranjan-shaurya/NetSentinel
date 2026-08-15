"""
Detection engine: behavioural + signature detectors over the flow model.

Three detectors, each mapping to a MITRE ATT&CK technique:

  port_scan  (T1046)     one source touches many unique destination ports,
                         mostly half-open  -> reconnaissance / fan-OUT.
  syn_flood  (T1499.001) a single dst:port is hit by a high volume of SYNs
                         that rarely complete  -> resource exhaustion / fan-IN.
  arp_spoof  (T1557.002) one IP is claimed by two different MACs, or a burst
                         of unsolicited ARP replies  -> MITM cache poisoning.

The key discrimination interviewers probe: scan vs flood look identical at the
packet level (both are SYNs). They differ in *shape* -- a scan fans OUT across
many ports from one source; a flood fans IN to one port in high volume. The
stateful flow model is what lets us measure that shape.

Thresholds are explicit constants so behaviour is tunable and explainable. The
tradeoff (say this out loud): lower thresholds catch stealthier attacks but
raise false positives; these defaults suit a lab/demo and would be tuned per
environment in production.
"""

from __future__ import annotations

from collections import defaultdict

from .alerts import Alert
from .flows import TrafficModel

# --- tunable thresholds ----------------------------------------------------
PORTSCAN_UNIQUE_PORTS = 15      # distinct dst ports from one src to flag a scan
PORTSCAN_HALFOPEN_RATIO = 0.5   # >= this fraction half-open => stealth/SYN scan
SYNFLOOD_SYN_COUNT = 100        # SYNs to one dst:port to flag a flood
SYNFLOOD_COMPLETION_MAX = 0.2   # <= this fraction established => likely flood
ARP_UNSOLICITED_BURST = 10      # many replies from one MAC => gratuitous ARP flood


def detect_port_scan(model: TrafficModel) -> list[Alert]:
    """Fan-OUT: one source -> many unique destination ports."""
    # src -> {dst -> {ports}}, plus half-open bookkeeping per src->dst.
    per_src_dst_ports: dict = defaultdict(lambda: defaultdict(set))
    per_src_dst_halfopen: dict = defaultdict(lambda: defaultdict(int))
    per_src_dst_total: dict = defaultdict(lambda: defaultdict(int))

    for flow in model.flows.values():
        if not flow.syn:
            continue
        per_src_dst_ports[flow.src][flow.dst].add(flow.dport)
        per_src_dst_total[flow.src][flow.dst] += 1
        if flow.half_open:
            per_src_dst_halfopen[flow.src][flow.dst] += 1

    alerts: list[Alert] = []
    for src, dsts in per_src_dst_ports.items():
        for dst, ports in dsts.items():
            unique = len(ports)
            if unique < PORTSCAN_UNIQUE_PORTS:
                continue
            total = per_src_dst_total[src][dst]
            half = per_src_dst_halfopen[src][dst]
            ratio = half / total if total else 0.0
            stealth = ratio >= PORTSCAN_HALFOPEN_RATIO
            scan_type = "SYN/stealth scan" if stealth else "connect scan"
            severity = "HIGH" if stealth else "MEDIUM"
            alerts.append(Alert.create(
                detector="port_scan",
                severity=severity,
                title=f"Port scan detected ({scan_type})",
                description=(
                    f"{src} probed {unique} unique ports on {dst} "
                    f"({half}/{total} connections half-open). Fan-out across many "
                    f"ports from a single source indicates reconnaissance."
                ),
                source=src,
                target=dst,
                evidence={
                    "unique_ports": unique,
                    "connections": total,
                    "half_open": half,
                    "half_open_ratio": round(ratio, 2),
                },
            ))
    return alerts


def detect_syn_flood(model: TrafficModel) -> list[Alert]:
    """Fan-IN: a single dst:port hit by a high volume of SYNs that rarely complete."""
    # (dst, dport) -> [syn_total, established_total, set(sources)]
    agg: dict = defaultdict(lambda: [0, 0, set()])

    for flow in model.flows.values():
        if not flow.syn:
            continue
        key = (flow.dst, flow.dport)
        agg[key][0] += flow.syn_count
        if flow.established:
            agg[key][1] += 1
        agg[key][2].add(flow.src)

    alerts: list[Alert] = []
    for (dst, dport), (syn_total, established, sources) in agg.items():
        if syn_total < SYNFLOOD_SYN_COUNT:
            continue
        completion = established / syn_total if syn_total else 0.0
        if completion > SYNFLOOD_COMPLETION_MAX:
            continue  # lots of SYNs but they complete -> busy server, not a flood
        alerts.append(Alert.create(
            detector="syn_flood",
            severity="CRITICAL",
            title="SYN flood (DoS) detected",
            description=(
                f"{syn_total} SYNs targeted {dst}:{dport} from {len(sources)} "
                f"source(s) with only {int(completion*100)}% completing the "
                f"handshake. High-volume fan-in with low completion is a "
                f"resource-exhaustion (SYN flood) pattern."
            ),
            source=f"{len(sources)} source(s)",
            target=f"{dst}:{dport}",
            evidence={
                "syn_count": syn_total,
                "unique_sources": len(sources),
                "established": established,
                "completion_ratio": round(completion, 3),
            },
        ))
    return alerts


def detect_arp_spoof(model: TrafficModel) -> list[Alert]:
    """One IP claimed by multiple MACs (cache poisoning) or gratuitous ARP flood."""
    ip_to_macs: dict = defaultdict(set)
    mac_reply_count: dict = defaultdict(int)

    for r in model.arp_replies:
        if r.op == 2:  # ARP reply
            ip_to_macs[r.ip].add(r.mac)
            mac_reply_count[r.mac] += 1

    alerts: list[Alert] = []

    # 1) IP-MAC conflict: the definitive poisoning signal.
    for ip, macs in ip_to_macs.items():
        if len(macs) > 1:
            alerts.append(Alert.create(
                detector="arp_spoof",
                severity="HIGH",
                title="ARP spoofing / cache poisoning detected",
                description=(
                    f"IP {ip} is claimed by {len(macs)} different MAC addresses "
                    f"({', '.join(sorted(macs))}). A single IP mapping to multiple "
                    f"MACs indicates ARP cache poisoning, typically for MITM."
                ),
                source=", ".join(sorted(macs)),
                target=ip,
                evidence={"ip": ip, "conflicting_macs": sorted(macs)},
            ))

    # 2) Gratuitous ARP flood: one MAC blasting many replies.
    for mac, count in mac_reply_count.items():
        if count >= ARP_UNSOLICITED_BURST:
            alerts.append(Alert.create(
                detector="arp_spoof",
                severity="MEDIUM",
                title="Gratuitous ARP flood detected",
                description=(
                    f"MAC {mac} sent {count} ARP replies -- a burst of unsolicited "
                    f"replies is used to aggressively poison neighbour caches."
                ),
                source=mac,
                target="LAN broadcast",
                evidence={"mac": mac, "reply_count": count},
            ))
    return alerts


def run_all(model: TrafficModel) -> list[Alert]:
    alerts: list[Alert] = []
    alerts += detect_arp_spoof(model)
    alerts += detect_syn_flood(model)
    alerts += detect_port_scan(model)
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: sev_order.get(a.severity, 9))
    return alerts
