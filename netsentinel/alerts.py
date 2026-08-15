"""
Alert model + MITRE ATT&CK mapping + rendering.

Every detection produces a structured Alert, not a print statement. An alert
carries: what fired, its severity, the MITRE ATT&CK technique, the source/target,
and the concrete *evidence* (the numbers that tripped the detector). This is the
shape a SIEM ingests -- structured, machine-readable, and defensible.

Mapping alerts to MITRE ATT&CK gives defenders a common language for "what
technique am I seeing" and lets a SOC reason about coverage gaps.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone


# MITRE ATT&CK techniques this engine can identify.
ATTCK = {
    "port_scan": ("T1046", "Network Service Discovery"),
    "syn_flood": ("T1499.001", "Endpoint Denial of Service: OS Exhaustion Flood"),
    "arp_spoof": ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"),
}


@dataclass
class Alert:
    timestamp: str
    severity: str          # LOW | MEDIUM | HIGH | CRITICAL
    detector: str          # e.g. "port_scan"
    title: str
    description: str
    source: str
    target: str
    attck_id: str
    attck_name: str
    evidence: dict = field(default_factory=dict)

    @classmethod
    def create(cls, detector, severity, title, description, source, target, evidence, ts=None):
        attck_id, attck_name = ATTCK.get(detector, ("", ""))
        return cls(
            timestamp=(ts or datetime.now(timezone.utc).isoformat()),
            severity=severity,
            detector=detector,
            title=title,
            description=description,
            source=source,
            target=target,
            attck_id=attck_id,
            attck_name=attck_name,
            evidence=evidence,
        )


# --- rendering -------------------------------------------------------------

class C:
    RESET = "\033[0m"; BOLD = "\033[1m"
    RED = "\033[91m"; YELLOW = "\033[93m"; GREEN = "\033[92m"
    CYAN = "\033[96m"; GREY = "\033[90m"; MAGENTA = "\033[95m"


_SEV_COLOR = {"CRITICAL": C.RED, "HIGH": C.RED, "MEDIUM": C.YELLOW, "LOW": C.CYAN}


def alerts_to_json(alerts: list[Alert]) -> str:
    return json.dumps([dataclasses.asdict(a) for a in alerts], indent=2)


def render_console(alerts: list[Alert], pcap: str, stats: dict, color: bool = True) -> str:
    if not color:
        for attr in list(vars(C)):
            if not attr.startswith("__"):
                setattr(C, attr, "")

    lines: list[str] = []
    lines.append(f"{C.BOLD}NetSentinel :: Network Intrusion Detection Report{C.RESET}")
    lines.append(f"{C.GREY}pcap: {pcap}{C.RESET}")
    lines.append(
        f"{C.GREY}packets: {stats.get('packets', 0)}  "
        f"tcp: {stats.get('tcp', 0)}  arp: {stats.get('arp', 0)}  "
        f"flows: {stats.get('flows', 0)}{C.RESET}"
    )

    if not alerts:
        lines.append(f"\n  {C.GREEN}No intrusions detected.{C.RESET}")
        return "\n".join(lines)

    lines.append(f"\n{C.BOLD}{len(alerts)} ALERT(S){C.RESET}")
    for a in alerts:
        sc = _SEV_COLOR.get(a.severity, C.RESET)
        lines.append(f"\n  {sc}{C.BOLD}[{a.severity}]{C.RESET} {C.BOLD}{a.title}{C.RESET}")
        lines.append(f"    {C.MAGENTA}MITRE {a.attck_id} - {a.attck_name}{C.RESET}")
        lines.append(f"    {a.description}")
        lines.append(f"    {C.GREY}source: {a.source}  ->  target: {a.target}{C.RESET}")
        ev = "  ".join(f"{k}={v}" for k, v in a.evidence.items())
        lines.append(f"    {C.GREY}evidence: {ev}{C.RESET}")
    return "\n".join(lines)
