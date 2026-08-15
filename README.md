# NetSentinel — Stateful Network Intrusion Detection & Threat Analysis Engine

A network intrusion detection engine that reconstructs TCP connection **state**
from packet captures and detects reconnaissance, denial-of-service and
adversary-in-the-middle attacks — emitting structured alerts mapped to **MITRE
ATT&CK**.

```
  pcap → flow reconstruction (TCP state) → detection engine
       → { port scan | SYN flood | ARP spoof } → ATT&CK-mapped alerts (console + JSON)
```

## Why stateful

A per-packet detector sees a SYN flag and cannot tell a port scan from a normal
connection — every TCP connection starts with a SYN. NetSentinel groups packets
into **flows** (one connection = src, dst, sport, dport) and tracks each
handshake: did it complete (SYN → SYN-ACK → ACK) or stay **half-open**? Half-open
connections are the fingerprint of scanning and SYN floods, and you can only see
them by reconstructing state.

## Detections

| Attack | ATT&CK | Signal (the "shape") |
|---|---|---|
| **Port scan** | T1046 | **fan-OUT**: one source → many unique dst ports, mostly half-open. Half-open ratio classifies SYN/stealth vs connect scan. |
| **SYN flood (DoS)** | T1499.001 | **fan-IN**: one dst:port → high SYN volume with low handshake completion. Completion check rejects "busy server" false positives. |
| **ARP spoofing (MITM)** | T1557.002 | one IP claimed by 2+ MACs (cache poisoning) + gratuitous-ARP-reply bursts. |

The scan-vs-flood distinction is the core idea: both are just SYNs at the packet
level; they differ in *shape*, which the stateful flow model measures.

## Install & run

```bash
pip install -r requirements.txt        # scapy
python tools/generate_pcaps.py         # craft the 3 attack pcaps + 1 benign baseline
python main.py pcaps/syn_scan.pcap
python main.py pcaps/syn_flood.pcap --json alerts/flood.json
python main.py pcaps/benign.pcap       # → No intrusions detected
```

> Analysis is **offline** (reads .pcap files), so it needs no admin rights or
> Npcap and is fully deterministic — the same capture always yields the same
> alerts, which is ideal for a demo. It analyses a Wireshark/tcpdump capture
> identically. `tools/generate_pcaps.py` only *crafts* packets into files; it
> never puts traffic on the wire.

## Sample output

```
[CRITICAL] SYN flood (DoS) detected
    MITRE T1499.001 - Endpoint Denial of Service: OS Exhaustion Flood
    600 SYNs targeted 192.168.1.10:80 from 595 source(s) with only 0% completing
    the handshake. High-volume fan-in with low completion is a resource-exhaustion
    (SYN flood) pattern.
    evidence: syn_count=600  unique_sources=595  established=0  completion_ratio=0.0
```

Every alert carries the **evidence** (the numbers that tripped the detector) — the
detector is auditable, not a black box.

## Design notes / honest limitations

- **Thresholds are heuristic** (`PORTSCAN_UNIQUE_PORTS`, `SYNFLOOD_SYN_COUNT`, …).
  Lower = catches stealthier attacks but more false positives. Defaults suit a
  lab; production tuning is per-environment and often per-baseline.
- **A slow scan can evade** a fixed window/threshold — a real IDS pairs this with
  longer-horizon baselining and reputation.
- **Signature vs behaviour**: this engine is behavioural (shape/volume). A
  production stack (e.g. Suricata/Snort) adds deep signature inspection; the two
  are complementary.
- **Offline by design.** Live capture is a small extension (`scapy.sniff`) but
  needs Npcap + admin and is non-deterministic — deliberately out of scope so the
  demo is reproducible.

## Possible extensions

- Live capture mode (`scapy.sniff`) feeding the same detectors
- Alert correlation across time windows; per-host baselining
- More detectors: DNS tunnelling, port sweeps (one port across many hosts), OS-fingerprint scans
- Ship alerts to a SIEM (syslog/Elastic) in ECS format

## Project layout

```
netsentinel/
  flows.py       packet parsing + stateful flow/handshake reconstruction
  detectors.py   port-scan / SYN-flood / ARP-spoof detectors
  alerts.py      Alert model + MITRE ATT&CK mapping + console/JSON rendering
tools/generate_pcaps.py   crafts the demo captures (3 attacks + benign)
main.py                   CLI orchestrator
```
