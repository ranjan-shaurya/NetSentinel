#!/usr/bin/env python3
"""
NetSentinel CLI -- reads a pcap, reconstructs flows, runs the detection engine,
and emits MITRE ATT&CK-mapped alerts (console + optional JSON).

Usage:
    python main.py pcaps/syn_scan.pcap
    python main.py pcaps/syn_flood.pcap --json alerts/flood.json
    python main.py pcaps/benign.pcap --no-color
"""

from __future__ import annotations

import argparse
import os
import sys

from netsentinel import __version__
from netsentinel.flows import load_pcap
from netsentinel.detectors import run_all
from netsentinel.alerts import render_console, alerts_to_json


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="netsentinel",
        description="Stateful Network Intrusion Detection & Threat Analysis Engine",
    )
    parser.add_argument("pcap", help="path to the .pcap file to analyse")
    parser.add_argument("--json", dest="json_out", default=None,
                        help="write structured JSON alerts to this path")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour")
    parser.add_argument("--version", action="version", version=f"NetSentinel {__version__}")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.pcap):
        print(f"error: pcap not found: {args.pcap}", file=sys.stderr)
        return 2

    model = load_pcap(args.pcap)
    alerts = run_all(model)

    print(render_console(alerts, args.pcap, model.stats, color=not args.no_color))

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(alerts_to_json(alerts))
        print(f"\n[+] {len(alerts)} alert(s) written to {args.json_out}")

    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
