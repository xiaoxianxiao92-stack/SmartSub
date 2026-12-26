#!/usr/bin/env python3
"""Fail closed for malformed or baseline-confused Azure exit reports."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def main(argv=None) -> int:
    path = Path((argv or sys.argv[1:])[0])
    report = json.loads(path.read_text(encoding="utf-8"))
    if report.get("executor") != "azure-proxy-id-01":
        raise SystemExit("executor identity mismatch")
    if not isinstance(report.get("results"), list):
        raise SystemExit("results must be a list")
    baseline = (report.get("baseline") or {}).get("exit_ip")
    for result in report["results"]:
        candidate_ip = result.get("exit_ip")
        if candidate_ip and baseline and candidate_ip == baseline:
            raise SystemExit("candidate exit matches Azure baseline; direct Azure egress is not candidate evidence")
        if result.get("passed") is True:
            required = ("exit_ip", "exit_country", "exit_asn")
            if any(not result.get(field) for field in required):
                raise SystemExit("passed result lacks required exit identity")
    print(f"validated={len(report['results'])} baseline={baseline or 'unknown'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
