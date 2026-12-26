#!/usr/bin/env python3
"""Redacted 150-candidate pool audit and source/endpoint diversity summary."""
from __future__ import annotations

import argparse
import collections
import hashlib
import ipaddress
import json
import urllib.parse
import sys
from pathlib import Path


def endpoint_fingerprint(uri: str) -> str:
    parsed = urllib.parse.urlsplit(uri)
    host = parsed.hostname or "unknown"
    try:
        host_key = str(ipaddress.ip_address(host).compressed)
    except ValueError:
        host_key = "H:" + hashlib.sha256(host.lower().encode("utf-8")).hexdigest()[:12]
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    transport = (query.get("type", query.get("network", ["tcp"]))[0] or "tcp").lower()
    security = (query.get("security", [""])[0] or "none").lower()
    return hashlib.sha256(f"{parsed.scheme.lower()}|{host_key}|{parsed.port or 0}|{transport}|{security}".encode("utf-8")).hexdigest()


def audit(input_path: Path, limit: int) -> dict:
    protocols = collections.Counter()
    transports = collections.Counter()
    security = collections.Counter()
    endpoints = collections.Counter()
    parse_errors = []
    lines = input_path.read_text(encoding="utf-8-sig").splitlines()
    candidates = []
    for line_no, raw in enumerate(lines, 1):
        uri = raw.strip().replace("&amp;", "&")
        if not uri or uri.startswith("#"):
            continue
        try:
            parsed = urllib.parse.urlsplit(uri)
            if not parsed.scheme:
                raise ValueError("missing_scheme")
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            protocol = parsed.scheme.lower()
            transport = (query.get("type", query.get("network", ["tcp"]))[0] or "tcp").lower()
            sec = (query.get("security", [""]))[0].lower() or "none"
            protocols[protocol] += 1
            transports[transport] += 1
            security[sec] += 1
            fp = endpoint_fingerprint(uri)
            endpoints[fp] += 1
            candidates.append({"protocol": protocol, "transport": transport, "security": sec, "endpoint_id": fp})
        except Exception as exc:
            parse_errors.append({"line": line_no, "error": type(exc).__name__})
    candidates = candidates[:limit]
    duplicate_extra = sum(v - 1 for v in endpoints.values() if v > 1)
    return {
        "schema_version": 1,
        "candidate_pool_lines": len(lines),
        "candidates_audited": len(candidates),
        "protocols": dict(protocols),
        "transports": dict(transports),
        "security": dict(security),
        "unique_endpoint_count": len(endpoints),
        "duplicate_endpoint_groups": sum(1 for v in endpoints.values() if v > 1),
        "duplicate_extra_count": duplicate_extra,
        "parse_errors": len(parse_errors),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="sub/high_quality_nodes.txt")
    parser.add_argument("--limit", type=int, default=150)
    parser.add_argument("--output", default="candidate_pool_audit.json")
    args = parser.parse_args()
    report = audit(Path(args.input), args.limit)
    Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
