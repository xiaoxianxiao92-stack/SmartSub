#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Trace previously failed candidates to the committed input snapshot safely.

The output intentionally excludes proxy URIs, credentials, endpoint hosts, IPs,
UUIDs, SNI values, WebSocket paths and raw Mihomo log lines.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from generate_mihomo_config import build_proxy
from identity import node_id as canonical_node_id, endpoint_id as canonical_endpoint_id


def server_kind(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        return "hostname"


def safe_config(proxy: dict) -> dict:
    server = str(proxy.get("server", ""))
    ws = proxy.get("ws-opts") or {}
    reality = proxy.get("reality-opts") or {}
    return {
        "protocol": proxy.get("type", "unknown"),
        "server_kind": server_kind(server),
        "server_fingerprint": hashlib.sha256(server.lower().encode("utf-8")).hexdigest()[:12] if server else None,
        "port": int(proxy.get("port", 0) or 0),
        "network": proxy.get("network", "tcp"),
        "tls": bool(proxy.get("tls", False)),
        "sni_present": bool(proxy.get("servername") or proxy.get("sni")),
        "alpn": proxy.get("alpn") or [],
        "client_fingerprint": proxy.get("client-fingerprint"),
        "flow_present": bool(proxy.get("flow")),
        "reality_enabled": bool(reality),
        "websocket_path_present": bool(ws.get("path")),
        "websocket_host_present": bool((ws.get("headers") or {}).get("Host")),
        "config_fields": sorted(k for k in proxy if k not in {"name", "server", "uuid", "password"}),
    }


def load_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def trace(input_path: Path, reports: list[tuple[str, dict]]) -> dict:
    wanted = {}
    for label, report in reports:
        for item in report.get("results", []):
            node_id = item.get("node_id") or item.get("id")
            if node_id:
                wanted[node_id] = (label, item)

    matches = {}
    parse_failures = 0
    for line_no, raw in enumerate(input_path.read_text(encoding="utf-8-sig").splitlines(), 1):
        uri = raw.strip().replace("&amp;", "&")
        if not uri or uri.startswith("#"):
            continue
        try:
            proxy = build_proxy(uri)
            node_id = canonical_node_id(proxy)
            if node_id in wanted:
                label, result = wanted[node_id]
                diagnostic = result.get("mihomo_diagnostic") or result.get("diagnostic") or {}
                matches[node_id] = {
                    "node_id_prefix": node_id[:16],
                    "endpoint_id_prefix": (result.get("endpoint_id") or canonical_endpoint_id(proxy))[:16],
                    "report": label,
                    "snapshot": str(input_path),
                    "snapshot_line": line_no,
                    "candidate_protocol": result.get("protocol") or proxy.get("type"),
                    "country_hint": result.get("candidate_country_hint"),
                    "parsed_mihomo_config": safe_config(proxy),
                    "probe_failure_category": diagnostic.get("category"),
                    "probe_failure_subreason": diagnostic.get("subreason"),
                    "curl_returncode": diagnostic.get("curl_returncode"),
                    "probe_elapsed_ms": diagnostic.get("elapsed_ms"),
                    "upstream_handshake_error": diagnostic.get("upstream_error"),
                    "diagnostic_log_name": f"{node_id[:16]}.mihomo.log",
                    "source_attribution": {
                        "status": "not_retained",
                        "known_origin": "sub/high_quality_nodes.txt snapshot",
                        "upstream_subscription_url": None,
                        "reason": "The collector aggregates nodes into sets and the quality filter writes bare node URIs; no node-to-subscription source_id is preserved."
                    }
                }
        except Exception:
            parse_failures += 1

    entries = [matches[node_id] for node_id in sorted(wanted) if node_id in matches]
    missing = sorted(node_id[:16] for node_id in wanted if node_id not in matches)
    snapshot_bytes = input_path.read_bytes()
    return {
        "schema_version": 1,
        "purpose": "historical_candidate_lineage_and_config_trace",
        "snapshot": str(input_path),
        "snapshot_sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
        "candidate_count": len(wanted),
        "matched_count": len(entries),
        "unmatched_node_id_prefixes": missing,
        "input_parse_failures": parse_failures,
        "source_lineage_boundary": "This snapshot can identify the input file and line only. The exact upstream subscription URL/source_id was discarded before high_quality_nodes.txt was written.",
        "candidates": entries,
        "privacy": "No raw URI, UUID, password, endpoint host/IP, SNI value, WebSocket path, or raw log line is emitted."
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="sub/high_quality_nodes.txt")
    parser.add_argument("--current-report", default="cloud_robot_report.json")
    parser.add_argument("--history-report", default="diagnostics/history/run-47087654853.json")
    parser.add_argument("--output", default="candidate_trace_report.json")
    args = parser.parse_args()

    input_path = Path(args.input)
    reports = [
        ("run-47087654853", load_report(Path(args.history_report))),
        ("current-report", load_report(Path(args.current_report))),
    ]
    result = trace(input_path, reports)
    Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "candidate_count": result["candidate_count"],
        "matched_count": result["matched_count"],
        "unmatched_node_id_prefixes": result["unmatched_node_id_prefixes"],
        "input_parse_failures": result["input_parse_failures"],
        "source_lineage_boundary": result["source_lineage_boundary"]
    }, ensure_ascii=False))
    return 0 if result["matched_count"] == result["candidate_count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
