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


def trace(input_paths: list[Path], reports: list[tuple[str, dict]]) -> dict:
    wanted = {}
    for label, report in reports:
        for item in report.get("results", []):
            node_id = item.get("node_id") or item.get("id")
            if node_id:
                wanted[node_id] = (label, item)

    by_node = {}
    by_endpoint = {}
    parse_failures = 0
    snapshot_hashes = {}
    for input_path in input_paths:
        snapshot_hashes[str(input_path)] = hashlib.sha256(input_path.read_bytes()).hexdigest()
        for line_no, raw in enumerate(input_path.read_text(encoding="utf-8-sig").splitlines(), 1):
            uri = raw.strip().replace("&amp;", "&")
            if not uri or uri.startswith("#"):
                continue
            try:
                proxy = build_proxy(uri)
                node_id = canonical_node_id(proxy)
                endpoint_id = canonical_endpoint_id(proxy)
                record = {"snapshot": str(input_path), "line": line_no, "proxy": proxy, "node_id": node_id, "endpoint_id": endpoint_id}
                by_node.setdefault(node_id, []).append(record)
                by_endpoint.setdefault(endpoint_id, []).append(record)
            except Exception:
                parse_failures += 1

    entries = []
    missing = []
    for wanted_id, (label, result) in sorted(wanted.items()):
        target_endpoint = result.get("endpoint_id")
        exact = by_node.get(wanted_id, [])
        endpoint_matches = by_endpoint.get(target_endpoint, []) if target_endpoint else []
        candidates = exact or endpoint_matches
        if candidates:
            # Prefer the original high-quality snapshot; use the committed raw export
            # when the diagnostic run generated a newer, uncommitted high-quality file.
            priority = {
                "sub/sub_all_url_check.txt": 0,
                "collected_nodes.txt": 1,
                "sub/high_quality_nodes.txt": 2,
                "test_nodes_raw_candidates.txt": 3,
            }
            candidates = sorted(candidates, key=lambda item: (priority.get(item["snapshot"], 9), item["snapshot"]))
            candidates = candidates[:1]
        if not candidates:
            missing.append(wanted_id[:16])
            entries.append({
                "node_id_prefix": wanted_id[:16],
                "endpoint_id_prefix": (target_endpoint or "")[:16],
                "report": label,
                "match_status": "unmatched",
                "probe_failure_category": (result.get("mihomo_diagnostic") or result.get("diagnostic") or {}).get("category"),
                "upstream_handshake_error": (result.get("mihomo_diagnostic") or result.get("diagnostic") or {}).get("upstream_error")
            })
            continue

        diagnostic = result.get("mihomo_diagnostic") or result.get("diagnostic") or {}
        for record in candidates:
            proxy = record["proxy"]
            entries.append({
                "node_id_prefix": wanted_id[:16],
                "snapshot_node_id_prefix": record["node_id"][:16],
                "endpoint_id_prefix": (target_endpoint or record["endpoint_id"])[:16],
                "report": label,
                "match_status": "exact_node_id" if exact else "endpoint_only_config_or_credential_drift",
                "snapshot": record["snapshot"],
                "snapshot_line": record["line"],
                "candidate_protocol": result.get("protocol") or proxy.get("type"),
                "country_hint": result.get("candidate_country_hint"),
                "parsed_mihomo_config": safe_config(proxy),
                "probe_failure_category": diagnostic.get("category"),
                "probe_failure_subreason": diagnostic.get("subreason"),
                "curl_returncode": diagnostic.get("curl_returncode"),
                "probe_elapsed_ms": diagnostic.get("elapsed_ms"),
                "upstream_handshake_error": diagnostic.get("upstream_error"),
                "diagnostic_log_name": f"{wanted_id[:16]}.mihomo.log",
                "source_attribution": {
                    "status": "corpus_match_only",
                    "matched_corpus": record["snapshot"],
                    "upstream_subscription_url": None,
                    "reason": "The node can be located in a merged node corpus, but the collector does not retain a per-node subscription URL/source_id mapping."
                }
            })

    exact_count = sum(1 for item in entries if item.get("match_status") == "exact_node_id")
    endpoint_only_count = sum(1 for item in entries if item.get("match_status") == "endpoint_only_config_or_credential_drift")
    return {
        "schema_version": 1,
        "purpose": "historical_candidate_lineage_and_config_trace",
        "snapshots": snapshot_hashes,
        "candidate_count": len(wanted),
        "matched_candidate_count": len(wanted) - len(missing),
        "exact_node_id_matches": exact_count,
        "endpoint_only_matches": endpoint_only_count,
        "unmatched_node_id_prefixes": missing,
        "input_parse_failures": parse_failures,
        "source_lineage_boundary": "A corpus match identifies only where the node string can be found now; it does not prove which feed produced it. The exact upstream subscription URL/source_id was not retained.",

        "candidates": entries,
        "privacy": "No raw URI, UUID, password, endpoint host/IP, SNI value, WebSocket path, or raw log line is emitted."
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="sub/high_quality_nodes.txt")
    parser.add_argument("--fallback-input", default="test_nodes_raw_candidates.txt")
    parser.add_argument("--current-report", default="cloud_robot_report.json")
    parser.add_argument("--history-report", default="diagnostics/history/run-47087654853.json")
    parser.add_argument("--output", default="candidate_trace_report.json")
    args = parser.parse_args()

    input_paths = [Path(args.input)]
    fallback_path = Path(args.fallback_input)
    for candidate_path in (fallback_path, Path("sub/sub_all_url_check.txt"), Path("collected_nodes.txt")):
        if candidate_path.is_file() and candidate_path not in input_paths:
            input_paths.append(candidate_path)
    reports = [
        ("run-47087654853", load_report(Path(args.history_report))),
        ("current-report", load_report(Path(args.current_report))),
    ]
    result = trace(input_paths, reports)
    Path(args.output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "candidate_count": result["candidate_count"],
        "matched_candidate_count": result["matched_candidate_count"],
        "exact_node_id_matches": result["exact_node_id_matches"],
        "endpoint_only_matches": result["endpoint_only_matches"],
        "unmatched_node_id_prefixes": result["unmatched_node_id_prefixes"],
        "input_parse_failures": result["input_parse_failures"],
        "source_lineage_boundary": result["source_lineage_boundary"]
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
