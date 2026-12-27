#!/usr/bin/env python3
"""Azure self-hosted executor contract for SmartSub candidate exit verification.

This script is designed to run on the existing proxy-id-01 host. It accepts candidate
URIs and emits redacted JSON evidence. It never receives or prints GitHub secrets.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import tempfile
from collections import Counter
import time
from pathlib import Path

import yaml

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from identity import node_id, endpoint_id
from candidate_diagnostics import classify_http_and_tunnel, summarize_diagnostics
from realworld_quality import (
    APP_PROBES,
    PortAllocator,
    classify_app_probe,
    lookup_exit_identity_via_proxy,
    probe_candidate,
    read_candidates,
    run_verification,
    safe_text,
    enrich_source_quality,
    select_source_capped,
)


def utc_now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).isoformat()


def direct_baseline(timeout: float = 5.0) -> dict:
    """Measure Azure host egress only as a baseline, never as candidate egress."""
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    try:
        import urllib.request
        request = urllib.request.Request("https://api.ipify.org?format=json", headers={"User-Agent": "SmartSub-Azure-Baseline/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8")[:4096])
        return {"status": "observed", "exit_ip": payload.get("ip"), "observed_at": utc_now()}
    except Exception as exc:
        return {"status": "unknown", "exit_ip": None, "error_category": "baseline_probe_failed",
                "error_type": type(exc).__name__, "observed_at": utc_now()}


def summarize_exit(row: dict) -> dict:
    exit_identity = row.get("exit_identity") or {}
    stability = exit_identity.get("stability") or {}
    dns = row.get("dns") or {}
    apps = row.get("apps") or {}
    failure = row.get("failure") or {}
    return {
        "node_id": row.get("node_id"),
        "endpoint_id": row.get("endpoint_id"),
        "protocol": row.get("protocol"),
        "transport": row.get("transport") or "unknown",
        "executor": "azure-proxy-id-01",
        "observed_at": utc_now(),
        "category": row.get("category"),
        "usable": bool(row.get("usable")),
        "passed": bool(row.get("passed")),
        "exit_ip": exit_identity.get("exit_ip"),
        "exit_country": exit_identity.get("exit_country"),
        "exit_country_name": exit_identity.get("exit_country_name"),
        "exit_asn": exit_identity.get("exit_asn"),
        "exit_type": exit_identity.get("exit_type"),
        "exit_stability": stability,
        "dns": {
            "status": dns.get("status"),
            "path_ok": dns.get("path_ok"),
            "leak": (dns.get("leak") or {}).get("status")
        },
        "apps": {name: {k: app.get(k) for k in ("ok", "outcome", "status", "via_proxy")}
                 for name, app in apps.items()},
        "failure": {
            "stage": failure.get("stage"),
            "reason": failure.get("reason"),
            "category": failure.get("category"),
            "subreason": failure.get("subreason"),
            "error_category": failure.get("error_category"),
            "probe_error_category": failure.get("probe_error_category") or failure.get("error_category"),
            "upstream_error": failure.get("upstream_error"),
            "upstream_errors": failure.get("upstream_errors") or ([failure.get("upstream_error")] if failure.get("upstream_error") else []),
            "return_code": failure.get("return_code"),
            "mihomo_log_tail": safe_text(failure.get("mihomo_log_tail", ""), 1200),
            "diagnostic_class": classify_http_and_tunnel(failure),
        },
        "process_cleanup": (row.get("tunnel") or {}).get("process_cleanup") or {},
    }


def summarize_failures(evidence: list[dict]) -> dict:
    from collections import Counter
    protocol = Counter(str(row.get("protocol") or "unknown") for row in evidence)
    stage = Counter(str((row.get("failure") or {}).get("stage") or "unknown") for row in evidence)
    reason = Counter(str((row.get("failure") or {}).get("reason") or "unknown") for row in evidence)
    category = Counter(str((row.get("failure") or {}).get("category") or "unknown") for row in evidence)
    error_category = Counter(str((row.get("failure") or {}).get("error_category") or "unknown") for row in evidence)
    upstream = Counter(str((row.get("failure") or {}).get("upstream_error") or "unknown") for row in evidence)
    probe_error = Counter(str((row.get("failure") or {}).get("probe_error_category") or "unknown") for row in evidence)
    return {
        "protocol": dict(sorted(protocol.items(), key=lambda item: (-item[1], item[0]))),
        "stage": dict(sorted(stage.items(), key=lambda item: (-item[1], item[0]))),
        "reason": dict(sorted(reason.items(), key=lambda item: (-item[1], item[0]))),
        "category": dict(sorted(category.items(), key=lambda item: (-item[1], item[0]))),
        "error_category": dict(sorted(error_category.items(), key=lambda item: (-item[1], item[0]))),
        "probe_error_category": dict(sorted(probe_error.items(), key=lambda item: (-item[1], item[0]))),
        "upstream_error": dict(sorted(upstream.items(), key=lambda item: (-item[1], item[0]))),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run SmartSub real-exit verification on Azure proxy-id-01")
    parser.add_argument("--input", required=True)
    parser.add_argument("--mihomo", required=True)
    parser.add_argument("--max-candidates", type=int, default=40)
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--total-budget", type=float, default=1500.0)
    parser.add_argument("--node-budget", type=float, default=90.0)
    parser.add_argument("--output-report", default="azure_exit_report.json")
    args = parser.parse_args(argv)

    if args.concurrency < 1 or args.max_candidates < 1:
        raise SystemExit("invalid concurrency or max-candidates")

    # Read the full parsed pool before applying the verification batch limit.
    # Applying the limit here used to hide candidates before source balancing.
    candidates, parse_errors = read_candidates(Path(args.input), 100000)
    candidates_available = len(candidates)
    candidates = enrich_source_quality(candidates)
    source_map_status = dict(Counter(candidate.get("source_map_status", "unknown") for candidate in candidates))
    candidates = select_source_capped(candidates, args.max_candidates, max_per_source=4)
    if not candidates:
        raise SystemExit(f"No candidates parsed: {len(parse_errors)}")
    protocol_counts = {}
    for candidate in candidates:
        protocol = candidate.get("protocol", "unknown")
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

    mihomo = Path(args.mihomo).resolve()
    if not mihomo.is_file():
        raise SystemExit("Mihomo binary not found")

    allocator = PortAllocator(18890)

    def worker(candidate, port, dns_port, deadline):
        return probe_candidate(candidate, mihomo, port, dns_port, args.timeout, deadline)

    details, elapsed = run_verification(candidates, worker, concurrency=args.concurrency,
                                        total_budget=args.total_budget, timeout=args.timeout,
                                        mihomo=mihomo, port_allocator=allocator,
                                        node_budget=args.node_budget)
    for candidate, row in zip(candidates, details):
        row["protocol"] = candidate["protocol"]
        row["transport"] = (candidate.get("proxy") or {}).get("network") or "tcp"
    evidence = [summarize_exit(row) for row in details]
    report = {
        "schema_version": 1,
        "executor": "azure-proxy-id-01",
        "generated_at": utc_now(),
        "elapsed_seconds": elapsed,
        "baseline": direct_baseline(),
        "independent_targets": [
            {"name": "cloudflare_generate_204", "url": "https://www.cloudflare.com/cdn-cgi/trace",
             "status": "not_run", "reason": "not_independently_probed_by_this_executor"},
            {"name": "google_generate_204", "url": "https://www.google.com/generate_204",
             "status": "not_run", "reason": "not_independently_probed_by_this_executor"},
            {"name": "example_https", "url": "https://example.com",
             "status": "not_run", "reason": "not_independently_probed_by_this_executor"},
        ],
        "summary": {
            "candidates_available": candidates_available,
            "candidates_selected": len(candidates),
            "candidates_tested": sum(1 for row in details if row.get("attempted", True)),
            "fully_verified": sum(1 for row in details if row.get("category") == "fully_verified"),
            "usable": sum(1 for row in evidence if row["usable"]),
            "parse_errors": len(parse_errors),
            "protocol_distribution": dict(sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0]))),
        },
        "failure_summary": summarize_failures(evidence),
        "diagnostic_summary": summarize_diagnostics(evidence),
        "source_quality_summary": {
            "source_domains": sorted({domain for candidate in candidates for domain in candidate.get("source_domains", [candidate.get("source_domain", "unknown")])}),
            "source_quality": dict(Counter(candidate.get("source_quality", "unknown") for candidate in candidates)),
            "source_map_status": source_map_status,
            "unknown_source_candidates": sum(1 for candidate in candidates if candidate.get("source_domain") == "unknown"),
            "mono_protocol_pool": len(protocol_counts) == 1,
        },
        "results": evidence,
        "parse_errors": [safe_text(str(item), 240) for item in parse_errors[:100]],
    }
    Path(args.output_report).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"executor": "azure-proxy-id-01", "tested": report["summary"]["candidates_tested"],
                      "usable": report["summary"]["usable"],
                      "fully_verified": report["summary"]["fully_verified"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
