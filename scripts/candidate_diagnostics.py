#!/usr/bin/env python3
"""Redacted per-candidate diagnostic classification and aggregation."""
from __future__ import annotations

from collections import Counter


def classify_http_and_tunnel(failure: dict) -> str:
    """Classify without assuming HTTP status proves target or proxy origin."""
    upstream = str((failure or {}).get("upstream_error") or "unknown")
    category = str((failure or {}).get("category") or "unknown")
    error = str((failure or {}).get("error_category") or "unknown")
    subreason = str((failure or {}).get("subreason") or "unknown")
    if "unexpected_eof" in upstream or "unexpected_eof" in subreason:
        return "tls_unexpected_eof"
    if "websocket_handshake_http_409" in upstream:
        return "websocket_handshake_rejected"
    if "tls_handshake" in upstream and ("http_403" in upstream or "http_500" in upstream or "http_530" in upstream):
        return "mixed_tls_and_upstream_http"
    if "tls_handshake" in upstream or error == "tls_handshake_failed":
        return "tls_handshake_failed"
    if "upstream_connect_http_403" in upstream:
        return "upstream_http_403_unattributed"
    if "upstream_connect_http_500" in upstream:
        return "upstream_http_500_unattributed"
    if "upstream_connect_http_530" in upstream:
        return "upstream_http_530_unattributed"
    if error == "timeout" or upstream in ("mihomo_probe_timeout", "proxy_probe_timeout"):
        return "timeout_unattributed"
    if category in ("mihomo_probe_http_error", "mihomo_proxy_http_error"):
        return "mihomo_http_probe_error_unattributed"
    if category == "mihomo_process_exited":
        return "mihomo_process_exited"
    if category == "mihomo_proxy_port_not_ready":
        return "local_mihomo_listener_not_ready"
    return "unknown_or_mixed"


def summarize_diagnostics(results: list[dict]) -> dict:
    categories = Counter()
    protocols = Counter()
    transports = Counter()
    for row in results:
        protocol = str(row.get("protocol") or "unknown")
        transport = str(row.get("transport") or "unknown")
        protocols[protocol] += 1
        transports[transport] += 1
        categories[classify_http_and_tunnel(row.get("failure") or {})] += 1
    return {
        "protocols": dict(sorted(protocols.items(), key=lambda item: (-item[1], item[0]))),
        "transports": dict(sorted(transports.items(), key=lambda item: (-item[1], item[0]))),
        "failure_classes": dict(sorted(categories.items(), key=lambda item: (-item[1], item[0]))),
        "classification_policy": "HTTP status is not attributed to node, reverse proxy, or target without stage and upstream evidence",
    }
