#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canonical SmartSub node and endpoint identity helpers.

node_id identifies the complete proxy configuration (excluding display name).
endpoint_id identifies the network endpoint and transport configuration, excluding
credentials. exit_ip is an observation attribute and is never used as an identity.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import time
import uuid
import urllib.parse
from typing import Any

_ENDPOINT_FIELDS = (
    "type", "server", "port", "network", "tls", "servername", "sni",
    "alpn", "client-fingerprint", "skip-cert-verify", "reality-opts",
    "ws-opts", "grpc-opts", "h2-opts", "http-opts", "obfs", "obfs-password",
    "flow", "encryption", "packet-encoding", "cipher", "alterId",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def node_id(proxy: dict[str, Any]) -> str:
    """Preserve the historical cloud_robot identity algorithm exactly."""
    identity = {key: value for key, value in proxy.items() if key != "name"}
    return _digest(identity)


def endpoint_identity(proxy: dict[str, Any]) -> dict[str, Any]:
    endpoint = {key: proxy[key] for key in _ENDPOINT_FIELDS if key in proxy}
    if "type" in endpoint:
        endpoint["type"] = str(endpoint["type"]).lower()
    if "server" in endpoint:
        server = str(endpoint["server"]).strip()
        try:
            server = ipaddress.ip_address(server).compressed
        except ValueError:
            server = server.rstrip(".").lower()
        endpoint["server"] = server
    if "port" in endpoint:
        endpoint["port"] = int(endpoint["port"])
    endpoint.setdefault("network", "tcp")
    endpoint.setdefault("tls", False)
    return endpoint


def endpoint_id(proxy: dict[str, Any]) -> str:
    """Identify address + port + protocol + transport parameters, not credentials."""
    return _digest(endpoint_identity(proxy))


def evidence_binding(
    evidence_type: str,
    *,
    node_id_value: str | None = None,
    endpoint_id_value: str | None = None,
    exit_ip: str | None = None,
) -> dict[str, str]:
    """Return the only valid identity binding for each evidence class."""
    if evidence_type == "configuration":
        if not node_id_value:
            raise ValueError("configuration evidence requires node_id")
        return {"node_id": node_id_value}
    if evidence_type == "connectivity":
        if not endpoint_id_value:
            raise ValueError("connectivity evidence requires endpoint_id")
        return {"endpoint_id": endpoint_id_value}
    if evidence_type == "application":
        if not exit_ip:
            raise ValueError("application evidence requires observed exit_ip")
        try:
            normalized_ip = ipaddress.ip_address(exit_ip).compressed
        except ValueError as exc:
            raise ValueError("application evidence exit_ip must be a valid IP") from exc
        return {"exit_ip": normalized_ip}
    raise ValueError(f"unsupported evidence_type: {evidence_type}")


def source_id(kind: str, url: str) -> str:
    """Stable, non-reversible identifier for a discovered source URL."""
    parsed = urllib.parse.urlsplit(url.strip())
    normalized = urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/",
        parsed.query, ""
    ))
    return _digest({"kind": kind, "url": normalized})


def current_run_id() -> str:
    """Use the GitHub workflow identity when available; otherwise create a local ID."""
    workflow_id = os.getenv("GITHUB_RUN_ID")
    attempt = os.getenv("GITHUB_RUN_ATTEMPT", "1")
    return f"gha-{workflow_id}-{attempt}" if workflow_id else f"local-{int(time.time())}-{uuid.uuid4().hex[:12]}"
