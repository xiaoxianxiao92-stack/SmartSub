#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Privacy-preserving node-to-source provenance helpers."""

from __future__ import annotations

from urllib.parse import urlsplit

from .generate_mihomo_config import build_proxy
from .identity import node_id, source_id


def make_proxy_source_record(proxy: dict, source_url: str, source_kind: str) -> dict:
    """Bind an already parsed proxy to a one-way source fingerprint."""
    parsed = urlsplit(source_url.strip())
    if not parsed.hostname:
        raise ValueError("source URL must contain a hostname")
    if source_kind not in {"subscription", "page"}:
        raise ValueError("unsupported source kind")
    return {
        "node_id": node_id(proxy),
        "source_id": source_id(source_kind, source_url),
        "source_kind": source_kind,
        "source_domain": parsed.hostname.lower().rstrip("."),
    }


def make_source_record(node_uri: str, source_url: str, source_kind: str) -> dict:
    """Bind a node URI to a one-way source fingerprint without retaining secrets."""
    proxy = build_proxy(node_uri.strip().replace("&amp;", "&"))
    return make_proxy_source_record(proxy, source_url, source_kind)
