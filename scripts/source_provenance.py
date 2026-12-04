#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Privacy-preserving node-to-source provenance helpers."""

from __future__ import annotations

from urllib.parse import urlsplit

from .generate_mihomo_config import build_proxy
from .identity import node_id, source_id


def make_source_record(node_uri: str, source_url: str, source_kind: str) -> dict:
    """Bind a parsed node identity to a one-way source fingerprint.

    Raw node URIs and source URLs are deliberately never returned or persisted.
    """
    proxy = build_proxy(node_uri.strip().replace("&amp;", "&"))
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
