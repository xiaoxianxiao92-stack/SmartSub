#!/usr/bin/env python3
"""Redacted source quality ranking and source-capped candidate sampling."""
from __future__ import annotations

import datetime as dt
import json
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path


def source_domain(source_url: str) -> str:
    return (urllib.parse.urlsplit(source_url or "").hostname or "unknown").lower().rstrip(".")


def rank_sources(super_report: dict) -> dict:
    entries = super_report.get("sources") or []
    counts = Counter()
    kinds = defaultdict(Counter)
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        domain = source_domain(entry.get("url") or "")
        counts[domain] += 1
        kinds[domain][str(entry.get("kind") or "unknown")] += 1
    ranked = []
    for domain, count in counts.items():
        risk = "unknown"
        if domain in {"raw.githubusercontent.com", "github.com", "img.shields.io", "apps.apple.com"}:
            risk = "index_or_non_subscription"
        elif count <= 3:
            risk = "diverse"
        elif count <= 10:
            risk = "moderate"
        else:
            risk = "concentrated"
        ranked.append({"domain": domain, "entries": count,
                       "kinds": dict(kinds[domain]), "risk": risk,
                       "recommended_cap": 2 if risk == "index_or_non_subscription" else (4 if risk == "concentrated" else 8)})
    ranked.sort(key=lambda item: (-item["entries"], item["domain"]))
    return {"source_entries": len(entries), "domains": len(counts), "ranked": ranked}


def sample_with_source_cap(candidates: list[dict], limit: int, max_per_source: int = 2) -> list[dict]:
    """Sample diverse candidates while preventing one source/domain from dominating."""
    domain_used = Counter()
    selected = []
    for candidate in candidates:
        domain = str(candidate.get("source_domain") or "unknown")
        if domain_used[domain] >= max_per_source:
            continue
        selected.append(candidate)
        domain_used[domain] += 1
        if len(selected) >= limit:
            break
    return selected
