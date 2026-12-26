#!/usr/bin/env python3
"""Three-day Azure exit evidence state policy."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

REQUIRED_APPS = ("chatgpt", "gemini", "roblox")


def utc_today():
    return dt.datetime.now(dt.timezone.utc).date()


def update_node(state, node_id, observations, today=None):
    today = today or utc_today()
    nodes = state.setdefault("nodes", {})
    old = nodes.get(node_id, {})
    observations = observations or []
    if len(observations) < 2:
        nodes[node_id] = {**old, "status": "insufficient_observations", "pass_streak": 0,
                          "last_test_date": today.isoformat(), "azure_evidence_status": "insufficient_observations"}
        return "insufficient_observations", 0

    first, second = observations[0], observations[-1]
    identity_fields = ("exit_ip", "exit_country", "exit_asn")
    stable = all(first.get(field) and first.get(field) == second.get(field) for field in identity_fields)
    dns_ok = all((obs.get("dns") or {}).get("status") in ("ok", "path_ok_leak_unknown")
                 and (obs.get("dns") or {}).get("leak") != "leak_suspected" for obs in observations)
    apps_ok = all(all((obs.get("apps") or {}).get(name, {}).get("ok") is True for name in REQUIRED_APPS)
                  for obs in observations)

    reason = "passed"
    if not stable:
        reason = "identity_changed_or_unknown"
    elif not dns_ok:
        reason = "dns_unknown_or_leak"
    elif not apps_ok:
        reason = "application_connectivity_failed"

    if reason != "passed":
        nodes[node_id] = {**old, "status": "rejected", "pass_streak": 0,
                          "last_test_date": today.isoformat(), "azure_evidence_status": reason,
                          "exit_ip": first.get("exit_ip"), "exit_country": first.get("exit_country"),
                          "exit_asn": first.get("exit_asn")}
        return reason, 0

    identity_changed = any(old.get(field) and old.get(field) != first.get(field) for field in identity_fields)
    if identity_changed:
        streak = 0
        status = "identity_changed"
    else:
        previous_date = old.get("last_test_date")
        previous_streak = int(old.get("pass_streak", 0) or 0)
        try:
            gap = (today - dt.date.fromisoformat(previous_date)).days if previous_date else 99
        except ValueError:
            gap = 99
        streak = previous_streak + 1 if gap == 1 else 1
        status = "formal" if streak >= int(state.get("required_consecutive_days", 3)) else "provisional"

    nodes[node_id] = {**old, "status": status, "pass_streak": 0 if identity_changed else streak,
                      "last_test_date": today.isoformat(), "azure_evidence_status": "passed",
                      "exit_ip": first.get("exit_ip"), "exit_country": first.get("exit_country"),
                      "exit_country_name": first.get("exit_country_name"), "exit_asn": first.get("exit_asn"),
                      "exit_stability": "stable",
                      "app_results": {name: (observations[-1].get("apps") or {}).get(name, {}) for name in REQUIRED_APPS}}
    return status, nodes[node_id]["pass_streak"]
