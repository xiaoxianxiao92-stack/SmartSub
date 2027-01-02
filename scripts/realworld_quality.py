#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Real-world candidate verification through an isolated mihomo tunnel.

Every network observation is made through the node's own mihomo HTTP proxy.
TCP reachability or a listening local port is never treated as proof that a
proxy works.  Evidence is bound to canonical configuration/endpoint identities
and to the measured tunnel exit IP, never to a node display name.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import http.server
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import Counter
from pathlib import Path

import requests
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from cloud_robot import (  # noqa: E402
    classify_curl_error,
    classify_mihomo_failure,
    classify_mihomo_log,
    compare_exit_observations,
    extract_country,
    make_profile,
    parse_exit_identity,
    read_candidates,
    region_rank,
)
from generate_mihomo_config import build_config  # noqa: E402
from identity import (  # noqa: E402
    current_run_id,
    endpoint_id as canonical_endpoint_id,
    evidence_binding,
)

# Keep the historical five targets and order for output compatibility.
APP_PROBES = (
    ("chatgpt", "https://chatgpt.com/backend-api/me", {200, 301, 302, 401}),
    ("gemini", "https://gemini.google.com/", {200, 301, 302}),
    ("roblox", "https://www.roblox.com/", {200, 301, 302}),
    ("claude_ai", "https://claude.ai/", {200, 301, 302}),
    ("anthropic", "https://www.anthropic.com/", {200, 301, 302}),
)
CORE_APPS = ("chatgpt", "gemini", "roblox")
APP_WEIGHTS = {"chatgpt": 5, "gemini": 5, "roblox": 5, "claude_ai": 3, "anthropic": 2}
CATEGORIES = (
    "fully_verified",
    "proxy_usable_with_unknown_info",
    "proxy_usable_with_restricted_services",
    "verification_failed",
    "insufficient_sample",
)
USABLE_CATEGORIES = set(CATEGORIES[:3])
BOOTSTRAP_URL = "https://www.google.com/generate_204"
BOOTSTRAP_ACCEPTED = {200, 204, 301, 302}
EXIT_PROVIDERS = (
    ("iplogs", "https://iplogs.com/v1/summary", "iplogs"),
    ("ipwho", "https://ipwho.is/", "ipwho"),
    ("ipify", "https://api.ipify.org?format=json", "ipify"),
)
FAMILY_PROBES = {
    4: ("https://api4.ipify.org?format=json", "https://ipv4.icanhazip.com"),
    6: ("https://api6.ipify.org?format=json", "https://ipv6.icanhazip.com"),
}
DNS_TEST_DOMAIN = "claude.ai"
RESOLVER_ECHO_DOMAIN = "whoami.akamai.net"
UNKNOWN = "unknown"


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def safe_text(value, limit=400):
    text = str(value or "")
    text = re.sub(r"(?i)\b(uuid|user|username|password|passwd|token|authorization|secret)(\s*[:=]\s*)\S+",
                  r"\1\2[REDACTED]", text)
    text = re.sub(r"(?i)(?:vless|vmess|trojan|ss|hysteria2)://\S+", "[PROXY_URI_REDACTED]", text)
    text = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b",
                  "[UUID_REDACTED]", text)
    return text[:limit]


def redact_text(raw):
    """Redact proxy credentials and endpoint details from diagnostic text."""
    from cloud_robot import redact_mihomo_log
    return redact_mihomo_log(raw)


def find_ip(obj):
    """Find the first valid IP in a provider response (legacy-compatible)."""
    if isinstance(obj, str):
        try:
            return ipaddress.ip_address(obj.strip()).compressed
        except ValueError:
            return None
    if isinstance(obj, dict):
        for key in ("ip", "query", "address", "ipv4", "ipv6"):
            if key in obj:
                found = find_ip(obj[key])
                if found:
                    return found
        for value in obj.values():
            found = find_ip(value)
            if found:
                return found
    if isinstance(obj, list):
        for value in obj:
            found = find_ip(value)
            if found:
                return found
    return None


def _valid_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except (ValueError, TypeError):
        return None


def _ip_version(value):
    ip = _valid_ip(value)
    return ipaddress.ip_address(ip).version if ip else UNKNOWN


def _clean_country(value):
    text = str(value or "").strip().upper()
    return text if re.fullmatch(r"[A-Z]{2}", text) else UNKNOWN


def _clean_asn(value):
    if value is None or value == "":
        return UNKNOWN
    text = str(value).strip()
    if re.fullmatch(r"\d+", text):
        return f"AS{text}"
    if re.fullmatch(r"(?i)as\d+", text):
        return "AS" + text[2:]
    return text[:40]


def summarize_ip(data):
    """Return a compact, non-secret subset of an IP intelligence payload."""
    if not isinstance(data, dict):
        return {"lookup": "invalid_response"}
    out = {}
    for key in ("ip", "country_code", "country", "city", "asn", "org", "isp", "hostname",
                "verdict", "score", "reputation", "is_vpn", "is_proxy", "is_tor",
                "is_hosting", "is_datacenter", "is_residential", "is_cdn", "type",
                "connection_type", "network_type", "provider"):
        if key in data and isinstance(data[key], (str, int, float, bool)) and not isinstance(data[key], dict):
            out[key] = data[key]
    for key in ("location", "network", "flags", "privacy", "health", "type", "categories"):
        value = data.get(key)
        if isinstance(value, (dict, str, int, float, bool, list)):
            if key in ("location", "network", "privacy", "health") and isinstance(value, dict):
                out[key] = {k: v for k, v in value.items()
                            if isinstance(v, (str, int, float, bool)) and k in (
                                "country_code", "country", "city", "asn", "org", "isp",
                                "type", "hosting", "proxy", "vpn", "tor", "relay")}
            elif key == "flags" and isinstance(value, dict):
                out[key] = {k: v for k, v in value.items() if isinstance(v, (str, int, float, bool))}
            elif isinstance(value, (str, int, float, bool, list)):
                out[key] = value
    return out


def _asn_from(value):
    if isinstance(value, dict):
        for key in ("asn", "as_number", "number"):
            if key in value:
                return _clean_asn(value[key])
    return _clean_asn(value)


def _extract_signals(data):
    """Collect only explicit network-type signals, keeping their provenance."""
    signals = {}
    flags = data.get("flags") if isinstance(data.get("flags"), dict) else {}
    privacy = data.get("privacy") if isinstance(data.get("privacy"), dict) else {}
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    source = data.get("ip_info") if isinstance(data.get("ip_info"), dict) else {}
    for container, prefix in ((data, ""), (source, "ip_info."), (flags, "flags."),
                              (privacy, "privacy."), (network, "network.")):
        for key in ("is_hosting", "is_datacenter", "is_residential", "is_cdn",
                    "hosting", "datacenter", "residential", "cdn"):
            if isinstance(container, dict) and key in container and isinstance(container[key], bool):
                signals[prefix + key] = container[key]
    for key, value in (
        ("type", data.get("type")),
        ("network_type", data.get("network_type")),
        ("connection.type", data.get("connection_type")),
        ("connection.type", (data.get("connection") or {}).get("type") if isinstance(data.get("connection"), dict) else None),
        ("ip_info.type", source.get("type")),
        ("categories", data.get("categories")),
    ):
        if isinstance(value, str) and value.strip():
            signals[key] = value.strip().lower()
        elif isinstance(value, list) and value:
            signals[key] = [str(v).strip().lower() for v in value if str(v).strip()]
    return signals


def classify_exit_type(info):
    """Classify residential/datacenter/CDN only from explicit evidence.

    Unknown is the default.  ISP/organization names alone are intentionally not
    used as classification evidence.
    """
    data = info if isinstance(info, dict) else {}
    signals = _extract_signals(data)
    for container_key in ("summary", "signals"):
        container = data.get(container_key)
        if isinstance(container, dict):
            nested = _extract_signals(container)
            for key, value in nested.items():
                signals.setdefault(key, value)
            if isinstance(container.get("flags"), dict):
                for key, value in container["flags"].items():
                    if isinstance(value, bool):
                        signals.setdefault(f"summary.{key}", value)
    evidence = []
    inferred = set()
    for key, value in signals.items():
        if isinstance(value, bool):
            if not value:
                continue
            lowered = key.rsplit(".", 1)[-1]
            if "residential" in lowered:
                inferred.add("residential"); evidence.append(f"{key}=true")
            elif "cdn" in lowered:
                inferred.add("cdn"); evidence.append(f"{key}=true")
            elif "hosting" in lowered or "datacenter" in lowered:
                inferred.add("datacenter"); evidence.append(f"{key}=true")
            continue
        labels = value if isinstance(value, list) else [value]
        for label in labels:
            label = str(label).lower()
            matched = None
            if "cdn" in label:
                matched = "cdn"
            elif any(token in label for token in ("residential", "broadband", "consumer")):
                matched = "residential"
            elif any(token in label for token in ("hosting", "datacenter", "data center", "cloud", "vps", "server")):
                matched = "datacenter"
            if matched:
                inferred.add(matched)
                evidence.append(f"{key}={label}")
    if len(inferred) == 1:
        kind = next(iter(inferred))
        return {"type": kind, "status": "classified", "evidence": sorted(set(evidence)),
                "reason": "explicit_provider_signal"}
    if len(inferred) > 1:
        return {"type": UNKNOWN, "status": UNKNOWN, "evidence": sorted(set(evidence)),
                "reason": "conflicting_network_type_evidence"}
    return {"type": UNKNOWN, "status": UNKNOWN, "evidence": [], "reason": "no_explicit_network_type_evidence"}


def parse_exit_provider_payload(provider, data):
    """Normalize provider responses without inventing missing fields."""
    if not isinstance(data, dict):
        return None
    normalized = {
        "provider": provider, "exit_ip": UNKNOWN, "country_code": UNKNOWN,
        "country_name": UNKNOWN, "asn": UNKNOWN, "org": UNKNOWN, "isp": UNKNOWN,
        "network_type": UNKNOWN, "signals": {}, "summary": {},
    }
    if provider == "ipwho":
        if data.get("success") is False:
            return None
        ip = _valid_ip(data.get("ip"))
        if not ip:
            return None
        connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
        normalized.update({
            "exit_ip": ip,
            "country_code": _clean_country(data.get("country_code")),
            "country_name": data.get("country") or UNKNOWN,
            "asn": _asn_from(connection.get("asn")),
            "org": str(connection.get("org") or connection.get("isp") or UNKNOWN)[:160],
            "isp": str(connection.get("isp") or UNKNOWN)[:160],
            "network_type": str(connection.get("type") or UNKNOWN).lower(),
        })
        normalized["signals"] = {"type": normalized["network_type"],
                                 "connection_type": normalized["network_type"]}
        normalized["summary"] = summarize_ip({
            **data, "connection_type": normalized["network_type"],
            "asn": normalized["asn"], "org": normalized["org"], "isp": normalized["isp"],
        })
        return normalized
    if provider == "iplogs":
        try:
            identity = parse_exit_identity(data)
        except ValueError:
            identity = {}
        ip = _valid_ip(identity.get("exit_ip")) or find_ip(data)
        if not ip:
            return None
        info = data.get("ip_info") if isinstance(data.get("ip_info"), dict) else data
        country_code = _clean_country(identity.get("exit_country") or info.get("country_code"))
        normalized.update({
            "exit_ip": ip,
            "country_code": country_code,
            "country_name": info.get("country") or identity.get("exit_country_name") or UNKNOWN,
            "asn": _clean_asn(identity.get("exit_asn") or info.get("asn")),
            "org": str(info.get("org") or info.get("organization") or info.get("isp") or UNKNOWN)[:160],
            "isp": str(info.get("isp") or UNKNOWN)[:160],
            "network_type": str(info.get("type") or UNKNOWN).lower(),
        })
        signals = _extract_signals(data)
        if info is not data:
            signals.update({f"ip_info.{k}": v for k, v in _extract_signals(info).items() if k not in signals})
        normalized["signals"] = signals
        normalized["signals"]["type"] = normalized["network_type"]
        normalized["summary"] = summarize_ip({**data, **info, "ip": ip,
                                               "country_code": country_code,
                                               "network_type": normalized["network_type"]})
        # Keep explicit flags accessible to classify_exit_type.
        normalized["summary"]["flags"] = info.get("flags") or data.get("flags") or normalized["summary"].get("flags", {})
        for key in ("is_hosting", "is_datacenter", "is_residential", "is_cdn"):
            if key in info:
                normalized["summary"][key] = info[key]
            if key in data:
                normalized["summary"][key] = data[key]
        return normalized
    if provider == "ipify":
        ip = _valid_ip(data.get("ip")) or find_ip(data)
        if not ip:
            return None
        normalized.update({"exit_ip": ip, "summary": summarize_ip(data)})
        return normalized
    return None


def _parse_plain_ip_response(text):
    ip = _valid_ip(str(text or "").strip())
    return ip


def http_get_via_proxy(proxy_url, url, timeout):
    """GET JSON/plain text through the local proxy with environment proxies disabled."""
    started = time.monotonic()
    session = requests.Session()
    session.trust_env = False
    session.proxies = {"http": proxy_url, "https": proxy_url}
    try:
        response = session.get(url, timeout=(min(4, max(1, timeout)), timeout),
                               headers={"User-Agent": "SmartSub-RealExit-Check/2.0",
                                        "Accept": "application/json, text/plain, */*"})
        status = response.status_code
        response.raise_for_status()
        try:
            payload = response.json()
        except ValueError:
            payload = response.text
        return {"ok": True, "status": status, "payload": payload, "via_proxy": True,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1),
                "provider": urllib.parse.urlsplit(url).hostname or UNKNOWN}
    except requests.Timeout as exc:
        return {"ok": False, "status": 0, "via_proxy": True, "error_category": "timeout",
                "error": safe_text(exc, 180), "elapsed_ms": round((time.monotonic() - started) * 1000, 1)}
    except requests.RequestException as exc:
        text = str(exc)
        category = "connection_error"
        if re.search(r"proxy|tunnel|connect", text, re.I):
            category = "proxy_path_error"
        if "timed out" in text.lower():
            category = "timeout"
        return {"ok": False, "status": getattr(getattr(exc, "response", None), "status_code", 0) or 0,
                "via_proxy": True, "error_category": category, "error": safe_text(text, 180),
                "elapsed_ms": round((time.monotonic() - started) * 1000, 1)}
    finally:
        session.close()


def lookup_exit_identity_via_proxy(proxy_url, timeout):
    """Try exit-IP providers only through the tested tunnel, in order."""
    attempts = []
    best = None
    for name, url, parser in EXIT_PROVIDERS:
        reply = http_get_via_proxy(proxy_url, url, timeout)
        attempt = {"provider": name, "ok": False, "status": reply.get("status", 0),
                   "via_proxy": True, "elapsed_ms": reply.get("elapsed_ms")}
        if reply.get("ok"):
            payload = reply.get("payload")
            try:
                info = parse_exit_provider_payload(parser, payload)
            except Exception as exc:
                info = None
                attempt["parse_error"] = safe_text(type(exc).__name__, 80)
            if info:
                info["exit_ip_version"] = _ip_version(info["exit_ip"])
                info["via_proxy"] = True
                info["lookup_url"] = url
                info["lookup"] = "ok"
                attempt["ok"] = True
                attempt["exit_ip"] = info["exit_ip"]
                attempt["country_code"] = info["country_code"]
                attempts.append(attempt)
                if info["country_code"] != UNKNOWN or best is None:
                    best = info
                if info["exit_ip"] != UNKNOWN and info["country_code"] != UNKNOWN:
                    break
            else:
                attempt["parse_error"] = "invalid_or_incomplete_payload"
                attempts.append(attempt)
        else:
            attempt["error_category"] = reply.get("error_category", "unknown")
            attempt["error"] = reply.get("error", UNKNOWN)
            attempts.append(attempt)
    if best is None:
        return {"lookup": "failed", "via_proxy": True, "exit_ip": UNKNOWN,
                "country_code": UNKNOWN, "country_name": UNKNOWN, "asn": UNKNOWN,
                "org": UNKNOWN, "isp": UNKNOWN, "network_type": UNKNOWN,
                "signals": {}, "summary": {}, "attempts": attempts}
    best = dict(best)
    best["attempts"] = attempts
    return best


def probe_exit_family(proxy_url, family, timeout):
    """Measure IPv4 and IPv6 egress independently through the same tunnel."""
    label = f"ipv{family}"
    result = {"family": label, "status": UNKNOWN, "exit_ip": UNKNOWN,
              "via_proxy": True, "attempts": []}
    for url in FAMILY_PROBES[family]:
        reply = http_get_via_proxy(proxy_url, url, timeout)
        attempt = {"provider": urllib.parse.urlsplit(url).hostname, "status": reply.get("status", 0),
                   "via_proxy": True, "elapsed_ms": reply.get("elapsed_ms")}
        if reply.get("ok"):
            payload = reply.get("payload")
            if isinstance(payload, dict):
                raw_ip = payload.get("ip") or find_ip(payload)
            else:
                raw_ip = _parse_plain_ip_response(payload)
            ip = _valid_ip(raw_ip)
            if ip and ipaddress.ip_address(ip).version == family:
                result.update({"status": "ok", "exit_ip": ip})
                attempt.update({"ok": True, "exit_ip": ip})
                result["attempts"].append(attempt)
                return result
            attempt.update({"ok": False, "error_category": "invalid_response"})
        else:
            attempt.update({"ok": False, "error_category": reply.get("error_category", "unknown"),
                            "error": reply.get("error", UNKNOWN)})
        result["attempts"].append(attempt)
    first_error = next((a.get("error_category") for a in result["attempts"]
                        if a.get("error_category") in ("timeout", "proxy_path_error")), None)
    result["status"] = "unavailable" if first_error else "error"
    if first_error:
        result["error_category"] = first_error
    return result


def evaluate_region(declared_country, actual_country, declared_source="node_label_hint",
                    actual_source="tunnel_exit_ip_intel"):
    declared = _clean_country(declared_country)
    actual = _clean_country(actual_country)
    if declared == UNKNOWN or actual == UNKNOWN:
        status = UNKNOWN
        reason = "declared_country_unknown" if declared == UNKNOWN else "actual_country_unknown"
    elif declared == actual:
        status = "match"
        reason = "declared_equals_measured_exit_country"
    else:
        status = "mismatch"
        reason = "declared_country_differs_from_measured_exit_country"
    return {"status": status, "match": True if status == "match" else (False if status == "mismatch" else None),
            "declared_country": declared, "declared_source": declared_source if declared != UNKNOWN else UNKNOWN,
            "actual_country": actual, "actual_source": actual_source if actual != UNKNOWN else UNKNOWN,
            "reason": reason}


def classify_curl_failure(returncode, stderr=""):
    text = str(stderr or "")
    low = text.lower()
    if returncode == 28 or "timed out" in low or "timeout" in low:
        return "timeout"
    if returncode == 7 or "connection refused" in low or "failed to connect" in low:
        return "connection_refused"
    if returncode == 6 or "could not resolve" in low:
        return "dns_failure"
    if returncode == 5 or "proxy resolve" in low:
        return "proxy_resolve_error"
    if returncode in (35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91) or "ssl" in low or "tls" in low:
        return "tls_handshake_failed"
    if returncode == 56 or "reset by peer" in low or "connection reset" in low:
        return "connection_reset"
    if returncode in (52, 18) or "empty reply" in low:
        return "empty_reply"
    if returncode == 97 or "proxy" in low and ("fail" in low or "error" in low or "abort" in low):
        return "proxy_path_error"
    if "407" in low or "authentication" in low:
        return "proxy_auth_error"
    return "network_error" if returncode not in (0, None) else UNKNOWN


def curl(proxy, url, timeout, body=False):
    """Run curl explicitly through the local proxy; never honor NO_PROXY."""
    timeout = max(1.0, float(timeout))
    connect_timeout = max(1.0, min(4.0, timeout))
    marker = "\n__SMARTSUB__"
    output = os.devnull if not body else "-"
    writeout = marker + "%{http_code}|%{time_connect}|%{time_appconnect}|%{time_total}|%{remote_ip}|%{num_redirects}"
    args = ["curl", "-sS", "--noproxy", "", "--connect-timeout", str(connect_timeout),
            "--max-time", str(timeout), "-x", proxy, "-o", output, "-w", writeout, url]
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 2, env=env)
        stdout = proc.stdout
        if body:
            payload, metrics = stdout.rsplit(marker, 1) if marker in stdout else (stdout, "")
        else:
            payload, metrics = "", stdout.rsplit(marker, 1)[-1] if marker in stdout else ""
        fields = metrics.strip().split("|")
        def number(index):
            try:
                return float(fields[index])
            except (ValueError, IndexError):
                return None
        status = int(fields[0]) if fields and str(fields[0]).isdigit() else 0
        stderr = safe_text(proc.stderr.strip(), 240)
        result = {"status": status, "returncode": proc.returncode,
                  "connect_ms": round(number(1) * 1000, 1) if number(1) is not None else None,
                  "tls_ms": round(number(2) * 1000, 1) if number(2) is not None else None,
                  "total_ms": round(number(3) * 1000, 1) if number(3) is not None else None,
                  "redirects": int(number(5)) if number(5) is not None else 0,
                  "via_proxy": True,
                  "error": stderr if proc.returncode else None}
        if stderr and proc.returncode:
            result["error_category"] = classify_curl_failure(proc.returncode, stderr)
        if body:
            result["body"] = payload[:16000]
        return result
    except subprocess.TimeoutExpired:
        return {"status": 0, "returncode": None, "connect_ms": None, "tls_ms": None,
                "total_ms": round(timeout * 1000, 1), "error": "timeout",
                "error_category": "timeout", "via_proxy": True}
    except Exception as exc:
        return {"status": 0, "returncode": None, "error": safe_text(exc, 180),
                "error_category": "probe_launch_error", "via_proxy": True}


def classify_multi_target_http(statuses):
    """Attribute HTTP status only after repeated independent targets agree."""
    flat = [int(status or 0) for status in statuses]
    if not flat:
        return {"status": "unknown", "outcome": "target_unobserved", "attribution": "unknown"}
    from collections import Counter
    counts = Counter(flat)
    status, count = counts.most_common(1)[0]
    if len(flat) >= 2 and count >= 2:
        if status in (403, 451):
            return {"status": status, "outcome": "target_or_network_policy_repeated", "attribution": "target_or_network_policy"}
        if 500 <= status <= 599:
            return {"status": status, "outcome": "target_server_error_repeated", "attribution": "target_or_upstream_service"}
    if len(set(flat)) == 1:
        return {"status": status, "outcome": "target_status_consistent", "attribution": "target_or_proxy_unattributed"}
    return {"status": status, "outcome": "target_status_mixed", "attribution": "unknown"}


def classify_app_probe(name, probe, accepted):
    """Keep meaningful HTTP statuses and separate timeout/refusal/region/outage."""
    status = int(probe.get("status") or 0)
    outcome = "unknown"
    ok = False
    detail = {}
    if status in accepted and not probe.get("error") and probe.get("returncode", 0) in (0, None):
        ok = True
        outcome = "reachable"
        if status == 401:
            detail["http_class"] = "auth_challenge_endpoint_reachable"
        elif status in (301, 302):
            detail["http_class"] = "redirect_response_preserved"
        else:
            detail["http_class"] = "expected_http_status"
    elif status:
        if status in (403, 451):
            outcome = "region_restricted"
            detail["http_class"] = "http_451_legal_restriction" if status == 451 else "http_403_access_forbidden"
            detail["note"] = "HTTP access block; could be geo/account/bot policy, not a service outage"
        elif 500 <= status <= 599:
            outcome = "service_outage"
            detail["http_class"] = f"http_{status}_server_error"
        elif status == 429:
            outcome = "rate_limited"
        elif status == 407:
            outcome = "proxy_auth_error"
            detail["via_proxy"] = True
        else:
            outcome = "http_error"
            detail["http_class"] = f"unexpected_http_{status}"
    else:
        category = probe.get("error_category") or classify_curl_failure(probe.get("returncode"), probe.get("error") or "")
        outcome = category if category in (
            "timeout", "connection_refused", "tls_handshake_failed", "dns_failure",
            "connection_reset", "empty_reply", "proxy_path_error", "proxy_auth_error",
            "proxy_resolve_error", "network_error") else "unknown"
        detail["error_category"] = outcome
    out = {"ok": ok, "outcome": outcome, "status": status, "accepted_statuses": sorted(accepted),
           "via_proxy": True, "bound_to_exit_ip": UNKNOWN, **{k: probe.get(k) for k in (
               "connect_ms", "tls_ms", "total_ms", "returncode", "error") if k in probe}, **detail}
    return out


def evaluate_dns_leak(proxied_resolvers, direct_resolvers):
    """Compare resolver-echo answers from the expected path and direct path."""
    proxied = {ip for value in (proxied_resolvers or []) if (ip := _valid_ip(value))}
    direct = {ip for value in (direct_resolvers or []) if (ip := _valid_ip(value))}
    if not proxied or not direct:
        return {"status": UNKNOWN, "leak": None, "reason": "resolver_echo_unavailable",
                "proxied_resolvers": sorted(proxied), "direct_resolvers": sorted(direct),
                "evidence": "missing expected-path or direct resolver observation"}
    shared = sorted(proxied & direct)
    if shared:
        return {"status": "leak_suspected", "leak": True, "reason": "same_resolver_observed_on_both_paths",
                "proxied_resolvers": sorted(proxied), "direct_resolvers": sorted(direct),
                "shared_resolvers": shared}
    return {"status": "no_leak_observed", "leak": False, "reason": "resolver_paths_differ",
            "proxied_resolvers": sorted(proxied), "direct_resolvers": sorted(direct)}


def _decode_dns_name(packet, offset):
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while offset < len(packet) and hops < 32:
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            if not jumped:
                next_offset = offset + 2
            offset = ((length & 0x3F) << 8) | packet[offset + 1]
            jumped = True
            hops += 1
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", "replace"))
        offset += length
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def _build_dns_query(name, qtype, query_id=None):
    query_id = query_id if query_id is not None else secrets.randbits(16)
    flags = 0x0100
    header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")) + b"\x00"
    return query_id, header + qname + struct.pack("!HH", qtype, 1)


def _parse_dns_response(packet, qtype):
    if len(packet) < 12:
        return None, [], "malformed_response"
    _, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        _, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlength]
        offset += rdlength
        if rtype != qtype:
            continue
        if qtype == 1 and rdlength == 4:
            answers.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif qtype == 28 and rdlength == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
    if rcode == 3:
        return rcode, answers, "nxdomain"
    if rcode != 0:
        return rcode, answers, f"dns_rcode_{rcode}"
    return rcode, answers, "ok" if answers else "no_answer"


def query_dns_server(name, qtype, port, timeout=3, server="127.0.0.1"):
    """Send a raw DNS query to the per-node mihomo DNS listener."""
    started = time.monotonic()
    query_id, packet = _build_dns_query(name, qtype)
    qtype_name = {1: "A", 28: "AAAA"}.get(qtype, str(qtype))
    result = {"domain": name, "type": qtype_name, "server": f"{server}:{port}",
              "status": UNKNOWN, "answers": [], "via_local_mihomo_dns": True}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(0.5, timeout))
        sock.sendto(packet, (server, port))
        data, _ = sock.recvfrom(4096)
        rcode, answers, status = _parse_dns_response(data, qtype)
        result.update({"status": status or "unknown", "answers": answers, "rcode": rcode,
                       "elapsed_ms": round((time.monotonic() - started) * 1000, 1)})
    except socket.timeout:
        result.update({"status": "timeout", "error_category": "timeout"})
    except OSError as exc:
        result.update({"status": "error", "error_category": "dns_socket_error",
                       "error": safe_text(exc, 120)})
    finally:
        sock.close()
    return result


def system_resolver_echo(domain=RESOLVER_ECHO_DOMAIN):
    """Resolve the resolver-echo name through the runner's direct resolver."""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        values = sorted({info[4][0] for info in infos if info and info[4] and _valid_ip(info[4][0])})
        return {"status": "ok" if values else "no_answer", "answers": values, "via_local_mihomo_dns": False}
    except OSError as exc:
        return {"status": "error", "answers": [], "error_category": "system_resolver_error",
                "error": safe_text(exc, 120)}


def _parse_doh_json(probe):
    raw = probe.pop("body", "")
    try:
        obj = json.loads(raw) if raw else {}
    except Exception:
        return {"ok": False, "status": probe.get("status", 0), "error_category": "invalid_dns_json",
                "via_proxy": True, "answer_count": 0}
    answers = obj.get("Answer", []) if isinstance(obj, dict) else []
    status = probe.get("status", 0)
    out = {**probe, "via_proxy": True, "answer_count": len(answers or []),
           "rcode": obj.get("Status") if isinstance(obj, dict) else None}
    out["ok"] = status == 200 and bool(answers)
    if not out["ok"]:
        out["error_category"] = "no_answer" if status == 200 else "doh_http_error"
    return out


def check_dns_path(dns_port, proxy_url, timeout, dns_domain=DNS_TEST_DOMAIN):
    """Verify DNS through the node's mihomo DNS listener and DoH via proxy."""
    dns_timeout = max(1.5, min(float(timeout), 5.0))
    local_a = query_dns_server(dns_domain, 1, dns_port, dns_timeout)
    local_aaaa = query_dns_server(dns_domain, 28, dns_port, dns_timeout)
    proxy_a = _parse_doh_json(curl(proxy_url,
                                   f"https://dns.google/resolve?name={urllib.parse.quote(dns_domain)}&type=A",
                                   timeout, body=True))
    proxy_aaaa = _parse_doh_json(curl(proxy_url,
                                      f"https://dns.google/resolve?name={urllib.parse.quote(dns_domain)}&type=AAAA",
                                      timeout, body=True))
    # Legacy-compatible key: dict with ok/answer_count/status/answers.
    doh_proxy = {**proxy_a, "answers": []}
    if proxy_a.get("ok"):
        doh_proxy["answers"] = []
    # Resolver-echo leak check: mihomo DNS path vs runner system resolver.
    proxied_echo = query_dns_server(RESOLVER_ECHO_DOMAIN, 1, dns_port, dns_timeout)
    direct_echo = system_resolver_echo(RESOLVER_ECHO_DOMAIN)
    leak = evaluate_dns_leak(proxied_echo.get("answers"), direct_echo.get("answers"))
    path_ok = bool(local_a.get("status") == "ok" and proxy_a.get("ok"))
    ipv6_dns = bool(local_aaaa.get("status") == "ok" or proxy_aaaa.get("ok"))
    result = {
        "path_description": "mihomo dns (redir-host, respect-rules) + explicit DoH through local proxy",
        "expected_path": "mihomo:dns->rules[MATCH,Proxy]->https://dns.google",
        "local_dns": {"A": local_a, "AAAA": local_aaaa},
        "doh_via_proxy": doh_proxy,
        "doh_aaaa_via_proxy": proxy_aaaa,
        "resolver_echo": {"proxied": proxied_echo, "direct": direct_echo},
        "leak": leak,
        "ipv6_dns": {"status": "ok" if ipv6_dns else (local_aaaa.get("status") or proxy_aaaa.get("error_category") or UNKNOWN),
                     "A_available": local_a.get("status") == "ok",
                     "AAAA_available": bool(local_aaaa.get("status") == "ok"),
                     "doh_AAAA_ok": bool(proxy_aaaa.get("ok"))},
        "path_ok": path_ok,
    }
    if leak.get("leak") is True:
        result["status"] = "leak_suspected"
    elif path_ok and leak.get("status") == "no_leak_observed":
        result["status"] = "ok"
    elif path_ok:
        result["status"] = "path_ok_leak_unknown"
    else:
        result["status"] = "path_failed"
    result["ok"] = bool(path_ok and leak.get("leak") is not True)
    return result


def build_probe_config(proxy, port, dns_port, log_level="warning"):
    """Single-node config: DNS resolution follows proxy rules, no direct match rule."""
    proxied = dict(proxy)
    proxied["name"] = "candidate"
    config = build_config(proxied, port, log_level)
    config["ipv6"] = True
    config["dns"] = {
        "enable": True,
        "listen": f"127.0.0.1:{dns_port}",
        "ipv6": True,
        "enhanced-mode": "redir-host",
        "respect-rules": True,
        "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
    }
    return config


class PortAllocator:
    """Thread-safe unique local port allocator."""

    def __init__(self, start):
        self._next = int(start)
        self._lock = threading.Lock()
        self._used = set()

    def allocate(self):
        with self._lock:
            for _ in range(2000):
                port = self._next
                self._next += 1
                if port > 65000:
                    self._next = 18890
                if port in self._used:
                    continue
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
                finally:
                    probe.close()
                self._used.add(port)
                return port
        raise RuntimeError("no free local port available")


def _stop_process(proc, grace=3):
    if proc is None:
        return {"terminated": False, "killed": False, "returncode": None}
    state = {"terminated": False, "killed": False, "returncode": None}
    if proc.poll() is not None:
        state["returncode"] = proc.poll()
        return state
    try:
        proc.terminate()
        state["terminated"] = True
    except Exception:
        pass
    try:
        proc.wait(timeout=grace)
        state["returncode"] = proc.poll()
        return state
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            state["killed"] = True
        except Exception:
            pass
        try:
            proc.wait(timeout=grace)
        except Exception:
            pass
    state["returncode"] = proc.poll()
    return state


class _BypassSentinel:
    """Local HTTP sentinel: reaching it through the proxy proves a direct bypass."""

    def __init__(self):
        self.hit = False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.hit = True
                body = b"sentinelshouldnotbereacheddirectly"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _is_loopback_host(host):
    text = str(host or "").strip().lower().strip("[]")
    if text == "localhost" or text.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def check_proxy_rule_bypass(proxy_url, timeout, upstream_host=None):
    """Verify a request to a loopback sentinel is not short-circuited DIRECT."""
    if upstream_host and _is_loopback_host(upstream_host):
        return {"status": "inconclusive_local_upstream", "bypass": None,
                "sentinel_hit": False,
                "reason": "loopback_upstream_proxy_can_legitimately_reach_runner_loopback"}
    sentinel = _BypassSentinel().start()
    try:
        probe = curl(proxy_url, f"http://127.0.0.1:{sentinel.port}/bypass-check",
                     max(2.0, min(4.0, float(timeout))))
        if sentinel.hit:
            return {"status": "direct_bypass_detected", "bypass": True,
                    "sentinel_hit": True, "http_status": probe.get("status", 0)}
        if probe.get("status") in (403, 407, 502, 503, 0) or probe.get("error_category"):
            return {"status": "proxy_rule_enforced", "bypass": False, "sentinel_hit": False,
                    "http_status": probe.get("status", 0),
                    "proxy_result": probe.get("error_category") or f"http_{probe.get('status', 0)}"}
        return {"status": "unknown", "bypass": None, "sentinel_hit": False,
                "http_status": probe.get("status", 0), "reason": "no_conclusive_proxy_error"}
    finally:
        sentinel.stop()


def probe_candidate(candidate, mihomo, port, dns_port, timeout, deadline=None):
    """Run all verification stages against one isolated mihomo process."""
    started = time.monotonic()
    deadline = deadline or (started + max(45.0, timeout * 8 + 20))
    node_id = candidate.get("node_id") or candidate.get("id")
    endpoint_id = candidate.get("endpoint_id") or canonical_endpoint_id(candidate["proxy"])
    proxy_conf = candidate["proxy"]
    server = str(proxy_conf.get("server") or "")
    entry_ip = _valid_ip(server) or UNKNOWN
    declared = extract_country(candidate.get("uri", ""), proxy_conf)
    declared_clean = _clean_country(declared)
    result = {
        "id": candidate["id"], "node_id": node_id, "endpoint_id": endpoint_id,
        "name": candidate["name"], "protocol": candidate["protocol"],
        "declared_country": declared_clean,
        "declared_country_source": "node_label_hint" if declared_clean != UNKNOWN else UNKNOWN,
        "country_hint": declared_clean,
        "entry_identity": {"entry_ip": entry_ip, "entry_ip_version": _ip_version(entry_ip),
                           "entry_host_kind": "ip" if entry_ip != UNKNOWN else "hostname",
                           "role": "configured_proxy_entry", "is_exit_ip": False},
        "attempted": True, "tunnel": {"established": False, "status": UNKNOWN,
                                       "process_started": False, "local_listener_observed": False},
        "exit_identity": {
            "exit_ip": UNKNOWN, "exit_ip_source": UNKNOWN, "exit_country": UNKNOWN,
            "exit_country_name": UNKNOWN, "exit_asn": UNKNOWN, "exit_type": UNKNOWN,
            "exit_type_evidence": {"type": UNKNOWN, "status": UNKNOWN, "evidence": [],
                                   "reason": "not_verified"},
            "stability": {"status": UNKNOWN, "stable": False, "reason": "not_verified"},
            "stable": False, "provider": UNKNOWN,
        },
        "region": evaluate_region(declared_clean, UNKNOWN),
        "dns": {
            "status": UNKNOWN, "ok": False, "path_ok": False,
            "doh_via_proxy": {"ok": False, "status": UNKNOWN, "answer_count": 0, "via_proxy": True,
                              "error_category": "not_verified"},
            "doh_aaaa_via_proxy": {"ok": False, "status": UNKNOWN, "via_proxy": True,
                                   "error_category": "not_verified"},
            "leak": {"status": UNKNOWN, "leak": None, "reason": "not_verified"},
            "ipv6_dns": {"status": UNKNOWN, "A_available": False, "AAAA_available": False,
                         "doh_AAAA_ok": False},
        },
        "apps": {name: {"ok": False, "outcome": UNKNOWN, "status": 0, "via_proxy": True,
                        "bound_to_exit_ip": UNKNOWN, "evidence_binding_status": "not_verified"}
                 for name, _, _ in APP_PROBES},
        "ip_intel": {"ipv4": {"family": "ipv4", "status": UNKNOWN, "exit_ip": UNKNOWN, "via_proxy": True},
                     "ipv6": {"family": "ipv6", "status": UNKNOWN, "exit_ip": UNKNOWN, "via_proxy": True}},
        "proxy_path": {"key_requests_via_proxy": True,
                       "direct_bypass": {"status": UNKNOWN, "bypass": None, "reason": "not_verified"}},
        "evidence": [], "failure": {"stage": UNKNOWN, "reason": UNKNOWN},
        "budget_exhausted": False,
    }
    if time.monotonic() >= deadline:
        result["budget_exhausted"] = True
        result["failure"] = {"stage": "budget", "reason": "total_budget_exhausted_before_start"}
        finalize_result(result)
        return result
    config = build_probe_config(proxy_conf, port, dns_port, "warning")
    local_proxy = f"http://127.0.0.1:{port}"
    process = None
    log_text = ""
    started_process = False
    local_listener_observed = False
    bootstrap = None
    with tempfile.TemporaryDirectory(prefix="smartsub-real-") as td:
        work = Path(td)
        config_path = work / "config.yaml"
        log_path = work / "mihomo.log"
        try:
            config_path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
            with log_path.open("wb") as stream:
                try:
                    process = subprocess.Popen([str(mihomo), "-d", str(work), "-f", str(config_path)],
                                               stdout=stream, stderr=subprocess.STDOUT)
                    started_process = True
                    result["tunnel"]["process_started"] = True
                except Exception as exc:
                    result["tunnel"]["process_started"] = False
                    result["failure"] = {"stage": "process_start", "reason": "mihomo_process_start_error",
                                         "category": "mihomo_process_start_error",
                                         "error_type": type(exc).__name__}
                    result["tunnel"].update({"status": "failed", "started": False})
                    finalize_result(result)
                    return result
                # Wait using an HTTPS request through the tunnel, never TCP alone.
                wait_deadline = min(deadline, time.monotonic() + max(6.0, min(timeout * 2.0, 15.0)))
                attempts = []
                while time.monotonic() < wait_deadline:
                    if process.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                            local_listener_observed = True
                    except OSError:
                        pass
                    time_left = wait_deadline - time.monotonic()
                    if time_left <= 0.5:
                        # Do not start a curl probe when less than its minimum
                        # useful window remains. If the shared/per-node deadline
                        # is the limiting wait, this is budget exhaustion rather
                        # than an ordinary tunnel failure.
                        if wait_deadline == deadline:
                            result["budget_exhausted"] = True
                        break
                    remaining = max(0.5, min(float(timeout), time_left))
                    probe = curl(local_proxy, BOOTSTRAP_URL, remaining)
                    attempts.append({"status": probe.get("status", 0),
                                     "elapsed_ms": probe.get("total_ms"),
                                     "error_category": probe.get("error_category")})
                    if probe.get("status") in BOOTSTRAP_ACCEPTED and not probe.get("error"):
                        bootstrap = probe
                        break
                    time.sleep(0.35)
                result["tunnel"].update({"local_listener_observed": local_listener_observed,
                                         "bootstrap_attempts": len(attempts),
                                         "bootstrap_http_status": (bootstrap or {}).get("status", 0),
                                         "bootstrap_ms": (bootstrap or {}).get("total_ms")})
                if bootstrap is None and process.poll() is None and time.monotonic() < deadline:
                    # Some egress paths block the Google bootstrap; an actual exit
                    # lookup through the same tunnel is also real HTTP through the node.
                    remaining = max(1.0, min(float(timeout), deadline - time.monotonic()))
                    quick_exit = lookup_exit_identity_via_proxy(local_proxy, remaining)
                    if quick_exit.get("exit_ip") != UNKNOWN:
                        bootstrap = {"status": 200, "total_ms": None, "path": "exit_ip_lookup",
                                     "via_proxy": True}
                        result["ip_intel"]["initial_exit_lookup"] = quick_exit
                if bootstrap is not None:
                    result["tunnel"].update({"established": True, "status": "established",
                                             "bootstrap_path": bootstrap.get("path", "https_generate_204")})
                    result["failure"] = {"stage": UNKNOWN, "reason": UNKNOWN}
                else:
                    exit_code = process.poll()
                    raw_log = log_path.read_bytes() if log_path.exists() else b""
                    log_text = redact_text(raw_log)
                    failure = classify_mihomo_failure(started_process, exit_code, local_listener_observed,
                                                      None, 0, False, log_text)
                    if exit_code is not None:
                        stage, reason = "process_runtime", "mihomo_process_exited"
                        category = failure.get("category", "mihomo_process_exited")
                    elif not local_listener_observed:
                        stage, reason = "tunnel", "mihomo_listener_not_ready"
                        category = "mihomo_proxy_port_not_ready"
                    else:
                        stage, reason = "tunnel", "mihomo_tunnel_egress_failed"
                        category = failure.get("category", "mihomo_probe_http_error")
                    upstream = classify_mihomo_log(raw_log)
                    last_attempt = attempts[-1] if attempts else {}
                    result["failure"] = {"stage": stage, "reason": reason, "category": category,
                                         "subreason": failure.get("subreason"),
                                         "return_code": exit_code,
                                         "error_category": last_attempt.get("error_category") or UNKNOWN,
                                         "upstream_error": upstream.get("upstream_error", UNKNOWN),
                                         "mihomo_log_tail": log_text[-1500:] if log_text else ""}
                    result["tunnel"]["status"] = "failed"
                    if time.monotonic() >= deadline:
                        result["budget_exhausted"] = True
                    finalize_result(result)
                    return result

                # Proxy rule bypass test using a local sentinel.
                if time.monotonic() < deadline:
                    result["proxy_path"]["direct_bypass"] = check_proxy_rule_bypass(
                        local_proxy, timeout, upstream_host=server)
                else:
                    result["proxy_path"]["direct_bypass"] = {"status": "unknown", "bypass": None,
                                                             "reason": "budget_exhausted"}

                # Exit identity: two observations through the tunnel, bound evidence later.
                first = result["ip_intel"].pop("initial_exit_lookup", None)
                if first is None:
                    remaining = max(1.0, min(float(timeout), deadline - time.monotonic()))
                    first = lookup_exit_identity_via_proxy(local_proxy, remaining)
                first_fields = {"exit_ip": first.get("exit_ip", UNKNOWN),
                                "country_code": first.get("country_code", UNKNOWN),
                                "country_name": first.get("country_name", UNKNOWN),
                                "asn": first.get("asn", UNKNOWN)}
                first_valid = _valid_ip(first_fields["exit_ip"])
                result["exit_identity"] = {
                    "exit_ip": first_valid or UNKNOWN,
                    "exit_ip_version": _ip_version(first_valid),
                    "exit_ip_source": "tunnel_exit_ip_provider" if first_valid else UNKNOWN,
                    "exit_country": _clean_country(first_fields["country_code"]),
                    "exit_country_name": first_fields["country_name"] or UNKNOWN,
                    "exit_asn": first_fields["asn"] or UNKNOWN,
                    "provider": first.get("provider", UNKNOWN),
                    "first_observation": {**first_fields, "provider": first.get("provider", UNKNOWN),
                                          "lookup": first.get("lookup", UNKNOWN)},
                    "lookup_attempts": first.get("attempts", []),
                }
                result["ip_intel"]["exit_ip"] = first_valid or UNKNOWN
                result["ip_intel"]["exit_country"] = _clean_country(first_fields["country_code"])
                result["region"] = evaluate_region(result["declared_country"], result["exit_identity"]["exit_country"])
                type_info = classify_exit_type(first)
                result["exit_identity"]["exit_type"] = type_info["type"]
                result["exit_identity"]["exit_type_evidence"] = type_info
                result["ip_intel"]["summary"] = summarize_ip(first.get("summary") or {})
                result["ip_intel"]["provider_attempts"] = first.get("attempts", [])

                if not first_valid:
                    result["failure"] = {"stage": "exit_ip", "reason": "exit_ip_lookup_failed",
                                         "provider_attempts": first.get("attempts", [])}
                    result["tunnel"].update({"established": True, "status": "established_no_exit_ip"})
                    if time.monotonic() >= deadline:
                        result["budget_exhausted"] = True
                    finalize_result(result)
                    return result

                # Independent IPv4 / IPv6 exit probes through the tunnel.
                result["ip_intel"]["ipv4"] = probe_exit_family(local_proxy, 4, timeout)
                if time.monotonic() < deadline:
                    result["ip_intel"]["ipv6"] = probe_exit_family(local_proxy, 6, timeout)
                else:
                    result["ip_intel"]["ipv6"] = {"family": "ipv6", "status": UNKNOWN,
                                                  "exit_ip": UNKNOWN, "via_proxy": True,
                                                  "error_category": "budget_exhausted", "attempts": []}

                # DNS through per-node mihomo DNS listener + DoH over proxy + leak echo.
                if time.monotonic() < deadline:
                    result["dns"] = check_dns_path(dns_port, local_proxy, timeout)
                else:
                    result["dns"] = {"status": UNKNOWN, "ok": False, "path_ok": False,
                                     "error_category": "budget_exhausted"}

                # App probes: preserve statuses; never stop at the first failure.
                for app_name, url, accepted in APP_PROBES:
                    if time.monotonic() >= deadline:
                        result["apps"][app_name] = classify_app_probe(
                            app_name, {"status": 0, "returncode": None, "error": "budget_exhausted",
                                       "error_category": "timeout", "via_proxy": True}, accepted)
                        result["apps"][app_name]["outcome"] = UNKNOWN
                        result["apps"][app_name]["error_category"] = "budget_exhausted"
                        result["budget_exhausted"] = True
                        continue
                    remaining = max(1.0, min(float(timeout), deadline - time.monotonic()))
                    raw_probe = curl(local_proxy, url, remaining)
                    result["apps"][app_name] = classify_app_probe(app_name, raw_probe, accepted)

                # Second exit observation after app probes; app evidence is only valid
                # when the identity is stable across both observations.
                second = None
                if time.monotonic() < deadline:
                    remaining = max(1.0, min(float(timeout), deadline - time.monotonic()))
                    second = lookup_exit_identity_via_proxy(local_proxy, remaining)
                if second is None:
                    second = {"lookup": "failed", "via_proxy": True, "exit_ip": UNKNOWN,
                              "country_code": UNKNOWN, "country_name": UNKNOWN, "asn": UNKNOWN,
                              "attempts": []}
                second_fields = {"exit_ip": second.get("exit_ip", UNKNOWN),
                                 "country_code": second.get("country_code", UNKNOWN),
                                 "country_name": second.get("country_name", UNKNOWN),
                                 "asn": second.get("asn", UNKNOWN)}
                result["exit_identity"]["second_observation"] = {
                    **second_fields, "provider": second.get("provider", UNKNOWN),
                    "lookup": second.get("lookup", UNKNOWN)}
                result["exit_identity"]["second_attempts"] = second.get("attempts", [])

                def for_compare(obs):
                    return {"exit_ip": None if obs["exit_ip"] == UNKNOWN else obs["exit_ip"],
                            "exit_country": None if _clean_country(obs["country_code"]) == UNKNOWN else _clean_country(obs["country_code"]),
                            "exit_country_name": None if obs["country_name"] == UNKNOWN else obs["country_name"],
                            "exit_asn": None if obs["asn"] == UNKNOWN else obs["asn"]}
                stability = compare_exit_observations(for_compare(first_fields), for_compare(second_fields))
                result["exit_identity"]["stability"] = {
                    "status": stability.get("status", UNKNOWN),
                    "stable": bool(stability.get("stable")),
                    "reason": stability.get("reason", UNKNOWN),
                    "changed_fields": stability.get("changed_fields", []),
                }
                result["exit_identity"]["stable"] = bool(stability.get("stable"))
                if stability.get("status") == "unknown":
                    result["exit_identity"]["exit_ip"] = first_valid or UNKNOWN

                observed_at = _now_iso()
                observer = {"kind": "github_runner" if os.getenv("GITHUB_ACTIONS") == "true" else "local_or_other",
                            "region": os.getenv("SMARTSUB_RUNNER_REGION") or UNKNOWN,
                            "egress_ip": os.getenv("SMARTSUB_RUNNER_EGRESS_IP") or UNKNOWN}
                app_binding = None
                if first_valid and stability.get("stable"):
                    app_binding = evidence_binding("application", exit_ip=first_valid)
                for app_name, app in result["apps"].items():
                    if app_binding:
                        app["bound_to_exit_ip"] = app_binding["exit_ip"]
                        app["evidence_binding_status"] = "bound"
                    else:
                        app["bound_to_exit_ip"] = UNKNOWN
                        app["evidence_binding_status"] = (
                            "invalidated_exit_identity_unstable" if stability.get("status") == "rotating"
                            else "unbound_exit_identity_unknown")
                    result["evidence"].append({
                        "evidence_id": f"{node_id}:{app_name}:{observed_at}",
                        "evidence_type": "application", "observed_at": observed_at,
                        "observer": observer, "binding": app_binding or {"exit_ip": UNKNOWN},
                        "binding_status": app["evidence_binding_status"],
                        "result": {"app": app_name, "outcome": app["outcome"], "ok": app["ok"],
                                   "status": app["status"], "via_proxy": True},
                    })
                # If exit rotated, application evidence cannot belong to one exit.
                if stability.get("status") == "rotating":
                    for app_name, app in result["apps"].items():
                        app["raw_ok"] = app.get("ok")
                        app["ok"] = False
                        app["outcome"] = "unknown_exit_rotated"
                        app["evidence_binding_status"] = "invalidated_exit_identity_unstable"

                result["evidence"] = [
                    {"evidence_id": f"{node_id}:configuration:{observed_at}",
                     "evidence_type": "configuration", "observed_at": observed_at,
                     "observer": observer, "binding": evidence_binding("configuration", node_id_value=node_id)},
                    {"evidence_id": f"{endpoint_id}:connectivity:{observed_at}",
                     "evidence_type": "connectivity", "observed_at": observed_at,
                     "observer": observer, "binding": evidence_binding("connectivity", endpoint_id_value=endpoint_id),
                     "result": {"tunnel_established": True, "via_proxy": True}},
                ] + result["evidence"]
                result["failure"] = {"stage": UNKNOWN, "reason": UNKNOWN}
                finalize_result(result)
                return result
        except Exception as exc:
            result["failure"] = {"stage": "unexpected_error", "reason": "probe_exception",
                                 "error_type": type(exc).__name__, "error": safe_text(exc, 180)}
            finalize_result(result)
            return result
        finally:
            cleanup = _stop_process(process)
            result["tunnel"]["process_cleanup"] = cleanup
            if log_path.exists():
                result["tunnel"]["log_tail_redacted"] = redact_text(log_path.read_bytes())[-1000:]


def _finalize_score_and_category(result):
    """Compute explainable dimensions and a five-way category."""
    tunnel = result.get("tunnel", {}) or {}
    established = tunnel.get("established") is True
    exit_info = result.get("exit_identity", {}) or {}
    exit_ip = exit_info.get("exit_ip", UNKNOWN)
    exit_ok = _valid_ip(exit_ip) is not None
    stability = exit_info.get("stability", {}) or {}
    stable_status = stability.get("status", UNKNOWN)
    region = result.get("region", {}) or {}
    region_status = region.get("status", UNKNOWN)
    dns = result.get("dns", {}) or {}
    apps = result.get("apps", {}) or {}
    bypass = (result.get("proxy_path", {}) or {}).get("direct_bypass", {}) or {}
    ip_intel = result.get("ip_intel", {}) or {}
    families = {fam: (ip_intel.get(fam) or {}).get("status", UNKNOWN) for fam in ("ipv4", "ipv6")}

    dimensions = {}
    # 1. Tunnel (25)
    tunnel_score = 25 if established else 0
    dimensions["tunnel"] = {
        "score": tunnel_score, "max": 25,
        "reasons": ["mihomo_http_egress_verified" if established else f"tunnel_not_established:{result.get('failure', {}).get('reason', UNKNOWN)}"],
    }
    # 2. Exit identity (20)
    exit_score = 0
    exit_reasons = []
    if exit_ok:
        exit_score += 10
        exit_reasons.append("exit_ip_retrieved_through_tunnel")
    else:
        exit_reasons.append("exit_ip_unknown_or_unavailable")
    if stable_status == "stable":
        exit_score += 5
        exit_reasons.append("two_exit_observations_match")
    elif stable_status == UNKNOWN:
        exit_reasons.append("exit_stability_unknown")
    else:
        exit_reasons.append(f"exit_identity_not_stable:{stable_status}")
    if _clean_country(exit_info.get("exit_country")) != UNKNOWN:
        exit_score += 3
        exit_reasons.append("exit_country_observed")
    if (exit_info.get("exit_asn") or UNKNOWN) != UNKNOWN:
        exit_score += 2
        exit_reasons.append("exit_asn_observed")
    dimensions["exit_identity"] = {"score": exit_score, "max": 20, "reasons": exit_reasons}
    # 3. Region match (10)
    region_score = 10 if region_status == "match" else (3 if region_status == UNKNOWN else 0)
    dimensions["region"] = {"score": region_score, "max": 10,
                            "reasons": [f"region_{region_status}:{region.get('reason', UNKNOWN)}"]}
    # 4. DNS/path (15)
    dns_score = 0
    dns_reasons = []
    if dns.get("path_ok") or dns.get("status") in ("ok", "path_ok_leak_unknown"):
        dns_score += 4
        dns_reasons.append("local_mihomo_dns_A_ok")
    else:
        dns_reasons.append(f"local_dns_path_not_ok:{dns.get('status', UNKNOWN)}")
    if (dns.get("doh_via_proxy") or {}).get("ok") is True:
        dns_score += 4
        dns_reasons.append("doh_via_proxy_A_ok")
    else:
        dns_reasons.append("doh_via_proxy_A_failed_or_unknown")
    if (dns.get("ipv6_dns") or {}).get("status") == "ok":
        dns_score += 2
        dns_reasons.append("dns_AAAA_available")
    else:
        dns_reasons.append("dns_AAAA_unavailable_or_unknown")
    leak = dns.get("leak") or {}
    if leak.get("status") == "no_leak_observed":
        dns_score += 5
        dns_reasons.append("dns_leak_check_no_leak_observed")
    elif leak.get("status") == "leak_suspected":
        dns_reasons.append("dns_leak_suspected")
    else:
        dns_reasons.append("dns_leak_check_unknown")
    dimensions["dns_path"] = {"score": dns_score, "max": 15, "reasons": dns_reasons}
    # 5. Apps (20): app failures are visible and do not erase the node outright.
    app_score = 0
    app_reasons = []
    for name, _, _ in APP_PROBES:
        weight = APP_WEIGHTS.get(name, 0)
        app = apps.get(name)
        if app and app.get("ok") is True and app.get("outcome") == "reachable":
            app_score += weight
            app_reasons.append(f"{name}:reachable(http_{app.get('status')})")
        elif app:
            app_reasons.append(f"{name}:{app.get('outcome', UNKNOWN)}(http_{app.get('status', 0)})")
        else:
            app_reasons.append(f"{name}:not_probed")
    dimensions["apps"] = {"score": min(app_score, 20), "max": 20, "reasons": app_reasons}
    # 6. Latency/stability/failure counts (10)
    latency_ms = tunnel.get("bootstrap_ms")
    if isinstance(latency_ms, (int, float)):
        if latency_ms <= 1000:
            latency_score = 5
        elif latency_ms <= 2500:
            latency_score = 4
        elif latency_ms <= 5000:
            latency_score = 2
        else:
            latency_score = 1
    else:
        latency_score = 0
    stability_score = 3 if stable_status == "stable" else (1 if stable_status == UNKNOWN else 0)
    known_failures = sum(1 for app in apps.values() if app.get("ok") is not True)
    failure_score = 2 if known_failures == 0 else (1 if known_failures == 1 else 0)
    if bypass.get("bypass") is True:
        failure_score = 0
    perf_score = latency_score + stability_score + failure_score
    dimensions["latency_stability_failures"] = {
        "score": perf_score, "max": 10,
        "reasons": [f"bootstrap_latency_ms={latency_ms if latency_ms is not None else UNKNOWN}",
                    f"exit_stability={stable_status}", f"app_probe_non_pass_count={known_failures}",
                    f"direct_bypass={bypass.get('status', UNKNOWN)}"],
    }
    total = sum(item["score"] for item in dimensions.values())
    result["score"] = {"total": max(0, min(100, int(total))), "max": 100, "dimensions": dimensions,
                       "explanation": "weighted evidence dimensions; 0 means unverified, not an implicit ok"}

    # Category precedence is evidence-based and never derived from score alone.
    failure = result.get("failure", {}) or {}
    app_outcomes = {name: (apps.get(name) or {}).get("outcome", UNKNOWN) for name, _, _ in APP_PROBES}
    completed_apps = sum(1 for outcome in app_outcomes.values()
                         if outcome not in (UNKNOWN, "not_probed", "budget_exhausted"))
    known_failed_apps = [name for name, outcome in app_outcomes.items()
                         if outcome not in ("reachable", UNKNOWN, "not_probed", "budget_exhausted")]
    unknown_apps = [name for name, outcome in app_outcomes.items()
                    if outcome in (UNKNOWN, "not_probed", "budget_exhausted")]
    if result.get("budget_exhausted") and (not established or completed_apps == 0):
        category = "insufficient_sample"
        reason = f"budget_exhausted_before_enough_samples:{failure.get('reason', UNKNOWN)}"
    elif not established:
        category = "verification_failed"
        reason = f"tunnel_not_established:{failure.get('reason', UNKNOWN)}"
    elif not exit_ok:
        category = "verification_failed"
        reason = "exit_ip_not_verified_through_tunnel"
    elif bypass.get("bypass") is True:
        category = "verification_failed"
        reason = "direct_bypass_detected_proxy_rules_not_enforced"
    elif stable_status == "rotating":
        category = "proxy_usable_with_unknown_info"
        reason = "exit_identity_rotated_within_probe_apps_not_bound"
    elif known_failed_apps:
        category = "proxy_usable_with_restricted_services"
        reason = "some_services_restricted_or_unavailable:" + ",".join(sorted(known_failed_apps))
    else:
        missing_info = []
        if unknown_apps:
            missing_info.append("apps_unknown:" + ",".join(sorted(unknown_apps)))
        if stable_status != "stable":
            missing_info.append("exit_stability")
        if region_status != "match":
            missing_info.append(f"region_{region_status}")
        if not dns.get("path_ok"):
            missing_info.append("dns_path")
        if leak.get("leak") is not False:
            missing_info.append("dns_leak")
        dns_aaaa = (dns.get("ipv6_dns") or {})
        if not (dns_aaaa.get("A_available") or dns_aaaa.get("AAAA_available")):
            missing_info.append("dns_local_answer")
        if not any(status == "ok" for status in families.values()):
            missing_info.append("ip_family_exit_lookup")
        if bypass.get("status") != "proxy_rule_enforced":
            missing_info.append("proxy_rule_bypass_check")
        if missing_info:
            category = "proxy_usable_with_unknown_info"
            reason = "important_fields_unknown_or_unverified:" + ",".join(missing_info)
        else:
            category = "fully_verified"
            reason = "tunnel_exit_region_dns_and_all_apps_verified"
    result["category"] = category
    result["category_reason"] = reason
    result["usable"] = category in USABLE_CATEGORIES
    result["passed"] = category == "fully_verified"
    return result


def finalize_result(result):
    _finalize_score_and_category(result)
    return result


def score_result(result):
    """Public alias for explainable scoring and category derivation."""
    return finalize_result(json.loads(json.dumps(result, default=str)))


def enrich_source_quality(candidates, source_map_path=None):
    """Attach provenance metadata without treating missing provenance as one source."""
    source_map = Path(source_map_path or os.getenv("SMARTSUB_SOURCE_MAP", "runtime/node_source_map.jsonl"))
    by_node = {}
    map_available = source_map.is_file()
    if map_available:
        for line in source_map.read_text(encoding="utf-8-sig").splitlines():
            try:
                record = json.loads(line)
            except Exception:
                continue
            if isinstance(record, dict):
                node_id = record.get("node_id")
                domain = str(record.get("source_domain") or "").strip().lower().rstrip(".")
                if node_id and domain:
                    by_node.setdefault(node_id, set()).add(domain)
    for candidate in candidates:
        node_id = candidate.get("node_id") or candidate.get("id")
        domains = sorted(by_node.get(node_id, set()))
        candidate["source_map_status"] = (
            "matched" if domains else "unmatched" if map_available else "missing"
        )
        if not domains:
            domains = ["unknown"]
        candidate["source_domains"] = domains
        candidate["source_domain"] = domains[0]
        candidate["source_quality"] = (
            "unknown" if domains == ["unknown"]
            else "diverse" if len(domains) >= 2
            else "single"
        )
    return candidates


def prescreen_tcp_candidates(candidates, timeout=1.5, concurrency=64):
    """Drop TCP endpoints that cannot complete a cheap socket handshake.

    Hysteria2 is UDP-based, so it is retained for the protocol-aware formal
    probe instead of being falsely rejected by a TCP-only check.
    """
    timeout = max(0.1, float(timeout))
    concurrency = max(1, int(concurrency))

    def check(candidate):
        proxy = candidate.get("proxy") or {}
        protocol = str(candidate.get("protocol") or proxy.get("type") or "").lower()
        if protocol == "hysteria2":
            return "skipped_udp"
        host = proxy.get("server") or candidate.get("host")
        port = proxy.get("port") or candidate.get("port")
        if not host or not port:
            return "dead"
        try:
            with socket.create_connection((str(host), int(port)), timeout=timeout):
                return "alive"
        except (OSError, ValueError, TypeError):
            return "dead"

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency,
                                               thread_name_prefix="tcp-prescreen") as pool:
        statuses = list(pool.map(check, candidates))
    kept = [candidate for candidate, status in zip(candidates, statuses)
            if status != "dead"]
    return kept, {
        "input": len(candidates),
        "alive": statuses.count("alive"),
        "skipped_udp": statuses.count("skipped_udp"),
        "dead_dropped": statuses.count("dead"),
        "timeout_seconds": timeout,
    }


def select_source_capped(selected, limit, max_per_source=4):
    """Cap verified source domains; unknown provenance is never collapsed into one source."""
    if limit <= 0:
        return []
    source_used = Counter()
    capped = []
    for candidate in selected:
        source = str(candidate.get("source_domain") or "unknown").strip().lower()
        if not source or source == "unknown":
            # Unknown means unverified provenance, not proof that all nodes share one feed.
            capped.append(candidate)
        elif source_used[source] < max_per_source:
            source_used[source] += 1
            capped.append(candidate)
        if len(capped) >= limit:
            break
    return capped[:limit]


def select_diverse(candidates, limit):
    """Round-robin countries and protocols within the preferred region order."""
    country_protocols = {}
    for item in candidates:
        country = item.get("country", "UNK")
        protocol = item.get("protocol", "unknown")
        country_protocols.setdefault(country, {}).setdefault(protocol, []).append(item)
    countries = sorted(country_protocols, key=lambda country: (region_rank(country), country))
    selected = []
    while len(selected) < limit:
        advanced = False
        for country in countries:
            protocols = country_protocols[country]
            for protocol in sorted(protocols):
                bucket = protocols[protocol]
                if bucket:
                    selected.append(bucket.pop(0))
                    advanced = True
                    if len(selected) >= limit:
                        return selected
        if not advanced:
            break
    return selected


def _unknown_row(candidate, attempted, stage, reason, budget_exhausted=False):
    declared = _clean_country(candidate.get("country"))
    failure = {"stage": stage, "reason": reason}
    return {
        "id": candidate["id"], "node_id": candidate.get("node_id", candidate["id"]),
        "endpoint_id": candidate.get("endpoint_id", UNKNOWN),
        "name": candidate.get("name", ""), "protocol": candidate.get("protocol", UNKNOWN),
        "declared_country": declared,
        "declared_country_source": "node_label_hint" if declared != UNKNOWN else UNKNOWN,
        "country_hint": declared,
        "entry_identity": {"entry_ip": UNKNOWN, "role": "configured_proxy_entry", "is_exit_ip": False},
        "attempted": attempted, "tunnel": {"established": False, "status": "not_started",
                                           "process_started": False, "local_listener_observed": False},
        "exit_identity": {"exit_ip": UNKNOWN, "exit_country": UNKNOWN, "exit_asn": UNKNOWN,
                          "exit_type": UNKNOWN, "stability": {"status": UNKNOWN, "stable": False,
                                                              "reason": "not_verified"}, "stable": False},
        "region": evaluate_region(declared, UNKNOWN), "dns": {"status": UNKNOWN, "ok": False,
            "path_ok": False, "leak": {"status": UNKNOWN, "leak": None, "reason": "not_verified"},
            "doh_via_proxy": {"ok": False, "status": UNKNOWN, "answer_count": 0, "via_proxy": True}},
        "apps": {name: {"ok": False, "outcome": UNKNOWN, "status": 0, "via_proxy": True,
                        "bound_to_exit_ip": UNKNOWN, "evidence_binding_status": "not_verified"}
                 for name, _, _ in APP_PROBES},
        "ip_intel": {"ipv4": {"status": UNKNOWN, "exit_ip": UNKNOWN, "via_proxy": True},
                     "ipv6": {"status": UNKNOWN, "exit_ip": UNKNOWN, "via_proxy": True}},
        "proxy_path": {"key_requests_via_proxy": True,
                       "direct_bypass": {"status": UNKNOWN, "bypass": None, "reason": "not_verified"}},
        "evidence": [], "failure": failure, "budget_exhausted": budget_exhausted,
    }


def run_verification(candidates, worker, concurrency=4, total_budget=0, timeout=6,
                     mihomo=None, port_allocator=None, output_prefix="realworld",
                     node_budget=0):
    """Run probe workers with bounded concurrency and a shared deadline.

    ``worker`` is called as worker(candidate, port, dns_port, deadline) so tests
    can inject deterministic probes without launching mihomo or touching network.
    """
    started = time.monotonic()
    concurrency = max(1, int(concurrency))
    allocator = port_allocator or PortAllocator(18890)
    global_deadline = started + total_budget if total_budget and total_budget > 0 else None
    node_seconds = float(node_budget) if node_budget and node_budget > 0 else max(45.0, float(timeout) * 8 + 20)
    results = {}

    def invoke(index, candidate):
        node_deadline = time.monotonic() + node_seconds
        deadline = min(node_deadline, global_deadline) if global_deadline else node_deadline
        if time.monotonic() >= deadline:
            row = _unknown_row(candidate, False, "budget", "total_budget_exhausted_before_start",
                               budget_exhausted=True)
            return finalize_result(row)
        port = allocator.allocate()
        dns_port = allocator.allocate()
        try:
            row = worker(candidate, port, dns_port, deadline)
            if "score" not in row:
                finalize_result(row)
            return row
        except Exception as exc:
            row = _unknown_row(candidate, True, "unexpected_error", "worker_exception")
            row["failure"].update({"error_type": type(exc).__name__, "error": safe_text(exc, 180)})
            return finalize_result(row)

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency, thread_name_prefix="realworld") as pool:
        futures = {}
        for index, candidate in enumerate(candidates):
            futures[pool.submit(invoke, index, candidate)] = (index, candidate)
        for future in concurrent.futures.as_completed(futures):
            index, candidate = futures[future]
            results[index] = future.result()
    ordered = [results[i] for i in range(len(candidates))]
    return ordered, round(time.monotonic() - started, 2)


def _make_output_proxies(pairs):
    proxies = []
    seen = set()
    for candidate, proxy in pairs:
        out = dict(proxy)
        base = str(candidate.get("name") or candidate.get("id") or "candidate").strip()
        name = base
        suffix = 2
        while name in seen:
            name = f"{base}-{suffix}"
            suffix += 1
        seen.add(name)
        out["name"] = name
        proxies.append(out)
    return proxies


def _summary(details, all_candidates, selected_count, elapsed, args):
    categories = Counter(row.get("category", UNKNOWN) for row in details)
    stages = {
        "candidates_tested": sum(1 for row in details if row.get("attempted", True)),
        "process_started": sum(1 for row in details if (row.get("tunnel") or {}).get("process_started") is True),
        "local_listener_observed": sum(1 for row in details if (row.get("tunnel") or {}).get("local_listener_observed") is True),
        "tunnel_established": sum(1 for row in details if (row.get("tunnel") or {}).get("established") is True),
        "exit_ip_success": sum(1 for row in details if _valid_ip((row.get("exit_identity") or {}).get("exit_ip"))),
        "fully_verified": categories.get("fully_verified", 0),
        "usable": sum(categories.get(c, 0) for c in USABLE_CATEGORIES),
    }
    failure_by_stage = Counter()
    failure_reasons = Counter()
    for row in details:
        failure = row.get("failure") or {}
        stage = failure.get("stage")
        reason = failure.get("reason")
        if stage and stage != UNKNOWN and reason and reason != UNKNOWN:
            failure_by_stage[stage] += 1
            failure_reasons[f"{stage}:{reason}"] += 1
        if row.get("category") == "proxy_usable_with_restricted_services":
            for name, app in (row.get("apps") or {}).items():
                if app.get("outcome") != "reachable":
                    failure_reasons[f"app:{name}:{app.get('outcome', UNKNOWN)}"] += 1
    summary = {
        "candidates_available": len(all_candidates),
        "candidates_selected": selected_count,
        "candidates_tested": stages["candidates_tested"],
        "passed": categories.get("fully_verified", 0),
        "fully_verified": categories.get("fully_verified", 0),
        "usable": stages["usable"],
        "rejected": len(details) - stages["usable"],
        "parse_errors": 0,
        "tcp_prescreen_passed": len(all_candidates),
        "tcp_prescreen_basis": "input_candidate_pool_after_upstream_prescreen_not_a_tunnel_proof",
        "process_started": stages["process_started"],
        "local_listener_observed": stages["local_listener_observed"],
        "tunnel_established": stages["tunnel_established"],
        "exit_ip_success": stages["exit_ip_success"],
        "category_counts": {category: categories.get(category, 0) for category in CATEGORIES},
        "failure_reasons_by_stage": dict(sorted(failure_by_stage.items())),
        "failure_reasons": dict(sorted(failure_reasons.items())),
        "elapsed_seconds": elapsed,
        "budget": {"total_budget_seconds": args.total_budget,
                   "node_budget_seconds": args.node_budget or "derived",
                   "per_request_timeout_seconds": args.timeout,
                   "concurrency": args.concurrency},
        "webrtc": "not measurable in headless curl; client-side browser check required",
    }
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description="SmartSub real exit verification")
    parser.add_argument("--input", default="sub/high_quality_nodes.txt")
    parser.add_argument("--mihomo", default="./mihomo")
    parser.add_argument("--max-candidates", type=int, default=40)
    parser.add_argument("--timeout", type=float, default=6.0)
    parser.add_argument("--port", type=int, default=18890)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--total-budget", type=float, default=1500.0,
                        help="shared wall-clock budget in seconds; 0 means unlimited")
    parser.add_argument("--node-budget", type=float, default=0.0,
                        help="per-node wall-clock budget in seconds; 0 derives from --timeout")
    parser.add_argument("--output-yaml", default="test_nodes_provisional.yaml")
    parser.add_argument("--output-uris", default="test_nodes_provisional.txt")
    parser.add_argument("--report", default="realworld_quality_report.json")
    args = parser.parse_args(argv)
    if args.concurrency < 1:
        raise SystemExit("--concurrency must be >= 1")
    if args.max_candidates < 1:
        raise SystemExit("--max-candidates must be >= 1")
    input_path = Path(args.input)
    if not input_path.is_file() or not input_path.stat().st_size:
        raise SystemExit(f"Candidate input missing or empty: {input_path}")
    all_candidates, parse_errors = read_candidates(input_path, 100000)
    candidates = enrich_source_quality(all_candidates)
    # Probe a bounded, diverse head cheaply before spending time on mihomo.
    prescreen_pool = select_diverse(candidates, min(len(candidates), args.max_candidates * 4))
    prescreened, prescreen_stats = prescreen_tcp_candidates(prescreen_pool)
    candidates = select_diverse(prescreened, args.max_candidates)
    candidates = select_source_capped(candidates, args.max_candidates, max_per_source=4)
    print(f"TCP_PRESCREEN input={prescreen_stats['input']} alive={prescreen_stats['alive']} "
          f"udp_skipped={prescreen_stats['skipped_udp']} dead_dropped={prescreen_stats['dead_dropped']}")
    no_candidates_survived = not candidates
    mihomo = Path(args.mihomo).resolve()
    if not no_candidates_survived and not mihomo.is_file():
        raise SystemExit(f"Mihomo not found: {mihomo}")

    def worker(candidate, port, dns_port, deadline):
        return probe_candidate(candidate, mihomo, port, dns_port, args.timeout, deadline)

    if no_candidates_survived:
        details, elapsed = [], 0.0
    else:
        allocator = PortAllocator(args.port)
        details, elapsed = run_verification(candidates, worker, concurrency=args.concurrency,
                                            total_budget=args.total_budget, timeout=args.timeout,
                                            mihomo=mihomo, port_allocator=allocator,
                                            node_budget=args.node_budget)
    for index, row in enumerate(details, 1):
        print(f"[REALWORLD {index}/{len(details)}] {row.get('declared_country', '?')} "
              f"{row.get('protocol', '?')} category={row.get('category')} "
              f"score={row.get('score', {}).get('total', 0)} "
              f"exit={row.get('exit_identity', {}).get('exit_ip', UNKNOWN)}")
    results_by_id = {row.get("id"): row for row in details}
    usable_pairs = []
    ordered_pairs = []
    for candidate in candidates:
        row = results_by_id.get(candidate["id"], {})
        ordered_pairs.append((candidate, row))
        if row.get("usable"):
            proxy = dict(candidate["proxy"])
            usable_pairs.append((candidate, proxy))
    proxies = _make_output_proxies(usable_pairs)
    profile = make_profile(proxies)
    out_yaml = Path(args.output_yaml)
    out_uris = Path(args.output_uris)
    out_yaml.parent.mkdir(parents=True, exist_ok=True)
    out_uris.parent.mkdir(parents=True, exist_ok=True)
    out_yaml.write_text(yaml.safe_dump(profile, allow_unicode=True, sort_keys=False), encoding="utf-8")
    out_uris.write_text("".join(c["uri"] + "\n" for c, row in ordered_pairs if row.get("usable")),
                        encoding="utf-8")
    summary = _summary(details, all_candidates, len(candidates), elapsed, args)
    summary["parse_errors"] = len(parse_errors)
    summary["tcp_prescreen"] = prescreen_stats
    summary["tcp_prescreen_passed"] = prescreen_stats["alive"] + prescreen_stats["skipped_udp"]
    summary["tcp_prescreen_basis"] = "TCP handshake only; UDP nodes retained for protocol-aware verification"
    report = {
        "schema_version": 2,
        "status": "failed" if no_candidates_survived else "completed",
        "exit_code": 2 if no_candidates_survived else 0,
        "run_id": current_run_id(),
        "generated_at": _now_iso(),
        "standard": "real-exit verification v2",
        "policy": {
            "targets": [name for name, _, _ in APP_PROBES],
            "core_targets": list(CORE_APPS),
            "required_all_apps_for_fully_verified": True,
            "proxy_validation": "real per-node mihomo HTTPS egress; TCP alone never passes",
            "app_failure_behavior": "one service failure yields proxy_usable_with_restricted_services; node not discarded solely for that",
            "dns_over_https_through_proxy": True,
            "exit_identity": "measured through tunnel; declared label retained only as hint",
            "exit_type_policy": "residential/datacenter/CDN only from explicit evidence; otherwise unknown",
            "categories": list(CATEGORIES),
        },
        "summary": summary,
        "results": details,
        "parse_errors": parse_errors[:100],
    }
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if no_candidates_survived:
        print(f"REALWORLD_POOL_FAILED tested=0 usable=0 parse_errors={len(parse_errors)}")
    else:
        print(f"REALWORLD_POOL_OK tested={summary['candidates_tested']} usable={summary['usable']} "
              f"fully_verified={summary['fully_verified']} parse_errors={len(parse_errors)}")
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write("### Real-exit verification\n")
            handle.write(f"- Tested: **{summary['candidates_tested']}**; usable: **{summary['usable']}**; "
                         f"fully verified: **{summary['fully_verified']}**\n")
            handle.write(f"- Tunnel established: **{summary['tunnel_established']}**; "
                         f"exit-IP success: **{summary['exit_ip_success']}**\n")
            handle.write(f"- Categories: `{summary['category_counts']}`\n")
            handle.write(f"- Elapsed: **{elapsed} s**\n")
            handle.write("- Targets: ChatGPT, Gemini, Roblox, Claude.ai, Anthropic.com\n")
            handle.write("- DNS leak check compares mihomo DNS resolver echo with the direct resolver; unknown stays unknown\n")
            handle.write("- WebRTC requires a real browser/client and is explicitly not inferred from curl\n")
    if no_candidates_survived:
        print(f"REALWORLD_POOL_FAILED no_candidates_survived_tcp_prescreen parse_errors={len(parse_errors)}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
