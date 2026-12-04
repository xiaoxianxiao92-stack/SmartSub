#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verify the public/direct Mihomo egress path without involving candidate nodes."""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import yaml


def classify_failure(stderr: str, http_status: int = 0) -> str | None:
    text = (stderr or "").lower()
    if "could not resolve" in text or "resolve" in text or "name or service not known" in text:
        return "dns"
    if "ssl" in text or "tls" in text or "handshake" in text or "certificate" in text:
        return "tls"
    if "connection refused" in text or "failed to connect" in text or "connection timed out" in text:
        return "tcp"
    if http_status and http_status not in (200, 204, 301, 302):
        return "http"
    return "mihomo_or_curl"


def run_probe(mihomo: Path, port: int, timeout: int, endpoint: str) -> dict:
    report = {
        "schema_version": 1,
        "probe": "public_endpoint_via_mihomo_direct",
        "route": "DIRECT",
        "endpoint_host": endpoint.split("/")[2],
        "upstream_proxy_tested": False,
        "mihomo_started": False,
        "listener_ready": False,
        "dns_seconds": None,
        "tcp_connect_seconds": None,
        "tls_handshake_seconds": None,
        "http_status": 0,
        "elapsed_ms": 0,
        "status": "failed",
        "failure_stage": None,
    }
    config = {
        "mixed-port": port,
        "allow-lan": False,
        "mode": "direct",
        "log-level": "error",
        "ipv6": False,
        "proxies": [],
        "proxy-groups": [],
        "rules": ["MATCH,DIRECT"],
    }
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="smartsub-public-chain-") as temp:
        work = Path(temp)
        config_path = work / "mihomo.yaml"
        config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        process = None
        try:
            with (work / "mihomo.log").open("wb") as log:
                try:
                    process = subprocess.Popen(
                        [str(mihomo), "-d", str(work), "-f", str(config_path)],
                        stdout=log,
                        stderr=subprocess.STDOUT,
                    )
                    report["mihomo_started"] = True
                except OSError:
                    report["failure_stage"] = "mihomo_start"
                if process is not None:
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline and process.poll() is None:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                                report["listener_ready"] = True
                                break
                        except OSError:
                            time.sleep(0.2)
                    if not report["listener_ready"]:
                        report["failure_stage"] = "mihomo_listener"
                    else:
                        fmt = "%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_total}"
                        try:
                            result = subprocess.run(
                                [
                                    "curl", "-sS", "--max-time", str(timeout),
                                    "-x", f"http://127.0.0.1:{port}",
                                    "-o", os.devnull, "-w", fmt, endpoint,
                                ],
                                capture_output=True, text=True, timeout=timeout + 2,
                            )
                            parts = result.stdout.strip().split("|")
                            if len(parts) == 5:
                                try: report["http_status"] = int(parts[0] or 0)
                                except ValueError: pass
                                for key, value in zip(
                                    ("dns_seconds", "tcp_connect_seconds", "tls_handshake_seconds"),
                                    parts[1:4],
                                ):
                                    try: report[key] = round(float(value), 3)
                                    except (ValueError, TypeError): pass
                            success = result.returncode == 0 and report["http_status"] in (200, 204, 301, 302)
                            if success:
                                report["status"] = "passed"
                            else:
                                report["failure_stage"] = classify_failure(result.stderr, report["http_status"])
                        except subprocess.TimeoutExpired:
                            report["failure_stage"] = "curl_timeout"
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
    report["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mihomo", default="./mihomo")
    parser.add_argument("--port", type=int, default=17888)
    parser.add_argument("--timeout", type=int, default=12)
    parser.add_argument("--endpoint", default="https://www.google.com/generate_204")
    parser.add_argument("--report", default="public_chain_report.json")
    args = parser.parse_args()
    mihomo = Path(args.mihomo).resolve()
    if not mihomo.is_file():
        raise SystemExit("Mihomo binary not found")
    report = run_probe(mihomo, args.port, args.timeout, args.endpoint)
    Path(args.report).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
