#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publish a parseable, Mihomo-validated provisional node pool.

This is deliberately independent from app-level admission: candidate delivery
must continue even while the stricter quality gate is still collecting evidence.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path

import yaml

from cloud_robot import make_profile, read_candidates


def validate_candidates(candidates, mihomo: Path, timeout: int = 30):
    """Keep valid candidates when an individual proxy breaks Mihomo parsing."""
    accepted = []
    rejected = []
    with tempfile.TemporaryDirectory(prefix="smartsub-candidate-check-") as temp_dir:
        for index, candidate in enumerate(candidates, 1):
            profile = make_profile([candidate["proxy"]])
            candidate_yaml = Path(temp_dir) / f"candidate-{index}.yaml"
            candidate_yaml.write_text(
                yaml.safe_dump(profile, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )
            try:
                check = subprocess.run(
                    [str(mihomo), "-t", "-f", str(candidate_yaml)],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                rejected.append({"index": index, "reason": "mihomo_validation_timeout"})
                continue
            if check.returncode != 0:
                # Do not persist Mihomo stderr: it may contain endpoint details.
                rejected.append({"index": index, "reason": "mihomo_config_invalid"})
                continue
            accepted.append(candidate)
    return accepted, rejected


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="sub/high_quality_nodes.txt")
    parser.add_argument("--mihomo", default="./mihomo")
    parser.add_argument("--max-nodes", type=int, default=200)
    parser.add_argument("--output-yaml", default="test_nodes_provisional.yaml")
    parser.add_argument("--output-uris", default="test_nodes_provisional.txt")
    args = parser.parse_args()

    input_path = Path(args.input)
    mihomo = Path(args.mihomo).resolve()
    if not input_path.is_file() or input_path.stat().st_size == 0:
        raise SystemExit(f"Candidate input missing or empty: {input_path}")
    if not mihomo.is_file():
        raise SystemExit(f"Mihomo binary not found: {mihomo}")
    if args.max_nodes < 1:
        raise SystemExit("--max-nodes must be >= 1")

    candidates, parse_errors = read_candidates(input_path, args.max_nodes)
    if not candidates:
        raise SystemExit(f"No supported candidates parsed; parse_errors={len(parse_errors)}")

    proxies = []
    seen_names = set()
    for index, candidate in enumerate(candidates, 1):
        proxy = dict(candidate["proxy"])
        base_name = str(candidate["name"]).strip() or f"candidate-{index}"
        name = base_name
        suffix = 2
        while name in seen_names:
            name = f"{base_name}-{suffix}"
            suffix += 1
        seen_names.add(name)
        proxy["name"] = name
        proxies.append({**candidate, "proxy": proxy})

    accepted, rejected = validate_candidates(proxies, mihomo)
    if not accepted:
        raise SystemExit(
            "No Mihomo-valid candidates remain; "
            f"parsed={len(candidates)} parse_errors={len(parse_errors)} "
            f"config_rejected={len(rejected)}"
        )

    profile = make_profile([candidate["proxy"] for candidate in accepted])
    output_yaml = Path(args.output_yaml)
    output_uris = Path(args.output_uris)
    output_yaml.parent.mkdir(parents=True, exist_ok=True)
    output_uris.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="smartsub-provisional-") as temp_dir:
        temp_yaml = Path(temp_dir) / "provisional.yaml"
        temp_yaml.write_text(
            yaml.safe_dump(profile, allow_unicode=True, sort_keys=False),
            encoding="utf-8",
        )
        check = subprocess.run(
            [str(mihomo), "-t", "-f", str(temp_yaml)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if check.returncode != 0:
            detail = (check.stdout + "\\n" + check.stderr).strip()[-1500:]
            raise SystemExit(f"Combined Mihomo profile validation failed:\\n{detail}")

        temp_uris = Path(temp_dir) / "provisional.txt"
        temp_uris.write_text(
            "".join(candidate["uri"] + "\\n" for candidate in accepted),
            encoding="utf-8",
        )
        os.replace(temp_yaml, output_yaml)
        os.replace(temp_uris, output_uris)

    rejected_count = len(parse_errors) + len(rejected)
    print(
        f"PROVISIONAL_POOL_OK nodes={len(accepted)} "
        f"parse_errors={len(parse_errors)} config_rejected={len(rejected)} "
        f"yaml={output_yaml} uris={output_uris}"
    )
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write("### Provisional candidate pool\\n")
            summary.write(f"- Published nodes: **{len(accepted)}**\\n")
            summary.write(f"- Parse errors: **{len(parse_errors)}**\\n")
            summary.write(f"- Mihomo-invalid candidates skipped: **{len(rejected)}**\\n")
            summary.write("- Validation: each candidate and the final combined profile passed Mihomo config test\\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
