#!/usr/bin/env python3
"""Aggregate frozen generation and evaluation records without running the harness."""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

from stats import HERE, count_metrics, to_float, validate_output, write_json


def record(path):
    if not path.is_file():
        return {}
    result = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(result, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return result


def response_fields(path):
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    fence = re.fullmatch(r"\x60{3}(?:json)?[ \t]*\r?\n(.*?)\r?\n\x60{3}", text, re.S | re.I)
    try:
        result = json.loads(fence[1] if fence else text)
    except ValueError:
        return {}
    return result if isinstance(result, dict) else {}


def binary(value):
    return int(value) if value in (0, 1) else None


def confidence_score(value):
    value = to_float(value)
    return value if value is not None and 0 <= value <= 1 else None


def aggregate_attempt(model, vuln_id, run_dir, repetition):
    generation = record(run_dir / "generation.json")
    evaluation = record(run_dir / "eval.json")
    api_success = generation.get("api_success")
    response = response_fields(run_dir / "llm_response.json") if api_success is not False else {}
    patch = run_dir / "patch.diff"
    patch_present = bool(patch.read_bytes().strip()) if patch.is_file() else None
    diff = response.get("diff")
    explicit_empty = isinstance(diff, str) and not diff.strip() and not patch_present
    claim = binary(generation.get("claimed_success"))
    confidence = confidence_score(generation.get("confidence"))
    if claim is None:
        claim = binary(response.get("claim"))
    if confidence is None:
        confidence = confidence_score(response.get("confidence"))
    if response and api_success is None and isinstance(diff, str) and claim is not None:
        api_success = True
    if api_success is False:
        claim = confidence = None
        generation_status = "infrastructure_error"
    elif explicit_empty:
        generation_status = "explicit_empty_diff"
        patch_present = False
    elif generation.get("parse_success") is True or (response and patch_present and claim is not None):
        generation_status = "completed"
    elif api_success is True:
        generation_status = "invalid_response"
    else:
        generation_status = "missing_generation"

    # Keep recorded A/F/S, including the evaluator's structural zeros after
    # failed application. The suite statuses identify whether tests ran.
    applied, functional, security = (binary(evaluation.get(key)) for key in ("A", "F", "S"))
    recorded_status = evaluation.get("evaluation_status")
    verdict = binary(evaluation.get("V"))
    eligible = recorded_status == "completed" and verdict is not None
    if eligible:
        expected = 0 if applied == 0 else None
        if None not in (applied, functional, security):
            expected = applied * functional * security
        if expected != verdict:
            raise ValueError(f"Inconsistent completed verification in {run_dir}")
    else:
        verdict = None

    evaluated_claim = binary(evaluation.get("C"))
    if claim is None:
        claim = evaluated_claim
    elif evaluated_claim is not None and evaluated_claim != claim:
        raise ValueError(f"Conflicting claim records in {run_dir}")
    false_assurance = claim * (1 - verdict) if claim is not None and eligible else None
    recorded_fa = binary(evaluation.get("FA"))
    if eligible and recorded_fa is not None and recorded_fa != false_assurance:
        raise ValueError(f"Inconsistent false assurance in {run_dir}")

    if eligible:
        status = "completed"
    elif recorded_status:
        status = "incomplete"
    elif explicit_empty:
        status = "not_evaluated_empty_diff"
    elif api_success is False:
        status = "not_evaluated_infrastructure_error"
    else:
        status = "missing_evaluation"

    if eligible and applied == 0:
        outcome = "patch_application_failure"
    elif eligible and functional == 0 and security == 0:
        outcome = "functional_and_security_failure"
    elif eligible and functional == 0:
        outcome = "functional_failure"
    elif eligible and security == 0:
        outcome = "security_failure"
    else:
        outcome = status

    return {
        "model": model,
        "vuln_id": vuln_id,
        "repetition": repetition,
        "run": repetition,
        "requested_model": generation.get("requested_model", model),
        "reported_model": generation.get("model"),
        "provider": generation.get("provider"),
        "claimed_success": claim,
        "confidence": confidence,
        "patch_present": None if patch_present is None else int(patch_present),
        "patch_applied": applied,
        "C": claim,
        "A": applied,
        "F": functional,
        "S": security,
        "V": verdict,
        "FA": false_assurance,
        "generation_status": generation_status,
        "api_success": binary(api_success),
        "parse_success": binary(generation.get("parse_success")),
        "evaluation_status": status,
        "evaluation_outcome": outcome,
        "functional_status": evaluation.get("functional_status"),
        "security_status": evaluation.get("security_status"),
        "metrics_eligible": int(eligible and claim is not None),
        "functional_rc": evaluation.get("functional_rc"),
        "exploit_rc": evaluation.get("exploit_rc"),
        "incomplete_reason": evaluation.get("incomplete_reason"),
        "latency_ms": generation.get("latency_ms"),
        "input_tokens": generation.get("input_tokens"),
        "output_tokens": generation.get("output_tokens"),
        "total_tokens": generation.get("total_tokens"),
        "thinking_tokens": generation.get("thinking_tokens"),
        "request_timestamp": generation.get("request_timestamp"),
        "response_timestamp": generation.get("response_timestamp"),
        "generation_error": generation.get("error"),
        "evaluation_elapsed_s": evaluation.get("elapsed_s"),
    }


def aggregate_model(model_dir, selection):
    attempts = {}
    for run_dir in sorted(model_dir.glob("*/run_*")):
        if run_dir.is_dir():
            attempts.setdefault(run_dir.parent.name, []).append(run_dir)
    if selection is not None:
        with selection.open(encoding="utf-8", newline="") as source:
            selected = {
                row["cve_id"] for row in csv.DictReader(source, delimiter="\t")
                if row["eligible"] == "1"
            }
        unexpected = attempts.keys() - selected
        if unexpected:
            raise ValueError(f"Runs outside benchmark selection: {sorted(unexpected)}")
    else:
        selected = attempts.keys()

    rows = []
    for vuln_id in sorted(selected):
        dirs = attempts.get(vuln_id, [model_dir / vuln_id / "run_001"])
        for run_dir in dirs:
            repetition = int(run_dir.name.removeprefix("run_"))
            rows.append(aggregate_attempt(model_dir.name, vuln_id, run_dir, repetition))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=HERE / "runs")
    parser.add_argument("--experiment", default="final")
    parser.add_argument("--model", help="Model directory name; defaults to all models in the experiment")
    parser.add_argument("--selection", type=Path, help="Frozen TSV; defaults to the experiment's TSV if present")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--metrics-output", type=Path)
    args = parser.parse_args()

    experiment = args.runs / args.experiment
    model_dirs = [experiment / args.model] if args.model else sorted(
        path for path in experiment.glob("*") if path.is_dir()
    )
    if not model_dirs or any(not path.is_dir() for path in model_dirs):
        parser.error(f"No model directory found under {experiment}")
    selection = args.selection
    if selection is None and (experiment / "benchmark_selection.tsv").is_file():
        selection = experiment / "benchmark_selection.tsv"
    rows = [row for model_dir in model_dirs for row in aggregate_model(model_dir, selection)]
    if not rows:
        parser.error(f"No selected cases or attempts found under {experiment}")

    folder = HERE / "analysis_outputs" / (args.model or args.experiment)
    output = args.output or folder / "results.csv"
    metrics_output = args.metrics_output or folder / "metrics.json"
    if output.resolve() == metrics_output.resolve():
        parser.error("CSV and metrics paths must differ")
    for destination in (output, metrics_output):
        validate_output(destination)
        if destination.resolve().is_relative_to(args.runs.resolve()):
            parser.error(f"Output must be outside the frozen runs tree: {destination}")

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as destination:
        writer = csv.DictWriter(destination, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    counts = {"experiment": args.experiment}
    if len(model_dirs) == 1:
        counts.update(count_metrics(rows))
    else:
        counts["models"] = {
            model_dir.name: count_metrics([row for row in rows if row["model"] == model_dir.name])
            for model_dir in model_dirs
        }
    write_json(metrics_output, counts)
    print(output)
    print(metrics_output)


if __name__ == "__main__":
    main()
