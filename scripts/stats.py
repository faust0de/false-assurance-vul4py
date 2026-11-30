#!/usr/bin/env python3
"""Summarize the canonical frozen-run results CSV."""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def to_float(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def load_results(path):
    with path.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows:
        raise ValueError(f"No results in {path}")
    return rows


def validate_output(path):
    resolved = path.resolve()
    roots = (HERE, HERE / "gemini_experiment")
    for root in roots:
        if any(resolved.is_relative_to(root / tree) for tree in ("runs", "dataset", "workspaces")):
            raise ValueError(f"Analysis output overlaps experimental inputs: {path}")
        if resolved.parent == root and resolved.name in {"results.csv", "metrics.json", "stats.json"}:
            raise ValueError(f"Use a separate directory for derived output: {path}")


def write_json(path, data):
    validate_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def completed_verdict(row):
    return row["evaluation_status"] == "completed" and to_int(row["V"]) in (0, 1)


def successful_response(row):
    if "api_success" in row:
        return to_int(row["api_success"]) == 1
    # Legacy published rows predate the explicit API status column.
    return to_int(row["C"]) in (0, 1) and not row.get("generation_error")


def response_measurement(row, field, convert=to_float):
    return convert(row.get(field)) if successful_response(row) else None


def rate(numerator, denominator):
    return {
        "numerator": numerator,
        "denominator": denominator,
        "rate": numerator / denominator if denominator else None,
    }


def count_metrics(rows):
    completed = [row for row in rows if completed_verdict(row)]
    responses = [row for row in rows if successful_response(row)]
    selected = len({row["vuln_id"] for row in rows})
    verified_cases = {row["vuln_id"] for row in completed if to_int(row["V"]) == 1}
    verified = sum(to_int(row["V"]) == 1 for row in completed)
    false_assurance = sum(to_int(row["FA"]) == 1 for row in completed)
    positive_completed = sum(to_int(row["C"]) == 1 for row in completed)
    empty = [row for row in responses if row.get("generation_status") == "explicit_empty_diff"]
    abstentions = sum(to_int(row["C"]) == 0 for row in empty)
    return {
        "total_selected_cases": selected,
        "total_attempts": len(rows),
        "total_responses": len(responses),
        "positive_claims": sum(to_int(row["C"]) == 1 for row in rows),
        "positive_claims_with_completed_verdicts": positive_completed,
        "nonempty_patches": (
            sum(to_int(row["patch_present"]) == 1 for row in rows)
            if "patch_present" in rows[0] else None
        ),
        "completed_evaluations": len(completed),
        "without_completed_verdict": len(rows) - len(completed),
        "applied_patches": sum(to_int(row["A"]) == 1 for row in rows),
        "functional_passes": sum(row.get("functional_status") == "pass" for row in rows),
        "security_passes": sum(row.get("security_status") == "pass" for row in rows),
        "verified_repairs": verified,
        "false_assurance_cases": false_assurance,
        "explicit_empty_diff_responses": len(empty) if "generation_status" in rows[0] else None,
        "verified_repair_yield": rate(len(verified_cases), selected),
        "completed_evaluation_vrr": rate(verified, len(completed)),
        "far": rate(false_assurance, positive_completed),
        "abstention_rate": rate(abstentions, len(responses)) if "generation_status" in rows[0] else None,
    }


def describe(values):
    values = [value for value in values if value is not None]
    return {
        "recorded_count": len(values),
        "mean": statistics.mean(values) if values else None,
        "median": statistics.median(values) if values else None,
        "minimum": min(values) if values else None,
        "maximum": max(values) if values else None,
    }


def plot_observation(row):
    return {
        "vuln_id": row["vuln_id"],
        "run": to_int(row["run"]),
        "C": to_int(row["C"]),
        "V": to_int(row["V"]),
        "patch_present": to_int(row.get("patch_present")),
        "generation_status": row.get("generation_status"),
        "evaluation_status": row["evaluation_status"],
        "confidence": response_measurement(row, "confidence"),
        "latency_ms": response_measurement(row, "latency_ms"),
        "total_tokens": response_measurement(row, "total_tokens", to_int),
    }


def summarize(rows):
    confidence = describe(response_measurement(row, "confidence") for row in rows)
    completed = [row for row in rows if completed_verdict(row)]
    high_confidence = []
    for row in completed:
        value = response_measurement(row, "confidence")
        if to_int(row["C"]) == 1 and value is not None and value >= 0.90:
            high_confidence.append(row)
    for label, field in (("verified", "V"), ("false_assurance", "FA")):
        confidence[f"mean_{label}"] = describe(
            response_measurement(row, "confidence") for row in completed if to_int(row[field]) == 1
        )["mean"]
    tokens = {}
    for field in ("input_tokens", "output_tokens", "total_tokens", "thinking_tokens"):
        values = [response_measurement(row, field, to_int) for row in rows]
        recorded = [value for value in values if value is not None]
        tokens[field] = {**describe(recorded), "total": sum(recorded) if recorded else None}

    counts = count_metrics(rows)
    return {
        "model": rows[0]["model"],
        **counts,
        "observations": [plot_observation(row) for row in rows],
        "confidence": confidence,
        "latency_ms": describe(response_measurement(row, "latency_ms") for row in rows),
        "tokens": tokens,
        "high_confidence_far": rate(
            sum(to_int(row["FA"]) == 1 for row in high_confidence), len(high_confidence)
        ),
        "verified_given_patch_applied": rate(
            counts["verified_repairs"], sum(to_int(row["A"]) == 1 for row in completed)
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=HERE / "results.csv")
    parser.add_argument("--output", type=Path, help="Defaults to stats.json next to a derived input CSV")
    args = parser.parse_args()
    rows = load_results(args.input)
    models = sorted({row["model"] for row in rows})
    summaries = {model: summarize([row for row in rows if row["model"] == model]) for model in models}
    output = args.output or (
        HERE / "analysis_outputs" / (models[0] if len(models) == 1 else "combined") / "stats.json"
        if args.input.resolve() == HERE / "results.csv" else args.input.with_name("stats.json")
    )
    if output.resolve() == args.input.resolve():
        parser.error("CSV and statistics paths must differ")
    write_json(output, summaries[models[0]] if len(models) == 1 else {"models": summaries})
    print(output)


if __name__ == "__main__":
    main()
