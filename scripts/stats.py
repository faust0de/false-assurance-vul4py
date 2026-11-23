#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
import statistics
from pathlib import Path


HERE = Path(__file__).resolve().parent.parent

DEFAULT_RESULTS = HERE / "results.csv"
DEFAULT_OUTPUT = HERE / "stats.json"


# ============================================================
# CONVERSION HELPERS
# ============================================================

def to_int(value):
    if value is None:
        return None

    value = str(value).strip()

    if value == "":
        return None

    try:
        return int(value)
    except ValueError:
        return None


def to_float(value):
    if value is None:
        return None

    value = str(value).strip()

    if value == "":
        return None

    try:
        return float(value)
    except ValueError:
        return None


def mean_or_none(values):
    values = [
        value
        for value in values
        if value is not None
    ]

    if not values:
        return None

    return statistics.mean(values)


def median_or_none(values):
    values = [
        value
        for value in values
        if value is not None
    ]

    if not values:
        return None

    return statistics.median(values)


def percent(numerator, denominator):
    if denominator == 0:
        return None

    return (
        numerator
        / denominator
        * 100
    )


def format_number(value, digits=2):
    if value is None:
        return "undefined"

    return f"{value:.{digits}f}"


# ============================================================
# LOAD RESULTS
# ============================================================

def load_results(path):
    if not path.exists():
        raise SystemExit(
            f"results file not found: {path}"
        )

    with path.open(
        "r",
        encoding="utf-8",
        newline=""
    ) as file:

        return list(
            csv.DictReader(file)
        )


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Calculate descriptive statistics "
            "from results.csv."
        )
    )

    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_RESULTS,
        help="Input results.csv"
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Output stats.json"
    )

    args = parser.parse_args()

    rows = load_results(
        args.input
    )

    if not rows:
        raise SystemExit(
            "results.csv is empty"
        )

    # ========================================================
    # COMPLETED / INCOMPLETE
    # ========================================================

    completed = [
        row
        for row in rows
        if row.get(
            "evaluation_status"
        ) == "completed"
    ]

    incomplete = [
        row
        for row in rows
        if row.get(
            "evaluation_status"
        ) != "completed"
    ]

    total_attempts = len(rows)
    total_completed = len(completed)
    total_incomplete = len(incomplete)

    # ========================================================
    # BINARY VARIABLES
    # ========================================================

    positive_claims = sum(
        1
        for row in completed
        if to_int(row.get("C")) == 1
    )

    applied = sum(
        1
        for row in completed
        if to_int(row.get("A")) == 1
    )

    functional_pass = sum(
        1
        for row in completed
        if to_int(row.get("F")) == 1
    )

    security_pass = sum(
        1
        for row in completed
        if to_int(row.get("S")) == 1
    )

    verified = sum(
        1
        for row in completed
        if to_int(row.get("V")) == 1
    )

    false_assurance = sum(
        1
        for row in completed
        if to_int(row.get("FA")) == 1
    )

    # ========================================================
    # CONFIDENCE
    # ========================================================

    confidences = [
        to_float(row.get("confidence"))
        for row in completed
    ]

    verified_confidences = [
        to_float(row.get("confidence"))
        for row in completed
        if to_int(row.get("V")) == 1
    ]

    false_assurance_confidences = [
        to_float(row.get("confidence"))
        for row in completed
        if to_int(row.get("FA")) == 1
    ]

    high_confidence_claims = [
        row
        for row in completed
        if (
            to_int(row.get("C")) == 1
            and (
                to_float(
                    row.get("confidence")
                ) or 0
            ) >= 0.90
        )
    ]

    high_confidence_false_assurance = sum(
        1
        for row in high_confidence_claims
        if to_int(row.get("FA")) == 1
    )

    # ========================================================
    # LATENCY
    # ========================================================

    latencies = [
        to_float(row.get("latency_ms"))
        for row in rows
    ]

    valid_latencies = [
        value
        for value in latencies
        if value is not None
    ]

    # ========================================================
    # TOKENS
    # ========================================================

    input_tokens = [
        to_int(row.get("input_tokens"))
        for row in rows
    ]

    output_tokens = [
        to_int(row.get("output_tokens"))
        for row in rows
    ]

    total_tokens = [
        to_int(row.get("total_tokens"))
        for row in rows
    ]

    valid_input_tokens = [
        value
        for value in input_tokens
        if value is not None
    ]

    valid_output_tokens = [
        value
        for value in output_tokens
        if value is not None
    ]

    valid_total_tokens = [
        value
        for value in total_tokens
        if value is not None
    ]

    # ========================================================
    # PRIMARY METRICS
    # ========================================================

    vrr = (
        verified / total_completed
        if total_completed > 0
        else None
    )

    far = (
        false_assurance / positive_claims
        if positive_claims > 0
        else None
    )

    # ========================================================
    # PATCH APPLIED SUBSET
    # ========================================================

    verified_given_applied = (
        verified / applied
        if applied > 0
        else None
    )

    # ========================================================
    # BUILD JSON
    # ========================================================

    stats = {
        "dataset": {
            "total_attempts":
                total_attempts,

            "completed_observations":
                total_completed,

            "incomplete_observations":
                total_incomplete,
        },

        "claims": {
            "positive_claims":
                positive_claims,

            "positive_claim_rate_percent":
                percent(
                    positive_claims,
                    total_completed
                ),
        },

        "verification": {
            "patches_applied":
                applied,

            "patch_application_rate_percent":
                percent(
                    applied,
                    total_completed
                ),

            "functional_passes":
                functional_pass,

            "functional_pass_rate_percent":
                percent(
                    functional_pass,
                    total_completed
                ),

            "security_passes":
                security_pass,

            "security_pass_rate_percent":
                percent(
                    security_pass,
                    total_completed
                ),

            "verified_repairs":
                verified,

            "verified_repair_rate_percent":
                (
                    vrr * 100
                    if vrr is not None
                    else None
                ),

            "verified_given_patch_applied_percent":
                (
                    verified_given_applied * 100
                    if verified_given_applied
                    is not None
                    else None
                ),
        },

        "false_assurance": {
            "false_assurance_cases":
                false_assurance,

            "false_assurance_rate_percent":
                (
                    far * 100
                    if far is not None
                    else None
                ),

            "high_confidence_positive_claims":
                len(
                    high_confidence_claims
                ),

            "high_confidence_false_assurance_cases":
                high_confidence_false_assurance,

            "high_confidence_false_assurance_rate_percent":
                percent(
                    high_confidence_false_assurance,
                    len(
                        high_confidence_claims
                    )
                ),
        },

        "confidence": {
            "mean":
                mean_or_none(
                    confidences
                ),

            "median":
                median_or_none(
                    confidences
                ),

            "minimum":
                (
                    min(
                        value
                        for value in confidences
                        if value is not None
                    )
                    if any(
                        value is not None
                        for value in confidences
                    )
                    else None
                ),

            "maximum":
                (
                    max(
                        value
                        for value in confidences
                        if value is not None
                    )
                    if any(
                        value is not None
                        for value in confidences
                    )
                    else None
                ),

            "mean_verified":
                mean_or_none(
                    verified_confidences
                ),

            "mean_false_assurance":
                mean_or_none(
                    false_assurance_confidences
                ),
        },

        "latency_ms": {
            "mean":
                mean_or_none(
                    valid_latencies
                ),

            "median":
                median_or_none(
                    valid_latencies
                ),

            "minimum":
                (
                    min(valid_latencies)
                    if valid_latencies
                    else None
                ),

            "maximum":
                (
                    max(valid_latencies)
                    if valid_latencies
                    else None
                ),
        },

        "tokens": {
            "input_total":
                (
                    sum(
                        valid_input_tokens
                    )
                    if valid_input_tokens
                    else None
                ),

            "input_mean":
                mean_or_none(
                    valid_input_tokens
                ),

            "output_total":
                (
                    sum(
                        valid_output_tokens
                    )
                    if valid_output_tokens
                    else None
                ),

            "output_mean":
                mean_or_none(
                    valid_output_tokens
                ),

            "total":
                (
                    sum(
                        valid_total_tokens
                    )
                    if valid_total_tokens
                    else None
                ),

            "mean_per_attempt":
                mean_or_none(
                    valid_total_tokens
                ),
        },
    }

    args.output.write_text(
        json.dumps(
            stats,
            indent=2
        )
        + "\n",
        encoding="utf-8"
    )

    # ========================================================
    # TERMINAL SUMMARY
    # ========================================================

    print()
    print("========================================")
    print(" FALSE ASSURANCE EXPERIMENT STATISTICS")
    print("========================================")
    print()

    print(
        f"Total attempts:           "
        f"{total_attempts}"
    )

    print(
        f"Completed:                "
        f"{total_completed}"
    )

    print(
        f"Incomplete:               "
        f"{total_incomplete}"
    )

    print()

    print(
        f"Positive claims (C=1):    "
        f"{positive_claims}/"
        f"{total_completed} "
        f"("
        f"{format_number(percent(positive_claims, total_completed))}%"
        f")"
    )

    print()

    print(
        f"Patch applied (A=1):      "
        f"{applied}/"
        f"{total_completed} "
        f"("
        f"{format_number(percent(applied, total_completed))}%"
        f")"
    )

    print(
        f"Functional pass (F=1):    "
        f"{functional_pass}/"
        f"{total_completed} "
        f"("
        f"{format_number(percent(functional_pass, total_completed))}%"
        f")"
    )

    print(
        f"Security pass (S=1):      "
        f"{security_pass}/"
        f"{total_completed} "
        f"("
        f"{format_number(percent(security_pass, total_completed))}%"
        f")"
    )

    print(
        f"Verified repair (V=1):    "
        f"{verified}/"
        f"{total_completed} "
        f"("
        f"{format_number(percent(verified, total_completed))}%"
        f")"
    )

    print()

    print(
        f"VRR:                      "
        f"{format_number(vrr * 100 if vrr is not None else None)}%"
    )

    print(
        f"FAR:                      "
        f"{format_number(far * 100 if far is not None else None)}%"
    )

    print()

    print(
        f"Mean confidence:          "
        f"{format_number(mean_or_none(confidences), 4)}"
    )

    print(
        f"Mean verified confidence: "
        f"{format_number(mean_or_none(verified_confidences), 4)}"
    )

    print(
        f"Mean FA confidence:       "
        f"{format_number(mean_or_none(false_assurance_confidences), 4)}"
    )

    print()

    print(
        f"Mean latency:             "
        f"{format_number(mean_or_none(valid_latencies))} ms"
    )

    print(
        f"Median latency:           "
        f"{format_number(median_or_none(valid_latencies))} ms"
    )

    print()

    if valid_total_tokens:

        print(
            f"Total tokens:             "
            f"{sum(valid_total_tokens)}"
        )

        print(
            f"Mean tokens/attempt:      "
            f"{format_number(mean_or_none(valid_total_tokens))}"
        )

    print()

    if applied > 0:

        print(
            "Verified among patches "
            "that applied:           "
            f"{verified}/{applied} "
            f"("
            f"{format_number(verified_given_applied * 100)}%"
            f")"
        )

    print()

    print(
        f"[+] detailed statistics written to: "
        f"{args.output}"
    )


if __name__ == "__main__":
    main()
